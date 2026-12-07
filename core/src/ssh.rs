//! Pure-Rust SSH jump client (`feature = "ssh-jump"`), using `russh` with the `ring` crypto backend.
//! Designed for routers (OpenWrt Dropbear) and LAN servers (OpenSSH) without relying on a local `ssh` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult};
use russh::keys::{decode_secret_key, load_secret_key, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use serde_json::{json, Value};

const MAX_UPLOAD_BYTES: usize = 32 * 1024 * 1024;
const OPENWRT_DEFAULT_FILES: &[&str] = &[
    "/etc/config/network",
    "/etc/config/firewall",
    "/etc/config/wireless",
    "/etc/config/dhcp",
];
const OPENWRT_DEFAULT_RELOAD: &str =
    "/etc/init.d/network reload; /etc/init.d/firewall reload; /etc/init.d/dnsmasq reload; wifi reload 2>/dev/null || true";

pub struct SshAuth {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub key_path: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub expected_fingerprint: Option<String>,
    pub accept_changed_key: bool,
    pub connect_timeout_s: u64,
}

struct Handler {
    known_hosts_path: PathBuf,
    host_id: String,
    expected_fp: Option<String>,
    accept_changed: bool,
    reject_reason: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server_public_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fp = server_public_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        match verify_or_record_host_key(
            &self.known_hosts_path,
            &self.host_id,
            &fp,
            self.expected_fp.as_deref(),
            self.accept_changed,
        ) {
            Ok(()) => Ok(true),
            Err(msg) => {
                *self.reject_reason.lock().unwrap() = Some(msg);
                Ok(false)
            }
        }
    }
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn validate_host_port(host: &str, port: u16) -> Result<String, String> {
    let h = host.trim();
    if h.is_empty() || h.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("host must be a non-empty IP or hostname".into());
    }
    if port == 0 {
        return Err("port must be 1..=65535".into());
    }
    Ok(h.to_string())
}

pub fn validate_mode(mode: &str) -> Result<&str, String> {
    let m = mode.trim();
    if !(3..=4).contains(&m.len()) || !m.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err("mode must be 3 or 4 octal digits (e.g. 0644 or 755)".into());
    }
    Ok(m)
}

fn known_hosts_file(state_dir: &str) -> PathBuf {
    let base = if !state_dir.trim().is_empty() {
        PathBuf::from(state_dir)
    } else {
        PathBuf::from(crate::platform::home())
    };
    base.join("ssh_known_hosts")
}

/// Check host fingerprint against `<state_dir>/ssh_known_hosts` (TOFU), rejecting silent MITM changes.
pub fn verify_or_record_host_key(
    path: &Path,
    host_id: &str,
    observed_fp: &str,
    expected_fp: Option<&str>,
    accept_changed: bool,
) -> Result<(), String> {
    if let Some(exp) = expected_fp.map(str::trim).filter(|s| !s.is_empty()) {
        if exp != observed_fp {
            return Err(format!(
                "SSH host key mismatch for {host_id}: expected {exp}, got {observed_fp}"
            ));
        }
    }
    let existing = fs::read_to_string(path).unwrap_or_default();
    let mut found: Option<String> = None;
    let mut lines: Vec<String> = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(line.to_string());
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(h), Some(fp)) = (parts.next(), parts.next()) {
            if h == host_id {
                found = Some(fp.to_string());
                continue;
            }
        }
        lines.push(line.to_string());
    }

    if let Some(prev) = &found {
        if prev == observed_fp {
            return Ok(());
        }
        if !accept_changed {
            return Err(format!(
                "SSH host key CHANGED for {host_id}: recorded {prev}, got {observed_fp}. Refusing connection (pass accept_changed_key=true only if router/PC was reinstalled)."
            ));
        }
    }

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    lines.push(format!("{host_id} {observed_fp}"));
    let mut content = lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    if let Ok(mut f) = crate::platform::private_opts().write(true).create(true).truncate(true).open(path) {
        use std::io::Write;
        let _ = f.write_all(content.as_bytes());
    }
    Ok(())
}

fn load_key_pair(auth: &SshAuth) -> Result<Option<PrivateKey>, String> {
    let pass = auth.passphrase.as_deref().filter(|s| !s.is_empty());
    if let Some(pem) = auth.private_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return decode_secret_key(pem, pass)
            .map(Some)
            .map_err(|e| format!("failed to decode private_key: {e}"));
    }
    if let Some(kp) = auth.key_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return load_secret_key(kp, pass)
            .map(Some)
            .map_err(|e| format!("failed to load SSH key {kp}: {e}"));
    }
    Ok(None)
}

async fn connect_session(state_dir: &str, auth: &SshAuth) -> Result<(client::Handle<Handler>, String), String> {
    let host = validate_host_port(&auth.host, auth.port)?;
    let user = auth.username.trim();
    if user.is_empty() {
        return Err("username is required".into());
    }
    let key_pair = load_key_pair(auth)?;
    let password = auth.password.as_deref().filter(|s| !s.is_empty());
    if key_pair.is_none() && password.is_none() {
        return Err("SSH auth requires password, key_path, or private_key".into());
    }

    let timeout = Duration::from_secs(auth.connect_timeout_s.clamp(3, 60));
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(timeout + Duration::from_secs(10)),
        ..Default::default()
    });
    let host_id = format!("{host}:{}", auth.port);
    let reject_reason = Arc::new(Mutex::new(None));
    let handler = Handler {
        known_hosts_path: known_hosts_file(state_dir),
        host_id: host_id.clone(),
        expected_fp: auth.expected_fingerprint.clone(),
        accept_changed: auth.accept_changed_key,
        reject_reason: reject_reason.clone(),
    };

    let mut session = match tokio::time::timeout(timeout, client::connect(config, (host.as_str(), auth.port), handler)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Some(reason) = reject_reason.lock().unwrap().take() {
                return Err(reason);
            }
            return Err(format!("SSH connect failed ({host_id}): {e}"));
        }
        Err(_) => return Err(format!("SSH connect timed out after {}s for {host_id}", timeout.as_secs())),
    };

    let mut authed = false;
    let mut auth_errs: Vec<String> = vec![];
    if let Some(kp) = key_pair {
        let rsa_hash = session.best_supported_rsa_hash().await.map_err(|e| format!("SSH rsa hash check: {e}"))?.flatten();
        match session.authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(kp), rsa_hash)).await {
            Ok(AuthResult::Success) => authed = true,
            Ok(res) => auth_errs.push(format!("publickey rejected ({res:?})")),
            Err(e) => auth_errs.push(format!("publickey error: {e}")),
        }
    }
    if !authed {
        if let Some(pw) = password {
            match session.authenticate_password(user, pw).await {
                Ok(AuthResult::Success) => authed = true,
                Ok(res) => auth_errs.push(format!("password rejected ({res:?})")),
                Err(e) => auth_errs.push(format!("password error: {e}")),
            }
        }
    }
    if !authed {
        let _ = session.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(format!("SSH authentication failed for {user}@{host_id}: {}", auth_errs.join("; ")));
    }
    Ok((session, host_id))
}

async fn run_on_session(
    session: &mut client::Handle<Handler>,
    command: &str,
    stdin: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u32, String, String, bool), String> {
    let mut channel = tokio::time::timeout(timeout, session.channel_open_session())
        .await
        .map_err(|_| "SSH channel open timed out".to_string())?
        .map_err(|e| format!("SSH channel open: {e}"))?;
    tokio::time::timeout(timeout, channel.exec(true, command))
        .await
        .map_err(|_| "SSH exec timed out".to_string())?
        .map_err(|e| format!("SSH exec: {e}"))?;

    if let Some(bytes) = stdin {
        if !bytes.is_empty() {
            tokio::time::timeout(timeout, channel.data_bytes(bytes.to_vec()))
                .await
                .map_err(|_| "SSH stdin send timed out".to_string())?
                .map_err(|e| format!("SSH stdin send: {e}"))?;
        }
    }
    let _ = channel.eof().await;

    let mut stdout: Vec<u8> = vec![];
    let mut stderr: Vec<u8> = vec![];
    let mut exit_code: u32 = 0;
    let mut truncated = false;

    let read_res = tokio::time::timeout(timeout, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { ref data } => {
                    let room = max_bytes.saturating_sub(stdout.len());
                    if data.len() > room {
                        stdout.extend_from_slice(&data[..room]);
                        truncated = true;
                    } else {
                        stdout.extend_from_slice(data);
                    }
                }
                ChannelMsg::ExtendedData { ref data, ext } if ext == 1 => {
                    let room = max_bytes.saturating_sub(stderr.len());
                    if data.len() > room {
                        stderr.extend_from_slice(&data[..room]);
                        truncated = true;
                    } else {
                        stderr.extend_from_slice(data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => exit_code = exit_status,
                ChannelMsg::Eof | ChannelMsg::Close => {}
                _ => {}
            }
        }
    })
    .await;

    if read_res.is_err() {
        let _ = channel.close().await;
        return Err(format!("SSH command timed out after {}s", timeout.as_secs()));
    }
    Ok((
        exit_code,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        truncated,
    ))
}

/// Run a single command over SSH and return exit_code, stdout, stderr.
pub async fn ssh_exec(
    state_dir: &str,
    auth: SshAuth,
    command: &str,
    stdin: Option<&str>,
    timeout_s: u64,
    max_bytes: usize,
) -> Result<Value, String> {
    if command.trim().is_empty() {
        return Err("command is required".into());
    }
    let (mut session, host_id) = connect_session(state_dir, &auth).await?;
    let timeout = Duration::from_secs(timeout_s.clamp(1, 300));
    let max_bytes = max_bytes.clamp(1024, 1_048_576);
    let res = run_on_session(&mut session, command, stdin.map(str::as_bytes), timeout, max_bytes).await;
    let _ = session.disconnect(Disconnect::ByApplication, "", "en").await;
    let (exit_code, stdout, stderr, truncated) = res?;
    Ok(json!({
        "status": "ok",
        "target": format!("{}@{}", auth.username.trim(), host_id),
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": truncated,
    }))
}

/// Upload a local file cleanly over SSH stdin (`cat > part && chmod && mv`), needing no SFTP subsystem.
pub async fn ssh_upload(
    state_dir: &str,
    auth: SshAuth,
    local_path: &str,
    remote_path: &str,
    mode: &str,
    timeout_s: u64,
) -> Result<Value, String> {
    let remote = remote_path.trim();
    if !remote.starts_with('/') || remote.contains('\0') {
        return Err("remote_path must be an absolute path without NUL bytes".into());
    }
    let mode = validate_mode(mode)?;
    let meta = fs::metadata(local_path).map_err(|e| format!("stat {local_path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {local_path}"));
    }
    if meta.len() as usize > MAX_UPLOAD_BYTES {
        return Err(format!("file {} exceeds 32 MB SSH upload limit", meta.len()));
    }
    let lp = PathBuf::from(local_path);
    let bytes = tokio::task::spawn_blocking(move || fs::read(&lp))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("read {local_path}: {e}"))?;

    let parent = Path::new(remote).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into());
    let part = format!("{remote}.sgpart.{}", crate::policy::random_hex(4));
    let cmd = format!(
        "mkdir -p {dir} && cat > {part} && chmod {mode} {part} && mv -f {part} {dest}",
        dir = shell_quote(&parent),
        part = shell_quote(&part),
        dest = shell_quote(remote),
    );
    let (mut session, host_id) = connect_session(state_dir, &auth).await?;
    let timeout = Duration::from_secs(timeout_s.clamp(5, 300));
    let res = run_on_session(&mut session, &cmd, Some(&bytes), timeout, 32 * 1024).await;
    let _ = session.disconnect(Disconnect::ByApplication, "", "en").await;
    let (code, _out, err, _) = res?;
    if code != 0 {
        return Err(format!("ssh_upload remote write failed (exit {code}): {}", err.trim()));
    }
    Ok(json!({
        "status": "ok",
        "target": format!("{}@{}", auth.username.trim(), host_id),
        "local_path": Path::new(local_path).to_string_lossy(),
        "remote_path": remote,
        "bytes": bytes.len(),
        "mode": mode,
    }))
}

/// Build the POSIX sh snapshot + on-router rollback script used by `ssh_guarded_openwrt`.
pub fn build_guard_arm_script(id: &str, files: &[String], reload: &str, timeout_s: u64) -> Result<String, String> {
    if files.is_empty() {
        return Err("files list cannot be empty".into());
    }
    for f in files {
        if !f.starts_with('/') || f.contains('\0') {
            return Err(format!("invalid remote config path: {f}"));
        }
    }
    let dir = format!("/tmp/.sg-guard-{id}");
    let mut s = String::new();
    s.push_str("set -e\n");
    s.push_str(&format!("D={}\n", shell_quote(&dir)));
    s.push_str("mkdir -p \"$D/files\"\n");
    s.push_str("cat > \"$D/restore.sh\" <<'__SG_RESTORE_EOF__'\n#!/bin/sh\n");
    for (idx, f) in files.iter().enumerate() {
        let qf = shell_quote(f);
        let qparent = shell_quote(&Path::new(f).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into()));
        let backup = format!("{dir}/files/{idx}");
        s.push_str(&format!(
            "if [ -f {bak} ]; then mkdir -p {par} && cp -f {bak} {qf}; else rm -f {qf}; fi\n",
            bak = shell_quote(&backup),
            par = qparent,
        ));
    }
    s.push_str(&format!("rm -rf {}\n", shell_quote(&dir)));
    if !reload.trim().is_empty() {
        s.push_str(reload);
        s.push('\n');
    }
    s.push_str("__SG_RESTORE_EOF__\n");
    for (idx, f) in files.iter().enumerate() {
        let backup = format!("{dir}/files/{idx}");
        s.push_str(&format!(
            "[ -f {qf} ] && cp -f {qf} {bak} || true\n",
            qf = shell_quote(f),
            bak = shell_quote(&backup),
        ));
    }
    s.push_str("chmod +x \"$D/restore.sh\" && : > \"$D/ARMED\"\n");
    // Detach background watchdog cleanly with all 3 standard FDs redirected so SSH exec exits immediately.
    s.push_str(&format!(
        "( sleep {timeout_s}; if [ -f \"$D/ARMED\" ]; then sh \"$D/restore.sh\"; fi ) </dev/null >/tmp/sg-guard-{id}.log 2>&1 &\n"
    ));
    s.push_str("echo ARMED\n");
    Ok(s)
}

pub fn default_openwrt_files() -> Vec<String> {
    OPENWRT_DEFAULT_FILES.iter().map(|s| (*s).to_string()).collect()
}

#[cfg(test)]
pub fn default_openwrt_reload() -> String {
    OPENWRT_DEFAULT_RELOAD.to_string()
}

/// Apply/keep/rollback/status an OpenWrt config change over SSH with a router-local dead-man timer.
pub async fn ssh_guarded_openwrt(
    state_dir: &str,
    auth: SshAuth,
    action: &str,
    guard_id: Option<&str>,
    command: Option<&str>,
    files: Vec<String>,
    reload: Option<&str>,
    timeout_s: u64,
    max_bytes: usize,
) -> Result<Value, String> {
    let action = action.trim();
    let (mut session, host_id) = connect_session(state_dir, &auth).await?;
    let target = format!("{}@{}", auth.username.trim(), host_id);
    let max_bytes = max_bytes.clamp(1024, 1_048_576);

    let res: Result<Value, String> = async {
        match action {
            "apply" => {
                let cmd = command.map(str::trim).filter(|s| !s.is_empty()).ok_or("command is required for action=apply")?;
                let timeout = timeout_s.clamp(15, 900);
                let id = crate::policy::random_hex(6);
                let files = if files.is_empty() { default_openwrt_files() } else { files };
                let reload_cmd = reload.unwrap_or(OPENWRT_DEFAULT_RELOAD);
                let arm_script = build_guard_arm_script(&id, &files, reload_cmd, timeout)?;
                let (arm_code, _arm_out, arm_err, _) =
                    run_on_session(&mut session, "sh -s", Some(arm_script.as_bytes()), Duration::from_secs(20), 16 * 1024).await?;
                if arm_code != 0 {
                    return Err(format!("failed to arm OpenWrt rollback snapshot (exit {arm_code}): {}", arm_err.trim()));
                }
                let run_res = run_on_session(&mut session, cmd, None, Duration::from_secs(timeout.min(60)), max_bytes).await;
                match run_res {
                    Ok((code, stdout, stderr, truncated)) => Ok(json!({
                        "status": "ok",
                        "target": target,
                        "action": "apply",
                        "guard_id": id,
                        "armed": true,
                        "rollback_in_s": timeout,
                        "files": files,
                        "exit_code": code,
                        "stdout": stdout,
                        "stderr": stderr,
                        "truncated": truncated,
                        "next": "Verify connectivity now, then call ssh_guarded_openwrt with action='keep' and this guard_id (or wait for automatic router-side rollback).",
                    })),
                    Err(e) => Ok(json!({
                        "status": "ok",
                        "target": target,
                        "action": "apply",
                        "guard_id": id,
                        "armed": true,
                        "rollback_in_s": timeout,
                        "warning": format!("SSH command connection interrupted ({e}); router-local watchdog remains armed and will restore backed up files in <= {timeout}s."),
                    })),
                }
            }
            "keep" => {
                let id = guard_id.map(str::trim).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or("valid hex guard_id is required for action=keep")?;
                let dir = format!("/tmp/.sg-guard-{id}");
                let cmd = format!("if [ -d {d} ]; then rm -rf {d} && echo KEPT; else echo MISSING; fi", d = shell_quote(&dir));
                let (code, stdout, stderr, _) = run_on_session(&mut session, &cmd, None, Duration::from_secs(15), 8192).await?;
                Ok(json!({
                    "status": "ok",
                    "target": target,
                    "action": "keep",
                    "guard_id": id,
                    "kept": stdout.contains("KEPT"),
                    "exit_code": code,
                    "stdout": stdout.trim(),
                    "stderr": stderr.trim(),
                }))
            }
            "rollback" => {
                let id = guard_id.map(str::trim).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or("valid hex guard_id is required for action=rollback")?;
                let dir = format!("/tmp/.sg-guard-{id}");
                let cmd = format!(
                    "if [ -f {d}/restore.sh ]; then sh {d}/restore.sh && echo ROLLED_BACK; else echo ALREADY_CONSUMED; fi",
                    d = shell_quote(&dir)
                );
                let (code, stdout, stderr, _) = run_on_session(&mut session, &cmd, None, Duration::from_secs(30), 16 * 1024).await?;
                Ok(json!({
                    "status": "ok",
                    "target": target,
                    "action": "rollback",
                    "guard_id": id,
                    "rolled_back": stdout.contains("ROLLED_BACK"),
                    "exit_code": code,
                    "stdout": stdout.trim(),
                    "stderr": stderr.trim(),
                }))
            }
            "status" => {
                let cmd = "for d in /tmp/.sg-guard-*; do [ -d \"$d\" ] && echo \"$d armed=$([ -f \"$d/ARMED\" ] && echo 1 || echo 0)\"; done; true";
                let (code, stdout, stderr, _) = run_on_session(&mut session, cmd, None, Duration::from_secs(15), 16 * 1024).await?;
                Ok(json!({
                    "status": "ok",
                    "target": target,
                    "action": "status",
                    "exit_code": code,
                    "guards": stdout.trim(),
                    "stderr": stderr.trim(),
                }))
            }
            other => Err(format!("unknown ssh_guarded_openwrt action '{other}'; expected apply | keep | rollback | status")),
        }
    }
    .await;

    let _ = session.disconnect(Disconnect::ByApplication, "", "en").await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_tofu_and_mismatch_rejected() {
        let dir = std::env::temp_dir().join(format!("sg-ssh-kh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let kh = dir.join("ssh_known_hosts");

        // First connect records fingerprint
        verify_or_record_host_key(&kh, "192.168.1.1:22", "SHA256:aaa", None, false).unwrap();
        verify_or_record_host_key(&kh, "192.168.1.1:22", "SHA256:aaa", Some("SHA256:aaa"), false).unwrap();

        // Expected mismatch rejected before recording
        assert!(verify_or_record_host_key(&kh, "192.168.1.2:22", "SHA256:bbb", Some("SHA256:other"), false).is_err());

        // Key change rejected unless explicitly accepted
        let err = verify_or_record_host_key(&kh, "192.168.1.1:22", "SHA256:evil", None, false).unwrap_err();
        assert!(err.contains("CHANGED"));
        verify_or_record_host_key(&kh, "192.168.1.1:22", "SHA256:new", None, true).unwrap();
        verify_or_record_host_key(&kh, "192.168.1.1:22", "SHA256:new", None, false).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mode_and_arm_script_generation() {
        assert_eq!(validate_mode("0644").unwrap(), "0644");
        assert!(validate_mode("644;id").is_err());
        let s = build_guard_arm_script("abc123", &default_openwrt_files(), &default_openwrt_reload(), 120).unwrap();
        assert!(s.contains("/tmp/.sg-guard-abc123"));
        assert!(s.contains("sleep 120; if [ -f \"$D/ARMED\" ]"));
        assert!(s.contains("'</dev/null'") == false && s.contains("</dev/null >/tmp/sg-guard-abc123.log 2>&1 &"));
        assert!(build_guard_arm_script("abc", &["relative/path".into()], "", 60).is_err());
    }
}
