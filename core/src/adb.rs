//! Pure-Rust ADB client (`feature = "adb"`): supports both Android 11+ wireless debugging
//! (`adb_pair` via SPAKE2 + `STLS` TLS 1.3) and legacy TCP/IP `:5555` (`CNXN`/`AUTH` RSA).
//! Talks directly over TCP without spawning an external `adb` binary or `adb server` daemon.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libadb::keys::rsa::rand_core::OsRng;
use libadb::keys::{store, AdbKey, KeyName};
use libadb::pairing::pair;
use libadb::sync::{self, FileMode};
use libadb::tls::{TlsClientConfig, TlsIdentity};
use libadb::transport::tls::MaybeTls;
use libadb::{exec, shell, Connection, ConnectionConfig, Error as AdbError, Feature, HostBanner, TokioTcp};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_PUSH_BYTES: usize = 64 * 1024 * 1024;
const SYNC_BUF_LEN: usize = 66_000;

/// Cached RSA host key and pre-signed TLS client config so repeated ADB calls avoid re-signing.
pub struct AdbKeySlot {
    pub dir: PathBuf,
    key: Mutex<AdbKey>,
    tls: TlsClientConfig,
}

#[derive(Default)]
pub struct AdbState {
    slot: Option<Arc<AdbKeySlot>>,
}

/// Prefer `$HOME/.android` if an `adbkey` already exists there; otherwise store inside `<state_dir>/adb`.
pub fn resolve_key_dir(state_dir: &str) -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let std_dir = PathBuf::from(home).join(".android");
        if std_dir.join("adbkey").is_file() {
            return std_dir;
        }
    }
    if !state_dir.trim().is_empty() {
        return PathBuf::from(state_dir).join("adb");
    }
    PathBuf::from(crate::platform::home()).join(".android")
}

async fn get_key_slot(cache: &Mutex<AdbState>, state_dir: &str) -> Result<Arc<AdbKeySlot>, String> {
    get_key_slot_in(cache, resolve_key_dir(state_dir)).await
}

async fn get_key_slot_in(cache: &Mutex<AdbState>, dir: PathBuf) -> Result<Arc<AdbKeySlot>, String> {
    {
        let guard = cache.lock().await;
        if let Some(slot) = &guard.slot {
            if slot.dir == dir {
                return Ok(slot.clone());
            }
        }
    }
    let built_dir = dir.clone();
    let slot = tokio::task::spawn_blocking(move || -> Result<Arc<AdbKeySlot>, String> {
        if !built_dir.exists() {
            if let Some(p) = built_dir.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            if let Err(e) = crate::platform::create_private_dir(&built_dir) {
                if e.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(format!("creating adb key dir {}: {e}", built_dir.display()));
                }
            }
        }
        let name = KeyName::new("shellgate@android").map_err(|e| format!("adb key name: {e}"))?;
        seed_key_without_hardlink(&built_dir, name.clone())?;
        let key = store::load_or_generate(&built_dir, &mut OsRng, name)
            .map_err(|e| format!("loading adb host key in {}: {e}", built_dir.display()))?;
        let identity = TlsIdentity::from_key(&key, &mut OsRng)
            .map_err(|e| format!("signing adb TLS identity: {e}"))?;
        let tls = TlsClientConfig::adb(&identity)
            .map_err(|e| format!("building adb TLS config: {e}"))?;
        Ok(Arc::new(AdbKeySlot {
            dir: built_dir,
            key: Mutex::new(key),
            tls,
        }))
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut guard = cache.lock().await;
    guard.slot = Some(slot.clone());
    Ok(slot)
}

/// libadb publishes a new `adbkey` with `hard_link()`, which SELinux denies to Android
/// apps (EACCES). Write the key pair ourselves (create_new, 0600) so `load_or_generate`
/// only ever adopts an existing file.
fn seed_key_without_hardlink(dir: &Path, name: KeyName<'_>) -> Result<(), String> {
    use std::io::Write;
    let private = dir.join("adbkey");
    if private.exists() {
        return Ok(());
    }
    let key = AdbKey::generate(&mut OsRng, name).map_err(|e| format!("generating adb key: {e}"))?;
    let pem = key.to_pkcs8_pem().map_err(|e| format!("encoding adb key: {e}"))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&private) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(pem.as_bytes()).and_then(|_| f.sync_all()) {
                let _ = std::fs::remove_file(&private);
                return Err(format!("writing {}: {e}", private.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(format!("creating {}: {e}", private.display())),
    }
    let public = dir.join("adbkey.pub");
    if !public.exists() {
        std::fs::write(&public, key.public_key_line())
            .map_err(|e| format!("writing {}: {e}", public.display()))?;
    }
    Ok(())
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

pub fn validate_pair_code(code: &str) -> Result<&str, String> {
    let c = code.trim();
    if c.len() != 6 || !c.bytes().all(|b| b.is_ascii_digit()) {
        return Err("pairing code must be exactly 6 ASCII digits".into());
    }
    Ok(c)
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn truncate_bytes(mut data: Vec<u8>, max_bytes: usize) -> (String, bool) {
    let truncated = data.len() > max_bytes;
    if truncated {
        data.truncate(max_bytes);
    }
    (String::from_utf8_lossy(&data).into_owned(), truncated)
}

fn format_adb_err<E: std::fmt::Display>(action: &str, err: AdbError<E>, host: &str, port: u16) -> String {
    let raw = err.to_string();
    let lower = raw.to_lowercase();
    if lower.contains("tls") && (lower.contains("not trusted") || lower.contains("closed before")) {
        format!(
            "{action} failed ({host}:{port}): {raw}. Pair first with adb_pair (Android 11+ wireless debugging) or accept the USB/TCP RSA debugging prompt on the device."
        )
    } else {
        format!("{action} failed ({host}:{port}): {raw}")
    }
}

async fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<MaybeTls<TokioTcp>, String> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| format!("TCP connect timed out for {host}:{port}"))?
        .map_err(|e| format!("TCP connect failed for {host}:{port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    Ok(MaybeTls::plain(TokioTcp::new(stream)))
}

async fn connect_adb(
    cache: &Mutex<AdbState>,
    state_dir: &str,
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<Connection<MaybeTls<TokioTcp>>, String> {
    let slot = get_key_slot(cache, state_dir).await?;
    let transport = connect_tcp(host, port, connect_timeout).await?;
    let banner = HostBanner::Features(&[
        Feature::ShellV2,
        Feature::StatV2,
        Feature::LsV2,
        Feature::SendrecvV2,
    ]);
    let mut key = slot.key.lock().await;
    tokio::time::timeout(
        connect_timeout,
        Connection::connect_tls(transport, &mut *key, banner, ConnectionConfig::new(), &slot.tls),
    )
    .await
    .map_err(|_| format!("ADB handshake timed out for {host}:{port} (check authorization prompt on target screen)"))?
    .map_err(|e| format_adb_err("ADB connect", e, host, port))
}

/// Pair with an Android 11+ device via its 6-digit Wireless Debugging pairing code.
pub async fn adb_pair(
    cache: &Mutex<AdbState>,
    state_dir: &str,
    host: &str,
    port: u16,
    code: &str,
    timeout_s: u64,
) -> Result<Value, String> {
    let host = validate_host_port(host, port)?;
    let code = validate_pair_code(code)?;
    let timeout = Duration::from_secs(timeout_s.clamp(5, 60));
    let slot = get_key_slot(cache, state_dir).await?;
    let mut transport = connect_tcp(&host, port, Duration::from_secs(10)).await?;
    let key = slot.key.lock().await;
    let paired = tokio::time::timeout(timeout, pair(&mut transport, &slot.tls, &*key, code, &mut OsRng))
        .await
        .map_err(|_| format!("adb_pair timed out connecting to {host}:{port}"))?
        .map_err(|e| format!("adb_pair failed ({host}:{port}): {e}"))?;
    Ok(json!({
        "status": "ok",
        "host": host,
        "port": port,
        "paired": true,
        "device_guid": paired.guid.trim(),
        "key_dir": slot.dir.display().to_string(),
    }))
}

/// Run a shell command over ADB (automatically prefers shell_v2 and falls back to legacy shell v1).
pub async fn adb_shell(
    cache: &Mutex<AdbState>,
    state_dir: &str,
    host: &str,
    port: u16,
    command: &str,
    timeout_s: u64,
    max_bytes: usize,
) -> Result<Value, String> {
    let host = validate_host_port(host, port)?;
    if command.trim().is_empty() {
        return Err("command is required".into());
    }
    let total_timeout = Duration::from_secs(timeout_s.clamp(1, 300));
    let max_bytes = max_bytes.clamp(1024, 1_048_576);
    let mut conn = connect_adb(cache, state_dir, &host, port, Duration::from_secs(12)).await?;
    let banner = String::from_utf8_lossy(conn.device_banner()).into_owned();
    let supports_v2 = conn.require_feature(Feature::ShellV2).is_ok();

    if supports_v2 {
        let mut rx = vec![0u8; 64 * 1024];
        let out = tokio::time::timeout(total_timeout, shell::v2::exec(&mut conn, command, &mut rx))
            .await
            .map_err(|_| format!("adb_shell timed out after {timeout_s}s"))?
            .map_err(|e| format_adb_err("adb_shell", e, &host, port))?;
        let (stdout, out_trunc) = truncate_bytes(out.stdout, max_bytes);
        let (stderr, err_trunc) = truncate_bytes(out.stderr, max_bytes);
        Ok(json!({
            "status": "ok",
            "host": host,
            "port": port,
            "protocol": "shell_v2",
            "exit_code": out.exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": out_trunc || err_trunc,
            "device_banner": banner,
        }))
    } else {
        let mut dest_buf = vec![0u8; command.len() + 16];
        let mut sh = tokio::time::timeout(total_timeout, shell::v1::open(&mut conn, command, &mut dest_buf))
            .await
            .map_err(|_| format!("adb_shell open timed out after {timeout_s}s"))?
            .map_err(|e| format_adb_err("adb_shell", e, &host, port))?;
        let mut out: Vec<u8> = vec![];
        let mut truncated = false;
        let mut chunk = [0u8; 16 * 1024];
        let read_res = tokio::time::timeout(total_timeout, async {
            loop {
                match sh.read(&mut chunk).await {
                    Ok(0) => {}
                    Ok(n) => {
                        let room = max_bytes.saturating_sub(out.len());
                        if n > room {
                            out.extend_from_slice(&chunk[..room]);
                            truncated = true;
                            let _ = sh.close().await;
                            break Ok(());
                        }
                        out.extend_from_slice(&chunk[..n]);
                    }
                    Err(AdbError::ChannelClosed) => break Ok(()),
                    Err(e) => break Err(format_adb_err("adb_shell read", e, &host, port)),
                }
            }
        })
        .await
        .map_err(|_| format!("adb_shell timed out after {timeout_s}s"))?;
        read_res?;
        Ok(json!({
            "status": "ok",
            "host": host,
            "port": port,
            "protocol": "shell_v1",
            "stdout": String::from_utf8_lossy(&out).into_owned(),
            "stderr": "",
            "truncated": truncated,
            "device_banner": banner,
        }))
    }
}

/// Capture a PNG screenshot over ADB `exec:screencap -p` (raw PTY, no CRLF mangling).
pub async fn adb_screencap(
    cache: &Mutex<AdbState>,
    state_dir: &str,
    host: &str,
    port: u16,
    timeout_s: u64,
    max_bytes: usize,
) -> Result<Value, String> {
    let host = validate_host_port(host, port)?;
    let total_timeout = Duration::from_secs(timeout_s.clamp(3, 60));
    let max_bytes = max_bytes.clamp(65_536, 8 * 1024 * 1024);
    let mut conn = connect_adb(cache, state_dir, &host, port, Duration::from_secs(12)).await?;
    let mut dest_buf = [0u8; 64];
    let mut ch = tokio::time::timeout(total_timeout, exec::open(&mut conn, "screencap -p", &mut dest_buf))
        .await
        .map_err(|_| format!("adb_screencap timed out after {timeout_s}s"))?
        .map_err(|e| format_adb_err("adb_screencap", e, &host, port))?;

    let mut png: Vec<u8> = vec![];
    let mut chunk = [0u8; 32 * 1024];
    tokio::time::timeout(total_timeout, async {
        loop {
            match ch.read(&mut chunk).await {
                Ok(0) => {}
                Ok(n) => {
                    if png.len() + n > max_bytes {
                        let _ = ch.close().await;
                        return Err(format!("screenshot exceeded {max_bytes} bytes limit"));
                    }
                    png.extend_from_slice(&chunk[..n]);
                }
                Err(AdbError::ChannelClosed) => return Ok(()),
                Err(e) => return Err(format_adb_err("adb_screencap read", e, &host, port)),
            }
        }
    })
    .await
    .map_err(|_| format!("adb_screencap timed out after {timeout_s}s"))??;

    if !png.starts_with(PNG_MAGIC) {
        let preview = String::from_utf8_lossy(&png[..png.len().min(300)]);
        return Err(format!("target did not return valid PNG data: {preview}"));
    }
    Ok(json!({
        "status": "ok",
        "host": host,
        "port": port,
        "bytes": png.len(),
        "_image": {"data": crate::lan::b64(&png), "mimeType": "image/png"},
    }))
}

/// Push a local file (validated by caller's policy check) to an ADB target, optionally installing APK.
pub async fn adb_push(
    cache: &Mutex<AdbState>,
    state_dir: &str,
    host: &str,
    port: u16,
    local_path: &str,
    remote_path: &str,
    install: bool,
    timeout_s: u64,
) -> Result<Value, String> {
    let host = validate_host_port(host, port)?;
    let remote_path = remote_path.trim();
    if !remote_path.starts_with('/') || remote_path.contains('\0') {
        return Err("remote_path must be an absolute path without NUL bytes".into());
    }
    let meta = std::fs::metadata(local_path).map_err(|e| format!("stat {local_path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: {local_path}"));
    }
    if meta.len() as usize > MAX_PUSH_BYTES {
        return Err(format!("file {} exceeds 64 MB ADB push cap", meta.len()));
    }
    let lp = PathBuf::from(local_path);
    let data = tokio::task::spawn_blocking(move || std::fs::read(&lp))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("read {local_path}: {e}"))?;

    let timeout = Duration::from_secs(timeout_s.clamp(5, 300));
    let mtime = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0);
    let mut conn = connect_adb(cache, state_dir, &host, port, Duration::from_secs(12)).await?;
    {
        let mut buf = vec![0u8; SYNC_BUF_LEN];
        let mut session = tokio::time::timeout(timeout, sync::open(&mut conn, &mut buf))
            .await
            .map_err(|_| format!("adb_push sync open timed out for {host}:{port}"))?
            .map_err(|e| format_adb_err("adb_push sync open", e, &host, port))?;
        tokio::time::timeout(timeout, session.send(remote_path, FileMode(0o100644), mtime, &data))
            .await
            .map_err(|_| format!("adb_push send timed out after {timeout_s}s"))?
            .map_err(|e| format_adb_err("adb_push send", e, &host, port))?;
        let _ = session.quit().await;
    }

    let mut out = json!({
        "status": "ok",
        "host": host,
        "port": port,
        "local_path": Path::new(local_path).to_string_lossy(),
        "remote_path": remote_path,
        "bytes": data.len(),
    });
    if install {
        let cmd = format!("pm install -r -t {}", shell_quote(remote_path));
        let supports_v2 = conn.require_feature(Feature::ShellV2).is_ok();
        let install_text = if supports_v2 {
            let mut rx = vec![0u8; 32 * 1024];
            let r = tokio::time::timeout(timeout, shell::v2::exec(&mut conn, &cmd, &mut rx))
                .await
                .map_err(|_| "pm install timed out".to_string())?
                .map_err(|e| format_adb_err("pm install", e, &host, port))?;
            out["install_exit_code"] = json!(r.exit_code);
            format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr))
        } else {
            let mut db = vec![0u8; cmd.len() + 16];
            let n = tokio::time::timeout(timeout, shell::v1::exec(&mut conn, &cmd, &mut db))
                .await
                .map_err(|_| "pm install timed out".to_string())?
                .map_err(|e| format_adb_err("pm install", e, &host, port))?;
            String::from_utf8_lossy(&db[..n]).into_owned()
        };
        out["install_output"] = json!(install_text.trim());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_code_validation() {
        assert_eq!(validate_pair_code("123456").unwrap(), "123456");
        assert_eq!(validate_pair_code(" 000999 ").unwrap(), "000999");
        assert!(validate_pair_code("12345").is_err());
        assert!(validate_pair_code("1234567").is_err());
        assert!(validate_pair_code("12ab56").is_err());
    }

    #[test]
    fn shell_quote_safe() {
        assert_eq!(shell_quote("/data/local/tmp/a'b.apk"), "'/data/local/tmp/a'\\''b.apk'");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn persistent_adb_key_slot_and_connect_error() {
        let dir = std::env::temp_dir().join(format!("sg-adb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_str = dir.to_string_lossy().to_string();
        let cache = Mutex::new(AdbState::default());

        let s1 = get_key_slot_in(&cache, dir.clone()).await.unwrap();
        let wire1 = s1.key.lock().await.public_key_wire().to_vec();
        assert!(s1.dir.join("adbkey").is_file());

        // New cache loading from the same dir must yield the exact same RSA public key.
        let cache2 = Mutex::new(AdbState::default());
        let s2 = get_key_slot_in(&cache2, dir.clone()).await.unwrap();
        let wire2 = s2.key.lock().await.public_key_wire().to_vec();
        assert_eq!(wire1, wire2);

        // Unbound port fails fast cleanly without panicking.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let free_port = l.local_addr().unwrap().port();
        drop(l);
        assert!(adb_shell(&cache, &state_str, "127.0.0.1", free_port, "id", 2, 4096).await.is_err());
        assert!(adb_push(&cache, &state_str, "127.0.0.1", free_port, "/tmp/no", "relative/path", false, 5).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
