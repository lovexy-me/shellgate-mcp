//! Ventoy stick management: find the data partition, list / download / remove images,
//! read and write `ventoy/ventoy.json`. Nothing here goes through a shell.

use std::fs;
#[cfg(feature = "download")]
use std::io::Read;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
#[cfg(feature = "download")]
use sha2::{Digest, Sha256};

use crate::platform;

pub const LABEL: &str = "Ventoy";
pub const EFI_LABEL: &str = "VTOYEFI";
pub const IMAGE_EXTS: &[&str] = &["iso", "wim", "img", "vhd", "vhdx", "efi", "vtoy"];
pub const CONFIG_REL: &str = "ventoy/ventoy.json";
const PARTIAL_EXT: &str = "sgdownload";
#[cfg_attr(not(feature = "download"), allow(dead_code))]
const FAT32_MAX: u64 = 4 * 1024 * 1024 * 1024 - 1;

#[derive(Clone, Debug)]
pub struct Root {
    pub path: String,
    pub source: String,
    pub device: String,
    pub fs_type: String,
}

fn fs_type_of(path: &str) -> (String, String) {
    let key = platform::path_key(path);
    let mut best: Option<platform::Volume> = None;
    for v in platform::volumes() {
        let r = platform::path_key(&v.root);
        if crate::policy::within(&key, &r) && best.as_ref().map(|b| b.root.len() < v.root.len()).unwrap_or(true) {
            best = Some(v);
        }
    }
    best.map(|v| (v.fs_type, v.device)).unwrap_or_default()
}

/// Find the Ventoy data partition. `configured` (SHELLGATE_VENTOY_ROOT / VENTOY_ROOT) wins;
/// otherwise the mounted volume labelled "Ventoy" (Linux: /dev/disk/by-label, Windows: drive label).
pub fn find_root(configured: &str) -> Result<Root, String> {
    let configured = configured.trim();
    if !configured.is_empty() {
        let p = Path::new(configured);
        if !p.is_dir() {
            return Err(format!("configured Ventoy root does not exist or is not a directory: {configured}"));
        }
        let path = crate::policy::resolve(configured).unwrap_or_else(|| configured.to_string());
        let (fs_type, device) = fs_type_of(&path);
        return Ok(Root { path, source: "config".into(), device, fs_type });
    }
    let vols = platform::volumes();
    if let Some(v) = vols.iter().find(|v| v.label.eq_ignore_ascii_case(LABEL)) {
        return Ok(Root { path: v.root.clone(), source: "label".into(), device: v.device.clone(), fs_type: v.fs_type.clone() });
    }
    #[cfg(unix)]
    {
        // labelled but not mounted?
        if let Some((_, dev)) = platform::labeled_devices().into_iter().find(|(l, _)| l.eq_ignore_ascii_case(LABEL)) {
            return Err(format!("Ventoy partition {dev} is not mounted; call ventoy_info with mount=true \
                                (mounts it at /mnt/ventoy) or set ventoy_root in the config"));
        }
    }
    Err("no Ventoy partition found (no mounted volume labelled \"Ventoy\"); plug in the stick or set ventoy_root in the config".into())
}

/// Linux: mount the labelled partition at /mnt/ventoy (no shell; uses `mount`).
#[cfg(unix)]
pub fn mount_args() -> Option<(String, Vec<String>)> {
    let (_, dev) = platform::labeled_devices().into_iter().find(|(l, _)| l.eq_ignore_ascii_case(LABEL))?;
    Some((dev, vec!["/mnt/ventoy".into()]))
}

/// Ventoy version from the VTOYEFI partition's grub.cfg, when that partition is reachable.
pub fn version(root: &Root) -> Option<String> {
    let mut cands: Vec<PathBuf> = vec![];
    for v in platform::volumes() {
        if v.label.eq_ignore_ascii_case(EFI_LABEL) {
            cands.push(Path::new(&v.root).join("grub").join("grub.cfg"));
        }
    }
    // some setups copy ventoy_version next to ventoy.json
    cands.push(Path::new(&root.path).join("ventoy").join("ventoy_version"));
    for c in cands {
        let Ok(text) = fs::read_to_string(&c) else { continue };
        for line in text.lines() {
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("set VENTOY_VERSION=") {
                return Some(rest.trim_matches(['"', '\'']).to_string());
            }
            if c.file_name().map(|n| n == "ventoy_version").unwrap_or(false) && !l.is_empty() {
                return Some(l.to_string());
            }
        }
    }
    None
}

pub fn info(root: &Root) -> Value {
    let (total, free) = platform::disk_space(&root.path).unwrap_or((0, 0));
    let cfg = Path::new(&root.path).join(CONFIG_REL);
    json!({
        "status": "ok",
        "root": root.path,
        "found_by": root.source,
        "device": root.device,
        "filesystem": root.fs_type,
        "total_bytes": total,
        "free_bytes": free,
        "total_gb": gb(total),
        "free_gb": gb(free),
        "ventoy_version": version(root),
        "ventoy_json": platform::clean_display(&cfg),
        "ventoy_json_exists": cfg.is_file(),
        "fat32_4gb_limit": is_fat32(&root.fs_type),
    })
}

fn gb(b: u64) -> f64 {
    (b as f64 / 1e9 * 100.0).round() / 100.0
}

fn is_fat32(fs_type: &str) -> bool {
    matches!(fs_type.to_lowercase().as_str(), "vfat" | "fat32" | "fat" | "msdos")
}

pub fn is_image(name: &str) -> bool {
    Path::new(name).extension().map(|e| IMAGE_EXTS.contains(&e.to_string_lossy().to_lowercase().as_str())).unwrap_or(false)
}

/// A path relative to the Ventoy root: no absolute paths, no `..`, no drive prefixes.
pub fn safe_rel(rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim().trim_start_matches(['/', '\\']);
    if rel.is_empty() {
        return Ok(PathBuf::new());
    }
    let mut out = PathBuf::new();
    for part in rel.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') {
            return Err(format!("path must stay inside the Ventoy partition: {rel}"));
        }
        out.push(part);
    }
    if out.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!("bad relative path: {rel}"));
    }
    Ok(out)
}

fn mtime(m: &fs::Metadata) -> u64 {
    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn rel_display(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| p.to_string_lossy().to_string())
}

/// Every image file under the root (depth-limited), skipping protected paths and system folders.
pub fn list(root: &Root, protected: &dyn Fn(&str) -> bool) -> Value {
    let base = PathBuf::from(&root.path);
    let mut items: Vec<Value> = vec![];
    let mut partial: Vec<Value> = vec![];
    let mut stack = vec![(base.clone(), 0usize)];
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut total: u64 = 0;
    while let Some((dir, depth)) = stack.pop() {
        if Instant::now() > deadline || items.len() >= 5000 {
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let ps = p.to_string_lossy().to_string();
            if protected(&ps) {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if m.is_dir() {
                let low = name.to_lowercase();
                if depth < 8 && low != "system volume information" && low != "$recycle.bin" && !low.starts_with('.') {
                    stack.push((p, depth + 1));
                }
                continue;
            }
            if !m.is_file() {
                continue;
            }
            if name.ends_with(&format!(".{PARTIAL_EXT}")) {
                partial.push(json!({"path": rel_display(&base, &p), "size_bytes": m.len()}));
                continue;
            }
            if !is_image(&name) {
                continue;
            }
            total += m.len();
            items.push(json!({
                "path": rel_display(&base, &p),
                "type": Path::new(&name).extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default(),
                "size_bytes": m.len(),
                "size_gb": gb(m.len()),
                "modified_unix": mtime(&m),
                "modified": rfc3339(mtime(&m)),
            }));
        }
    }
    items.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    let (cap, free) = platform::disk_space(&root.path).unwrap_or((0, 0));
    json!({"status": "ok", "root": root.path, "count": items.len(), "images": items, "images_total_gb": gb(total),
           "free_gb": gb(free), "total_gb": gb(cap), "incomplete_downloads": partial})
}

fn rfc3339(secs: u64) -> String {
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Resolve an image path given relative to the root; must exist, be a file and an image type.
pub fn image_path(root: &Root, rel: &str) -> Result<PathBuf, String> {
    let r = safe_rel(rel)?;
    if r.as_os_str().is_empty() {
        return Err("path is required (relative to the Ventoy partition, e.g. iso/ubuntu.iso)".into());
    }
    let p = Path::new(&root.path).join(&r);
    let m = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", r.display()))?;
    if !m.is_file() {
        return Err(format!("not a regular file: {}", r.display()));
    }
    if !is_image(&p.to_string_lossy()) {
        return Err(format!("not an image file ({}): {}", IMAGE_EXTS.join(", "), r.display()));
    }
    Ok(p)
}

// ---------------------------------------------------------------- ventoy.json

pub fn config_path(root: &Root) -> PathBuf {
    Path::new(&root.path).join("ventoy").join("ventoy.json")
}

pub fn config_get(root: &Root) -> Result<Value, String> {
    let p = config_path(root);
    if !p.is_file() {
        return Ok(json!({"status": "ok", "path": platform::clean_display(&p), "exists": false, "content": null}));
    }
    let text = fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let parsed: Result<Value, _> = serde_json::from_str(text.trim_start_matches('\u{feff}'));
    Ok(json!({
        "status": "ok", "path": platform::clean_display(&p), "exists": true, "text": text,
        "valid_json": parsed.is_ok(),
        "json": parsed.as_ref().ok(),
        "parse_error": parsed.as_ref().err().map(|e| e.to_string()),
    }))
}

/// Validate, back up the old file as `ventoy.json.bak-<UTC timestamp>`, then write atomically.
pub fn config_set(root: &Root, content: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(content).map_err(|e| format!("not valid JSON, nothing written: {e}"))?;
    if !v.is_object() {
        return Err("ventoy.json must be a JSON object at the top level; nothing written".into());
    }
    let p = config_path(root);
    let dir = p.parent().ok_or("bad path")?;
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let mut backup = None;
    if p.is_file() {
        let ts = crate::audit::now_rfc3339().replace([':', '-'], "");
        let mut bak = dir.join(format!("ventoy.json.bak-{ts}"));
        let mut i = 1;
        while bak.exists() {
            bak = dir.join(format!("ventoy.json.bak-{ts}-{i}"));
            i += 1;
        }
        fs::copy(&p, &bak).map_err(|e| format!("backup failed, nothing written: {e}"))?;
        backup = Some(platform::clean_display(&bak));
    }
    let tmp = dir.join(format!(".ventoy.json.{}.sgtmp", crate::policy::random_hex(4)));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &p)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write failed: {e}"));
    }
    let mut out = json!({"status": "ok", "path": platform::clean_display(&p), "bytes": content.len(), "backup": backup});
    let warnings = path_warnings(&v, is_fat32(&root.fs_type));
    if !warnings.is_empty() {
        out["warnings"] = json!(warnings);
    }
    Ok(out)
}

/// A path segment that FAT stores as a bare 8.3 short name (all upper case, no long-name entry).
/// Ventoy's GRUB reads such a name in lower case, so "/ISO/x.iso" in ventoy.json does not match a
/// folder created as "ISO" (tested 2026-11-10, Ventoy 1.1.18: VTOY_DEFAULT_IMAGE was ignored; it worked
/// as "/iso/x.iso" or with VTOY_DEFAULT_SEARCH_ROOT set).
fn fat_short_upper(seg: &str) -> bool {
    let ok = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || "_-~!#$%&'()@^{}".contains(c);
    let (base, ext) = match seg.rsplit_once('.') {
        Some((b, e)) => (b, Some(e)),
        None => (seg, None),
    };
    !base.is_empty()
        && base.len() <= 8
        && base.chars().all(ok)
        && ext.map_or(true, |e| !e.is_empty() && e.len() <= 3 && e.chars().all(ok))
        && seg.chars().any(|c| c.is_ascii_uppercase())
}

/// Warn about paths in ventoy.json that Ventoy will probably not match on a FAT32 stick.
pub fn path_warnings(v: &Value, fat: bool) -> Vec<String> {
    fn walk(v: &Value, key: &str, out: &mut Vec<(String, String)>) {
        match v {
            Value::String(s) if s.starts_with('/') && s.len() > 1 => out.push((key.to_string(), s.clone())),
            Value::Array(a) => a.iter().for_each(|x| walk(x, key, out)),
            Value::Object(o) => o.iter().for_each(|(k, x)| walk(x, k, out)),
            _ => {}
        }
    }
    if !fat {
        return Vec::new();
    }
    let mut paths = Vec::new();
    walk(v, "", &mut paths);
    let search_root = paths.iter().any(|(k, _)| k == "VTOY_DEFAULT_SEARCH_ROOT");
    let mut out = Vec::new();
    for (k, p) in paths {
        if k == "VTOY_DEFAULT_SEARCH_ROOT" || (k == "VTOY_DEFAULT_IMAGE" && search_root) {
            continue;
        }
        let bad: Vec<&str> = p.split('/').filter(|s| fat_short_upper(s)).collect();
        if !bad.is_empty() {
            out.push(format!(
                "{k} \"{p}\": on FAT32 Ventoy sees the upper-case short name(s) {} in lower case, so this path may not match. \
                 Write it in lower case, rename the folder to a name longer than 8 characters, or (for VTOY_DEFAULT_IMAGE) also set VTOY_DEFAULT_SEARCH_ROOT.",
                bad.join(", ")
            ));
        }
    }
    out
}

// ---------------------------------------------------------------- downloads

pub struct Download {
    pub id: String,
    pub url: String,
    pub dest: PathBuf,
    pub started_at: Instant,
    pub started_unix: u64,
    pub bytes: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
    pub state: Mutex<(String, Option<String>, Option<String>)>, // (status, error, sha256)
    pub finished_at: Mutex<Option<Instant>>,
}

impl Download {
    pub fn summary(&self, root: &str) -> Value {
        let (status, error, sha) = self.state.lock().unwrap().clone();
        let bytes = self.bytes.load(Ordering::Relaxed);
        let total = self.total.load(Ordering::Relaxed);
        let end = self.finished_at.lock().unwrap().unwrap_or_else(Instant::now);
        let secs = (end - self.started_at).as_secs_f64().max(0.001);
        json!({
            "task_id": self.id,
            "url": self.url,
            "path": rel_display(Path::new(root), &self.dest),
            "status": status,
            "error": error,
            "sha256": sha,
            "bytes": bytes,
            "total_bytes": if total > 0 { Some(total) } else { None },
            "percent": if total > 0 { Some(((bytes as f64 / total as f64) * 1000.0).round() / 10.0) } else { None },
            "mb_per_s": ((bytes as f64 / 1e6 / secs) * 10.0).round() / 10.0,
            "runtime_s": secs.round(),
            "started_unix": self.started_unix,
        })
    }
    pub fn running(&self) -> bool {
        self.state.lock().unwrap().0 == "running"
    }
    fn finish(&self, status: &str, error: Option<String>, sha: Option<String>) {
        *self.state.lock().unwrap() = (status.into(), error, sha);
        *self.finished_at.lock().unwrap() = Some(Instant::now());
    }
}

/// File name for a download: the given one, else the last URL path segment.
pub fn download_name(url: &str, name: Option<&str>) -> Result<String, String> {
    let n = match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => {
            let no_q = url.split(['?', '#']).next().unwrap_or(url);
            let seg = no_q.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            percent_decode(seg)
        }
    };
    if n.is_empty() || n.contains(['/', '\\', ':', '\0']) || n == "." || n == ".." || n.starts_with('.') {
        return Err(format!("bad file name {n:?}; pass `filename` explicitly"));
    }
    if !is_image(&n) {
        return Err(format!("file name {n:?} is not an image type ({}); pass `filename` explicitly", IMAGE_EXTS.join(", ")));
    }
    Ok(n)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn new_download(id: String, url: String, dest: PathBuf) -> Arc<Download> {
    Arc::new(Download {
        id, url, dest, started_at: Instant::now(),
        started_unix: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        bytes: AtomicU64::new(0), total: AtomicU64::new(0), cancel: AtomicBool::new(false),
        state: Mutex::new(("running".into(), None, None)), finished_at: Mutex::new(None),
    })
}

/// Blocking download into `<dest>.sgdownload`, hashed on the fly; renamed into place only when
/// complete and (if given) the sha256 matches. Any failure removes the partial file.
#[cfg(not(feature = "download"))]
pub fn run_download(d: &Download, _expected_sha: Option<String>, _fs_type: &str, _free: u64) {
    d.finish("failed", Some("this build has no download support (built without the `download` feature)".into()), None);
}

#[cfg(feature = "download")]
pub fn run_download(d: &Download, expected_sha: Option<String>, fs_type: &str, free: u64) {
    let tmp = PathBuf::from(format!("{}.{PARTIAL_EXT}", d.dest.display()));
    let result = (|| -> Result<String, String> {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(30))
            .timeout_read(Duration::from_secs(120))
            .redirects(10)
            .try_proxy_from_env(true)
            .user_agent(concat!("shellgate/", env!("CARGO_PKG_VERSION")))
            .build();
        let resp = agent.get(&d.url).call().map_err(|e| format!("request failed: {e}"))?;
        let len: u64 = resp.header("Content-Length").and_then(|v| v.parse().ok()).unwrap_or(0);
        d.total.store(len, Ordering::Relaxed);
        if len > 0 {
            if len > FAT32_MAX && is_fat32(fs_type) {
                return Err(format!("file is {} bytes but the Ventoy partition is FAT32 (max 4 GiB per file)", len));
            }
            if free > 0 && len + 64 * 1024 * 1024 > free {
                return Err(format!("not enough free space: need {} MB, have {} MB", len / 1_000_000, free / 1_000_000));
            }
        }
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        let mut reader = resp.into_reader();
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut n_total: u64 = 0;
        loop {
            if d.cancel.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let n = reader.read(&mut buf).map_err(|e| format!("download interrupted: {e}"))?;
            if n == 0 {
                break;
            }
            if is_fat32(fs_type) && n_total + n as u64 > FAT32_MAX {
                return Err("file exceeds 4 GiB, which FAT32 cannot store".into());
            }
            f.write_all(&buf[..n]).map_err(|e| format!("write failed: {e}"))?;
            hasher.update(&buf[..n]);
            n_total += n as u64;
            d.bytes.store(n_total, Ordering::Relaxed);
        }
        if len > 0 && n_total != len {
            return Err(format!("incomplete download: got {n_total} of {len} bytes"));
        }
        f.sync_all().map_err(|e| format!("sync failed: {e}"))?;
        drop(f);
        let got: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if let Some(exp) = expected_sha {
            if !got.eq_ignore_ascii_case(&exp) {
                return Err(format!("sha256 mismatch: expected {exp}, got {got}; file deleted"));
            }
        }
        if d.dest.exists() {
            return Err("destination appeared while downloading; not overwritten".into());
        }
        fs::rename(&tmp, &d.dest).map_err(|e| format!("rename failed: {e}"))?;
        Ok(got)
    })();
    match result {
        Ok(sha) => d.finish("done", None, Some(sha)),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            let status = if e == "cancelled" { "cancelled" } else { "failed" };
            d.finish(status, Some(e), None);
        }
    }
}

pub fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rel_paths() {
        assert_eq!(safe_rel("iso/ubuntu.iso").unwrap(), PathBuf::from("iso").join("ubuntu.iso"));
        assert_eq!(safe_rel("/iso\\win.iso").unwrap(), PathBuf::from("iso").join("win.iso"));
        assert!(safe_rel("../etc/passwd").is_err());
        assert!(safe_rel("iso/../../x.iso").is_err());
        assert!(safe_rel("C:\\x.iso").is_err());
        assert_eq!(safe_rel("").unwrap(), PathBuf::new());
    }

    #[test]
    fn names() {
        assert_eq!(download_name("https://x.org/a/ubuntu-24.04.iso?x=1", None).unwrap(), "ubuntu-24.04.iso");
        assert_eq!(download_name("https://x.org/a/My%20Disk.img", None).unwrap(), "My Disk.img");
        assert!(download_name("https://x.org/a/setup.exe", None).is_err());
        assert!(download_name("https://x.org/download", None).is_err());
        assert_eq!(download_name("https://x.org/download", Some("w.iso")).unwrap(), "w.iso");
        assert!(download_name("https://x.org/a.iso", Some("../a.iso")).is_err());
        assert!(is_image("A.VHDX") && is_image("x.vtoy") && !is_image("x.txt"));
        assert!(valid_sha256(&"a".repeat(64)) && !valid_sha256("abc"));
    }

    #[test]
    fn fat_case_warnings() {
        let v = json!({"control": [{"VTOY_DEFAULT_IMAGE": "/ISO/ShellGatePE-amd64.iso"}],
                       "injection": [{"parent": "/ISO", "archive": "/ventoy/shellgate-inject.7z"}]});
        let w = path_warnings(&v, true);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("VTOY_DEFAULT_IMAGE") && w[1].contains("parent"));
        assert!(path_warnings(&v, false).is_empty());
        let ok = json!({"control": [{"VTOY_DEFAULT_SEARCH_ROOT": "/ISO"}, {"VTOY_DEFAULT_IMAGE": "/ISO/a.iso"}],
                        "injection": [{"parent": "/iso", "archive": "/ventoy/x.7z"}, {"image": "/Rescue-ISO/Win11.iso", "archive": "/ventoy/x.7z"}]});
        assert!(path_warnings(&ok, true).is_empty(), "{:?}", path_warnings(&ok, true));
        assert!(fat_short_upper("WIN10.ISO") && !fat_short_upper("Win11.iso") && !fat_short_upper("REALLYLONGNAME"));
    }

    #[test]
    fn config_roundtrip_and_backup() {
        let d = std::env::temp_dir().join(format!("sg-vt-{}", crate::policy::random_hex(4)));
        fs::create_dir_all(&d).unwrap();
        let root = Root { path: d.to_string_lossy().to_string(), source: "test".into(), device: String::new(), fs_type: String::new() };
        assert_eq!(config_get(&root).unwrap()["exists"], false);
        assert!(config_set(&root, "{not json").is_err());
        assert!(config_set(&root, "[1,2]").is_err());
        let r1 = config_set(&root, "{\"control\":[]}").unwrap();
        assert!(r1["backup"].is_null());
        let r2 = config_set(&root, "{\"control\":[{\"VTOY_DEFAULT_MENU_MODE\":\"1\"}]}").unwrap();
        let bak = r2["backup"].as_str().unwrap();
        assert_eq!(fs::read_to_string(bak).unwrap(), "{\"control\":[]}");
        let g = config_get(&root).unwrap();
        assert_eq!(g["valid_json"], true);
        assert_eq!(g["json"]["control"][0]["VTOY_DEFAULT_MENU_MODE"], "1");
        fs::create_dir_all(d.join("iso")).unwrap();
        fs::write(d.join("iso").join("a.iso"), b"1234").unwrap();
        fs::write(d.join("b.txt"), b"x").unwrap();
        fs::write(d.join("c.img.sgdownload"), b"xx").unwrap();
        let l = list(&root, &|_| false);
        assert_eq!(l["count"], 1);
        assert_eq!(l["images"][0]["path"], "iso/a.iso");
        assert_eq!(l["incomplete_downloads"].as_array().unwrap().len(), 1);
        assert!(image_path(&root, "iso/a.iso").is_ok());
        assert!(image_path(&root, "b.txt").is_err());
        assert!(image_path(&root, "../x.iso").is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}

// ---------------------------------------------------------------- boot stick (AI-PE)

/// Volume identifier of an ISO 9660 image (primary volume descriptor, bytes 40..72 of sector 16).
pub fn iso_volume_id(path: &Path) -> Option<String> {
    use std::io::{Seek, SeekFrom};
    let mut f = fs::File::open(path).ok()?;
    let mut b = [0u8; 40];
    f.seek(SeekFrom::Start(16 * 2048)).ok()?;
    std::io::Read::read_exact(&mut f, &mut b[..6]).ok()?;
    if &b[1..6] != b"CD001" { return None; }
    f.seek(SeekFrom::Start(16 * 2048 + 40)).ok()?;
    let mut id = [0u8; 32];
    std::io::Read::read_exact(&mut f, &mut id).ok()?;
    Some(String::from_utf8_lossy(&id).trim().to_string()).filter(|s| !s.is_empty())
}

/// `*.iso` files in a root and up to two folders down (Ventoy keeps images anywhere).
fn isos_under(root: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(root).into_iter().flatten().flatten() {
        let p = e.path();
        let ft = match e.file_type() { Ok(t) => t, Err(_) => continue };
        if ft.is_dir() && depth > 0 {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if !n.starts_with('$') && n != "system volume information" { isos_under(&p, depth - 1, out); }
        } else if ft.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("iso")) {
            out.push(p);
        }
    }
}

/// The stick this PE booted from, among `roots` (root path, volume label) that carry
/// `shellgate/shellgate.env`: the one holding the ISO whose volume id is `boot_id` (the PE build
/// writes its random ISO label to sgpe-id.txt), else the Ventoy stick (ventoy/ventoy.json, then
/// label "Ventoy"), else the first. Returns the root and how it was chosen.
pub fn pick_stick(roots: &[(String, String)], boot_id: Option<&str>) -> Option<(String, &'static str)> {
    let cands: Vec<&(String, String)> = roots.iter().filter(|(r, _)| Path::new(r).join("shellgate").join("shellgate.env").is_file()).collect();
    if let Some(id) = boot_id.map(str::trim).filter(|s| !s.is_empty()) {
        for (r, _) in &cands {
            let mut v = vec![];
            isos_under(Path::new(r), 2, &mut v);
            if v.iter().any(|p| iso_volume_id(p).as_deref() == Some(id)) {
                return Some((r.clone(), "boot-iso"));
            }
        }
    }
    cands.iter().find(|(r, _)| Path::new(r).join(CONFIG_REL).is_file()).map(|(r, _)| (r.clone(), "ventoy-json"))
        .or_else(|| cands.iter().find(|(_, l)| l.eq_ignore_ascii_case(LABEL)).map(|(r, _)| (r.clone(), "ventoy-label")))
        .or_else(|| cands.first().map(|(r, _)| (r.clone(), "first")))
}

/// `pick_stick` over the mounted volumes, with the boot id from `%SystemRoot%\System32\sgpe-id.txt`.
pub fn boot_stick() -> Option<(String, &'static str)> {
    let id = std::env::var("SystemRoot").ok().and_then(|r| fs::read_to_string(Path::new(&r).join("System32").join("sgpe-id.txt")).ok());
    let roots: Vec<(String, String)> = platform::volumes().into_iter().map(|v| (v.root, v.label)).collect();
    pick_stick(&roots, id.as_deref())
}

#[cfg(test)]
mod stick_tests {
    use super::*;

    fn fake(dir: &Path, iso: Option<(&str, &str)>, env: bool, vjson: bool) {
        fs::create_dir_all(dir).unwrap();
        if env { fs::create_dir_all(dir.join("shellgate")).unwrap(); fs::write(dir.join("shellgate/shellgate.env"), "token=x\n").unwrap(); }
        if vjson { fs::create_dir_all(dir.join("ventoy")).unwrap(); fs::write(dir.join("ventoy/ventoy.json"), "{}").unwrap(); }
        if let Some((rel, id)) = iso {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let mut b = vec![0u8; 17 * 2048];
            b[16 * 2048] = 1;
            b[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
            let mut idb = [b' '; 32];
            idb[..id.len()].copy_from_slice(id.as_bytes());
            b[16 * 2048 + 40..16 * 2048 + 72].copy_from_slice(&idb);
            fs::write(p, b).unwrap();
        }
    }

    #[test]
    fn boot_iso_beats_ventoy_and_order() {
        let t = std::env::temp_dir().join(format!("sgstick-{}", crate::policy::random_hex(4)));
        let (c, d, e) = (t.join("c"), t.join("d"), t.join("e"));
        fake(&c, None, true, false);                                    // old folder on the hard disk
        fake(&d, Some(("iso/pe.iso", "SGPE_OTHER")), true, true);       // another Ventoy stick
        fake(&e, Some(("tools/pe/ShellGatePE.iso", "SGPE_1A2B3C4D")), true, false); // the one we booted
        let roots: Vec<(String, String)> = [(&c, "OS"), (&d, "Ventoy"), (&e, "USB")].iter().map(|(p, l)| (p.to_string_lossy().to_string(), l.to_string())).collect();
        assert_eq!(pick_stick(&roots, Some("SGPE_1A2B3C4D\r\n")).map(|x| x.1), Some("boot-iso"));
        assert_eq!(pick_stick(&roots, Some("SGPE_1A2B3C4D")).unwrap().0, roots[2].0);
        assert_eq!(pick_stick(&roots, None).unwrap(), (roots[1].0.clone(), "ventoy-json"));
        assert_eq!(pick_stick(&roots[..1], None).unwrap().1, "first");
        assert_eq!(iso_volume_id(&d.join("iso/pe.iso")).as_deref(), Some("SGPE_OTHER"));
        assert!(pick_stick(&[(t.join("none").to_string_lossy().to_string(), String::new())], None).is_none());
        let _ = fs::remove_dir_all(&t);
    }
}
