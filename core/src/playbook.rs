//! Declarative playbooks (AI-PE): the only way the AI, the panels and the phone repair a machine.
//! A playbook is TOML (built in from `core/playbooks/*.toml`, or overridden by `<config dir>/playbooks/`):
//!
//! ```toml
//! id = "fixboot"; title = "修复引导"; danger = "change"          # safe | change | destroy
//! [[param]]  name = "win"; label = "Windows 所在分区"; default = ""; pattern = '^([A-Za-z]:)?$'
//! [[precheck]] name = "找到 Windows"; run = '...'               # any failure stops before a change
//! [[step]]   name = "写引导"; weight = 3; run = '...'; rollback = '...'; optional = false; when = "backup"
//! [[test]]   name = "..."; params = { win = "C:" }; setup = '...'; verify = '...'; expect = "ok"
//! ```
//! `run` is a batch script on Windows (sh on Unix) written to a temp file; `{param}` is replaced by the
//! value. Progress is the weight done; every change of state goes to the event bus as kind `playbook`.
//! One playbook runs at a time. Steps run hidden in their own Job Object (cancel kills the tree).

use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use crate::config::Settings;
use crate::events;

pub const BUILTIN: &[(&str, &str)] = &[
    ("install", include_str!("../playbooks/install.toml")),
    ("fixboot", include_str!("../playbooks/fixboot.toml")),
    ("resetpw", include_str!("../playbooks/resetpw.toml")),
    ("health", include_str!("../playbooks/health.toml")),
];

#[derive(Clone, Debug, Deserialize)]
pub struct Param {
    pub name: String,
    #[serde(default)] pub label: String,
    #[serde(default)] pub default: String,
    #[serde(default)] pub pattern: String,
    #[serde(default)] pub choices: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Step {
    pub name: String,
    pub run: String,
    #[serde(default = "one")] pub weight: u32,
    #[serde(default)] pub rollback: String,
    #[serde(default)] pub optional: bool,
    /// run only when this param is truthy (1/yes/true/on)
    #[serde(default)] pub when: String,
}
fn one() -> u32 { 1 }

#[derive(Clone, Debug, Deserialize)]
pub struct Test {
    pub name: String,
    #[serde(default)] pub params: toml::Table,
    #[serde(default)] pub setup: String,
    #[serde(default)] pub verify: String,
    #[serde(default = "ok_s")] pub expect: String,
    #[serde(default)] pub firmware: String,
}
fn ok_s() -> String { "ok".into() }

#[derive(Clone, Debug, Deserialize)]
pub struct Playbook {
    pub id: String,
    pub title: String,
    #[serde(default = "safe")] pub danger: String,
    #[serde(default)] pub summary: String,
    #[serde(default, rename = "param")] pub params: Vec<Param>,
    #[serde(default, rename = "precheck")] pub prechecks: Vec<Step>,
    #[serde(default, rename = "step")] pub steps: Vec<Step>,
    #[serde(default, rename = "test")] pub tests: Vec<Test>,
}
fn safe() -> String { "safe".into() }

impl Playbook {
    pub fn parse(text: &str) -> Result<Playbook, String> {
        let p: Playbook = toml::from_str(text).map_err(|e| e.to_string())?;
        if !["safe", "change", "destroy"].contains(&p.danger.as_str()) {
            return Err(format!("{}: danger must be safe, change or destroy", p.id));
        }
        if p.steps.is_empty() {
            return Err(format!("{}: no steps", p.id));
        }
        for st in p.steps.iter().chain(&p.prechecks) {
            for w in placeholders(&st.run).into_iter().chain(placeholders(&st.rollback)) {
                if !p.params.iter().any(|x| x.name == w) && !BUILTIN_VARS.contains(&w.as_str()) {
                    return Err(format!("{}: step {:?} uses unknown {{{w}}}", p.id, st.name));
                }
            }
        }
        Ok(p)
    }

    pub fn summary_json(&self) -> Value {
        json!({"id": self.id, "title": self.title, "danger": self.danger, "summary": self.summary,
               "params": self.params.iter().map(|x| json!({"name": x.name, "label": x.label, "default": x.default, "choices": x.choices})).collect::<Vec<_>>(),
               "steps": self.steps.iter().map(|s| s.name.clone()).collect::<Vec<_>>(), "tests": self.tests.len()})
    }

    /// Fill defaults and check every value: pattern / choices, no characters that break out of a batch line.
    pub fn bind(&self, given: &Value) -> Result<Vec<(String, String)>, String> {
        let mut out = vec![];
        for p in &self.params {
            let v = given.get(&p.name).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).unwrap_or_else(|| p.default.clone());
            if v.chars().any(|c| "\"&|<>^%!`$\r\n".contains(c) || c.is_control()) {
                return Err(format!("{}: character not allowed in {:?}", p.name, v));
            }
            if !p.choices.is_empty() && !p.choices.contains(&v) {
                return Err(format!("{} must be one of {}", p.name, p.choices.join(", ")));
            }
            if !p.pattern.is_empty() && !regex::Regex::new(&p.pattern).map(|r| r.is_match(&v)).unwrap_or(false) {
                return Err(format!("{} = {:?} does not match {}", p.name, v, p.pattern));
            }
            out.push((p.name.clone(), v));
        }
        if let Some(k) = given.as_object().and_then(|m| m.keys().find(|k| !self.params.iter().any(|p| &p.name == *k))) {
            return Err(format!("unknown parameter {k}"));
        }
        Ok(out)
    }
}

/// Names every step may use besides its params.
const BUILTIN_VARS: &[&str] = &["pedir", "stick", "temp", "firmware"];

fn placeholders(s: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\{([a-z_][a-z0-9_]*)\}").unwrap();
    re.captures_iter(s).map(|c| c[1].to_string()).collect()
}

pub fn fill(s: &str, vals: &[(String, String)]) -> String {
    let mut out = s.to_string();
    for (k, v) in vals {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// `when = "param"`: the step runs when that value is set and not a "no".
fn truthy(v: &str) -> bool {
    !v.trim().is_empty() && !matches!(v.trim().to_lowercase().as_str(), "0" | "no" | "false" | "off" | "n")
}

/// All playbooks: built in, then `<config dir>/playbooks/*.toml` replaces one with the same id.
pub fn all(s: &Settings) -> Vec<Playbook> {
    let mut v: Vec<Playbook> = BUILTIN.iter().filter_map(|(_, t)| Playbook::parse(t).ok()).collect();
    if let Some(dir) = Path::new(&s.env_file).parent().map(|d| d.join("playbooks")) {
        for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if let Ok(p) = std::fs::read_to_string(f.path()).map_err(|e| e.to_string()).and_then(|t| Playbook::parse(&t)) {
                v.retain(|x| x.id != p.id);
                v.push(p);
            }
        }
    }
    v
}

pub fn find(s: &Settings, id: &str) -> Result<Playbook, String> {
    all(s).into_iter().find(|p| p.id == id).ok_or_else(|| format!("unknown playbook {id}"))
}

// ---------------------------------------------------------------- runner

static RUNNING: AtomicBool = AtomicBool::new(false);
static CANCEL: AtomicBool = AtomicBool::new(false);
static PID: AtomicU32 = AtomicU32::new(0);
static LOG: Mutex<String> = Mutex::new(String::new());

pub fn running() -> bool {
    RUNNING.load(Ordering::Relaxed)
}

pub fn cancel() -> bool {
    if !running() { return false; }
    CANCEL.store(true, Ordering::Relaxed);
    let pid = PID.load(Ordering::Relaxed);
    if pid != 0 { crate::platform::kill_pid_tree(pid); }
    true
}

pub fn log_tail(n: usize) -> String {
    let l = LOG.lock().map(|l| l.clone()).unwrap_or_default();
    let lines: Vec<&str> = l.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn log(line: &str) {
    if let Ok(mut l) = LOG.lock() {
        l.push_str(line);
        l.push('\n');
        if l.len() > 256 * 1024 { let cut = l.len() - 192 * 1024; let cut = (cut..l.len()).find(|&i| l.is_char_boundary(i)).unwrap_or(0); l.drain(..cut); }
    }
}

/// Values every step sees: {pedir} {stick} {temp} {firmware}.
pub fn builtin_vars() -> Vec<(String, String)> {
    let exe = crate::platform::exe_dir().unwrap_or_default();
    let pedir = exe.parent().map(|p| p.join("ShellGatePE")).filter(|p| p.is_dir())
        .unwrap_or_else(|| PathBuf::from("X:\\Program Files\\ShellGatePE"));
    let stick = {
        #[cfg(feature = "ventoy")]
        { crate::ventoy::boot_stick().map(|(r, _)| r.trim_end_matches(['\\', '/']).to_string()).unwrap_or_default() }
        #[cfg(not(feature = "ventoy"))]
        { String::new() }
    };
    vec![("pedir".into(), pedir.to_string_lossy().to_string()), ("stick".into(), stick),
         ("temp".into(), std::env::temp_dir().to_string_lossy().trim_end_matches(['\\', '/']).to_string()),
         ("firmware".into(), crate::platform::firmware().into())]
}

fn progress(p: &Playbook, i: usize, n: usize, done_w: u32, total_w: u32, state: &str, msg: &str) {
    events::set_state("playbook", json!({"id": p.id, "title": p.title, "step": i, "steps": n, "pct": if total_w == 0 { 0 } else { done_w * 100 / total_w },
        "state": state, "message": msg, "names": p.steps.iter().map(|s| s.name.clone()).collect::<Vec<_>>()}));
}

/// Batch text in the console code page (cmd reads .cmd files that way), else UTF-8 + chcp 65001.
#[cfg(windows)]
fn script_bytes(body: &str) -> Vec<u8> {
    let b = body.replace("\r\n", "\n").replace('\n', "\r\n");
    crate::platform::encode_oem(&format!("@echo off\r\n{b}\r\n")).unwrap_or_else(|| format!("@echo off\r\nchcp 65001 >nul\r\n{b}\r\n").into_bytes())
}
#[cfg(unix)]
fn script_bytes(body: &str) -> Vec<u8> {
    format!("set -e\n{body}\n").into_bytes()
}

/// One script: written to a private temp file, run hidden, output appended to the log.
async fn run_script(s: &Settings, body: &str) -> i32 {
    let ext = if cfg!(windows) { "cmd" } else { "sh" };
    let f = std::env::temp_dir().join(format!("sgpb-{}.{ext}", crate::policy::random_hex(4)));
    let bytes = script_bytes(body);
    if std::fs::write(&f, bytes).is_err() { log("cannot write the step script"); return -1; }
    let (prog, args): (String, Vec<String>) = if cfg!(windows) { ("cmd".into(), vec!["/d".into(), "/c".into(), f.to_string_lossy().to_string()]) } else { ("sh".into(), vec![f.to_string_lossy().to_string()]) };
    let mut c = crate::platform::new_command(&prog);
    c.args(&args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let _ = s;
    let code = match c.spawn() {
        Ok(child) => {
            crate::platform::track(&child, true);
            PID.store(child.id().unwrap_or(0), Ordering::Relaxed);
            let pid = child.id();
            let out = child.wait_with_output().await;
            crate::platform::untrack(pid);
            PID.store(0, Ordering::Relaxed);
            match out {
                Ok(o) => {
                    let t = crate::platform::decode_output(&[o.stdout, o.stderr].concat());
                    for l in t.lines().filter(|l| !l.trim().is_empty()) { log(l); }
                    o.status.code().unwrap_or(-1)
                }
                Err(e) => { log(&format!("wait failed: {e}")); -1 }
            }
        }
        Err(e) => { log(&format!("cannot start: {e}")); -1 }
    };
    let _ = std::fs::remove_file(&f);
    code
}

/// Run a playbook to the end (call after the caller got the user's go-ahead for change/destroy).
pub async fn run(s: Settings, p: Playbook, vals: Vec<(String, String)>) -> Value {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return json!({"status": "error", "error": "another playbook is running"});
    }
    CANCEL.store(false, Ordering::Relaxed);
    if let Ok(mut l) = LOG.lock() { l.clear(); }
    let mut all_vals = vals.clone();
    all_vals.extend(builtin_vars());
    let total_w: u32 = p.steps.iter().filter(|st| st.when.is_empty() || all_vals.iter().any(|(k, v)| k == &st.when && truthy(v))).map(|st| st.weight).sum();
    let n = p.steps.len();
    events::ev(format!("playbook {} started", p.id));
    progress(&p, 0, n, 0, total_w, "run", "前置检查");
    let mut result = json!({"status": "ok", "playbook": p.id});
    'outer: {
        for c in &p.prechecks {
            log(&format!("== 检查：{}", c.name));
            let rc = run_script(&s, &fill(&c.run, &all_vals)).await;
            if rc != 0 {
                let m = format!("检查没通过：{}", c.name);
                progress(&p, 0, n, 0, total_w, "fail", &m);
                result = json!({"status": "failed", "playbook": p.id, "step": 0, "error": m});
                break 'outer;
            }
        }
        let mut done_w = 0;
        let mut undo: Vec<&Step> = vec![];
        for (i, st) in p.steps.iter().enumerate() {
            if !st.when.is_empty() && !all_vals.iter().any(|(k, v)| k == &st.when && truthy(v)) {
                log(&format!("== 跳过：{}", st.name));
                continue;
            }
            if CANCEL.load(Ordering::Relaxed) {
                result = json!({"status": "cancelled", "playbook": p.id, "step": i + 1});
                progress(&p, i + 1, n, done_w, total_w, "fail", "已取消");
                break 'outer;
            }
            progress(&p, i + 1, n, done_w, total_w, "run", &st.name);
            log(&format!("== 第 {}/{} 步：{}", i + 1, n, st.name));
            let rc = run_script(&s, &fill(&st.run, &all_vals)).await;
            if rc != 0 && !st.optional {
                let m = format!("{} 失败（返回 {rc}）", st.name);
                for u in undo.iter().rev().filter(|u| !u.rollback.is_empty()) {
                    log(&format!("== 回滚：{}", u.name));
                    run_script(&s, &fill(&u.rollback, &all_vals)).await;
                }
                progress(&p, i + 1, n, done_w, total_w, "fail", &m);
                result = json!({"status": "failed", "playbook": p.id, "step": i + 1, "error": m});
                break 'outer;
            }
            if rc != 0 { log(&format!("（可选步骤失败，继续：返回 {rc}）")); }
            undo.push(st);
            done_w += st.weight;
        }
        progress(&p, n, n, total_w, total_w, "ok", "完成");
    }
    events::ev(format!("playbook {} -> {}", p.id, result["status"].as_str().unwrap_or("?")));
    RUNNING.store(false, Ordering::SeqCst);
    result
}

/// Where per-playbook test fixtures and step scripts live when the build ships them.
pub fn config_dir(s: &Settings) -> PathBuf {
    Path::new(&s.env_file).parent().map(Path::to_path_buf).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_parse_and_have_tests() {
        for (id, t) in BUILTIN {
            let p = Playbook::parse(t).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(&p.id, id);
            assert!(!p.tests.is_empty(), "{id} has no regression test");
            assert!(p.steps.iter().all(|s| s.weight > 0));
        }
    }

    #[test]
    fn bind_checks_values() {
        let p = Playbook::parse(r#"id="x"
title="t"
[[param]]
name="disk"
pattern='^\d+$'
default="0"
[[param]]
name="fw"
choices=["uefi","bios"]
default="uefi"
[[step]]
name="a"
run="echo {disk} {fw} {temp}"
[[test]]
name="t"
"#).unwrap();
        assert_eq!(p.bind(&json!({})).unwrap(), vec![("disk".into(), "0".into()), ("fw".into(), "uefi".into())]);
        assert!(p.bind(&json!({"disk": "0 & del x"})).is_err());
        assert!(p.bind(&json!({"disk": "a"})).is_err());
        assert!(p.bind(&json!({"fw": "efi"})).is_err());
        assert!(p.bind(&json!({"other": "1"})).is_err());
        assert_eq!(fill("d={disk} f={fw}", &p.bind(&json!({"disk": "2"})).unwrap()), "d=2 f=uefi");
        assert!(Playbook::parse("id=\"y\"\ntitle=\"t\"\n[[step]]\nname=\"a\"\nrun=\"echo {nope}\"\n").is_err());
        assert!(Playbook::parse("id=\"y\"\ntitle=\"t\"\ndanger=\"boom\"\n[[step]]\nname=\"a\"\nrun=\"x\"\n").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_rolls_back_and_reports() {
        let p = Playbook::parse(r#"id="t1"
title="t"
[[param]]
name="dir"
[[step]]
name="one"
run="touch {dir}/a"
rollback="rm -f {dir}/a; touch {dir}/rolled"
[[step]]
name="opt"
run="exit 3"
optional=true
[[step]]
name="skip"
when="never"
run="touch {dir}/skipped"
[[step]]
name="boom"
run="exit 5"
[[test]]
name="t"
"#).unwrap();
        let d = std::env::temp_dir().join(format!("sgpbt-{}", crate::policy::random_hex(4)));
        std::fs::create_dir_all(&d).unwrap();
        let vals = p.bind(&json!({"dir": d.to_string_lossy()})).unwrap();
        let r = run(Settings::for_tests(), p, vals).await;
        assert_eq!(r["status"], "failed");
        assert_eq!(r["step"], 4);
        assert!(d.join("rolled").exists() && !d.join("a").exists() && !d.join("skipped").exists());
        assert_eq!(events::state_of("playbook").unwrap()["state"], "fail");
        assert!(log_tail(50).contains("回滚"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
