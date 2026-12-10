//! A small in-memory ring of recent service events (start, tunnel up/down, config changes),
//! shown on the local admin page. Every event is also written to stderr as before.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX: usize = 200;

static RING: Mutex<VecDeque<(u64, String)>> = Mutex::new(VecDeque::new());
pub static STARTED_UNIX: AtomicU64 = AtomicU64::new(0);
/// cloudflared child is currently running (tunnel mode).
pub static TUNNEL_RUNNING: AtomicBool = AtomicBool::new(false);
pub static TUNNEL_RESTARTS: AtomicU32 = AtomicU32::new(0);
pub static TUNNEL_PID: AtomicU32 = AtomicU32::new(0);

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Record an event and print it to stderr.
pub fn ev(msg: impl Into<String>) {
    let msg = msg.into();
    eprintln!("{msg}");
    if let Ok(mut r) = RING.lock() {
        if r.len() >= MAX {
            r.pop_front();
        }
        r.push_back((now(), msg.clone()));
    }
    publish("log", serde_json::json!({"m": msg}));
}

// ---------------------------------------------------------------- event bus (AI-PE)
// One stream for every front end (Win32 panel, web panel, phone, AI): `publish` sends a typed event,
// `set_state` also keeps the latest value per kind (net, playbook, ...) so a new subscriber starts
// from the current picture. The SSE endpoint is /admin/api/events.

#[derive(Clone, Debug)]
pub struct Event {
    pub seq: u64,
    pub t: u64,
    pub k: String,
    pub v: serde_json::Value,
}

impl Event {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"seq": self.seq, "t": self.t, "k": self.k, "v": self.v})
    }
}

static SEQ: AtomicU64 = AtomicU64::new(0);
static BACKLOG: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());
static STATE: Mutex<Vec<(String, serde_json::Value)>> = Mutex::new(Vec::new());
static BUS: std::sync::OnceLock<tokio::sync::broadcast::Sender<Event>> = std::sync::OnceLock::new();

fn bus() -> &'static tokio::sync::broadcast::Sender<Event> {
    BUS.get_or_init(|| tokio::sync::broadcast::channel(512).0)
}

pub fn publish(kind: &str, v: serde_json::Value) -> u64 {
    let e = Event { seq: SEQ.fetch_add(1, Ordering::Relaxed) + 1, t: now(), k: kind.to_string(), v };
    if let Ok(mut b) = BACKLOG.lock() {
        if b.len() >= MAX { b.pop_front(); }
        b.push_back(e.clone());
    }
    let _ = bus().send(e.clone());
    e.seq
}

/// Publish and remember as the current value of `kind`.
pub fn set_state(kind: &str, v: serde_json::Value) {
    if let Ok(mut s) = STATE.lock() {
        match s.iter_mut().find(|(k, _)| k == kind) {
            Some(x) => x.1 = v.clone(),
            None => s.push((kind.to_string(), v.clone())),
        }
    }
    publish(kind, v);
}

pub fn state() -> serde_json::Value {
    let s = STATE.lock().map(|s| s.clone()).unwrap_or_default();
    serde_json::Value::Object(s.into_iter().collect())
}

pub fn state_of(kind: &str) -> Option<serde_json::Value> {
    STATE.lock().ok()?.iter().find(|(k, _)| k == kind).map(|x| x.1.clone())
}

/// Events after `seq` still in the backlog, then a live receiver.
pub fn subscribe(after: u64) -> (Vec<Event>, tokio::sync::broadcast::Receiver<Event>) {
    let rx = bus().subscribe();
    let old = BACKLOG.lock().map(|b| b.iter().filter(|e| e.seq > after).cloned().collect()).unwrap_or_default();
    (old, rx)
}

pub fn recent(n: usize) -> Vec<(u64, String)> {
    let r = RING.lock().map(|r| r.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
    let skip = r.len().saturating_sub(n);
    r.into_iter().skip(skip).collect()
}

#[cfg(test)]
mod bus_tests {
    #[test]
    fn publish_state_subscribe() {
        let start = super::SEQ.load(std::sync::atomic::Ordering::Relaxed);
        super::set_state("t-net", serde_json::json!({"phase": "wired"}));
        super::ev("hello bus");
        let (old, _rx) = super::subscribe(start);
        assert!(old.iter().any(|e| e.k == "t-net") && old.iter().any(|e| e.k == "log" && e.v["m"] == "hello bus"));
        assert_eq!(super::state_of("t-net").unwrap()["phase"], "wired");
        assert_eq!(super::state()["t-net"]["phase"], "wired");
    }
}

pub fn mark_started() {
    STARTED_UNIX.store(now(), Ordering::Relaxed);
}

pub fn uptime() -> u64 {
    now().saturating_sub(STARTED_UNIX.load(Ordering::Relaxed))
}
