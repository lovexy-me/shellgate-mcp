//! Text bookkeeping for the Win32 panel, kept free of Win32 so it is tested on every platform.
//!
//! The panel ticks once a second. A control is rewritten only when what it shows would change:
//! SetWindowTextW on a STATIC or EDIT erases and repaints it, and on a PE running the Microsoft
//! Basic Display driver a once-a-second rewrite of the log box and the status lines is a visible
//! flash (AI-PE field report 2026-12-11). Comparing against text read back with GetWindowTextW does
//! not work: the read is capped by the buffer and the control holds CRLF where we hand it LF.

use std::collections::HashMap;

/// The text exactly as an EDIT/STATIC control is given it (CRLF line ends).
pub fn to_control(t: &str) -> String {
    t.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// What each control was last set to, by window handle.
#[derive(Default)]
pub struct TextCache(HashMap<isize, String>);

impl TextCache {
    /// The control text to set when `text` differs from what `h` already shows, else None.
    pub fn changed(&mut self, h: isize, text: &str) -> Option<String> {
        let t = to_control(text);
        if self.0.get(&h) == Some(&t) { return None; }
        self.0.insert(h, t.clone());
        Some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_log() -> String { (0..60).map(|i| format!("[12:00:{i:02}] step {i} 正在执行 something long enough")).collect::<Vec<_>>().join("\n") }

    /// The pre-fix check (`get_text(log) != log.take(1023).trim()`), with the control's read-back modelled:
    /// CRLF line ends and a 1024-unit GetWindowTextW buffer. It reports a change on every tick.
    fn old_check_says_changed(log: &str) -> bool {
        let shown: String = to_control(log).encode_utf16().take(1023).collect::<Vec<u16>>().iter().map(|&u| char::from_u32(u as u32).unwrap_or('?')).collect();
        shown.trim() != log.chars().take(1023).collect::<String>().trim()
    }

    #[test]
    fn old_check_rewrote_an_unchanged_log_every_tick() {
        assert!(old_check_says_changed(&long_log()));
        assert!(old_check_says_changed("a\nb"));
    }

    #[test]
    fn unchanged_text_is_set_once() {
        let mut c = TextCache::default();
        let log = long_log();
        let sets = (0..60).filter(|_| c.changed(7, &log).is_some()).count();
        assert_eq!(sets, 1, "60 ticks of the same log must set the control once");
    }

    #[test]
    fn a_new_line_sets_again_and_controls_are_independent() {
        let mut c = TextCache::default();
        assert!(c.changed(1, "a\nb").is_some());
        assert!(c.changed(2, "a\nb").is_some());
        assert!(c.changed(1, "a\nb").is_none());
        assert_eq!(c.changed(1, "a\nb\nc").as_deref(), Some("a\r\nb\r\nc"));
    }

    #[test]
    fn crlf_input_is_not_doubled() {
        assert_eq!(to_control("x\r\ny\nz"), "x\r\ny\r\nz");
    }
}
