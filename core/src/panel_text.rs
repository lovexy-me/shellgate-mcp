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

// ---------------------------------------------------------------- layout (resizes with the window)

/// A child control's place in the panel's client area.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect { pub x: i32, pub y: i32, pub w: i32, pub h: i32 }

/// Every control of the panel. The status, hardware, source, key, progress and log boxes stretch with
/// the window; the bottom two rows stay pinned to the bottom edge (AI-PE field report 2026-12-14: a
/// maximised panel kept its 1024x740 layout in the top-left corner and cut the hardware box off).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Slot {
    Status, Hw, Action(i32), LblSrc, Src, LblDisk, Disk, LblUser, User, LblKey, Key, Prog, Log,
    Mode(i32), LblWifi, Ssid, Psk, WifiBtn, Tool(i32),
}

/// The smallest client area the layout is drawn for; a smaller window scrolls nothing but clips.
pub const MIN_CW: i32 = 960;
pub const MIN_CH: i32 = 620;

pub fn place(slot: Slot, cw: i32, ch: i32) -> Rect {
    let (cw, ch) = (cw.max(MIN_CW), ch.max(MIN_CH));
    let m = 10;
    let w = cw - 2 * m;
    let r = |x, y, w, h| Rect { x, y, w, h };
    let disk_w = 320;
    let disk_x = m + w - disk_w;
    let tools_y = ch - 40;
    let mode_y = tools_y - 36;
    let log_y = 346;
    match slot {
        Slot::Status => r(m, 10, w, 90),
        Slot::Hw => r(m, 106, w, 96),
        Slot::Action(i) => r(m + i * 118, 208, 110, 30),
        Slot::LblSrc => r(m, 250, 60, 24),
        Slot::Src => r(m + 64, 246, disk_x - 56 - (m + 64) - 8, 26),
        Slot::LblDisk => r(disk_x - 50, 250, 44, 24),
        Slot::Disk => r(disk_x, 246, disk_w, 26),
        Slot::LblUser => r(m, 284, 44, 24),
        Slot::User => r(m + 48, 280, 180, 26),
        Slot::LblKey => r(m + 240, 284, 270, 24),
        Slot::Key => r(m + 514, 280, w - 514, 26),
        Slot::Prog => r(m, 314, w, 26),
        Slot::Log => r(m, log_y, w, (mode_y - 8 - log_y).max(120)),
        Slot::Mode(i) => r(m + i * 146, mode_y, 140, 28),
        Slot::LblWifi => r(m + 448, mode_y + 4, 44, 24),
        Slot::Ssid => r(m + 492, mode_y, 150, 26),
        Slot::Psk => r(m + 648, mode_y, 150, 26),
        Slot::WifiBtn => r(m + 804, mode_y, 130, 28),
        Slot::Tool(i) => r(m + i * 118, tools_y, 110, 28),
    }
}

/// Whether a vertical scroll position shows the last line (then new log lines keep it at the bottom;
/// otherwise the reader's place is kept).
pub fn at_bottom(pos: i32, page: u32, max: i32) -> bool {
    page == 0 || pos + page as i32 >= max
}

// ---------------------------------------------------------------- install sources and target disks

/// Install images on the stick, best first, and whether the first is one to preselect. PE / rescue
/// ISOs (ours and others) are left out: the source box used to default to the stick's old
/// ShellGatePE-amd64.iso (field report 2026-12-14). `label` is the ISO 9660 volume id, if read.
pub fn rank_images(items: &[(String, Option<String>)]) -> (Vec<String>, bool) {
    let file = |p: &str| p.rsplit(['\\', '/']).next().unwrap_or(p).to_lowercase();
    let is_pe = |p: &str, l: &str| {
        let n = file(p);
        let l = l.to_ascii_uppercase();
        l.starts_with("SGPE_") || l.starts_with("WEPE") || l.contains("WINPE")
            || ["shellgatepe", "ai-pe", "ai-rescue", "wepe", "hotpe", "winpe", "firpe", "edgeless", "ventoy"].iter().any(|k| n.contains(k))
            || n.ends_with("pe.iso") || n.contains("-pe-") || n.contains("_pe_") || n.contains("-pe.") || n.contains("_pe.")
    };
    let is_installer = |p: &str, l: &str| {
        let n = file(p);
        let l = l.to_ascii_uppercase();
        n.ends_with(".wim") || n.ends_with(".esd") || l.contains("FRE") || l.starts_with("CCCOMA") || l.starts_with("CPBA") || l.starts_with("CENA")
            || ["windows", "win7", "win8", "win10", "win11", "win 7", "win 10", "win 11"].iter().any(|k| n.contains(k))
    };
    let mut good: Vec<(bool, String)> = items.iter()
        .filter(|(p, l)| !is_pe(p, l.as_deref().unwrap_or("")))
        .map(|(p, l)| (is_installer(p, l.as_deref().unwrap_or("")), p.clone())).collect();
    good.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    let pre = good.first().is_some_and(|g| g.0);
    (good.into_iter().map(|g| g.1).collect(), pre)
}

/// Target disks for the install box from wmic's Index / Model / Size / InterfaceType columns. USB disks
/// (the boot stick among them) are not offered, and nothing is preselected: the install playbook wipes
/// the disk, so the user picks it (field report 2026-12-14: the box was empty or sat on disk 0).
pub fn disk_items(idx: &[String], model: &[String], size: &[String], iface: &[String]) -> Vec<String> {
    idx.iter().enumerate()
        .filter(|(i, _)| !iface.get(*i).is_some_and(|t| t.eq_ignore_ascii_case("USB")))
        .map(|(i, x)| format!("{x}  {}  {} GB", model.get(i).map(|s| s.trim()).unwrap_or(""),
            size.get(i).and_then(|s| s.trim().parse::<u64>().ok()).map(|b| b / 1_000_000_000).unwrap_or(0)))
        .collect()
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

    #[test]
    fn layout_stretches_and_pins_to_the_bottom() {
        let small = place(Slot::Log, 1024, 700);
        let big = place(Slot::Log, 1920, 1040);
        assert!(big.w > small.w + 800 && big.h > small.h + 300, "{small:?} {big:?}");
        for (cw, ch) in [(960, 620), (1024, 740), (1366, 728), (1920, 1040)] {
            let t = place(Slot::Tool(3), cw, ch);
            assert_eq!(t.y + t.h, ch.max(MIN_CH) - 12);
            let log = place(Slot::Log, cw, ch);
            assert!(log.y + log.h <= place(Slot::Mode(0), cw, ch).y, "log overlaps the mode row at {cw}x{ch}");
            assert_eq!(place(Slot::Status, cw, ch).w, cw.max(MIN_CW) - 20);
            let (src, ld, disk) = (place(Slot::Src, cw, ch), place(Slot::LblDisk, cw, ch), place(Slot::Disk, cw, ch));
            assert!(src.x + src.w <= ld.x && ld.x + ld.w <= disk.x && disk.x + disk.w <= cw.max(MIN_CW) - 10);
            let wb = place(Slot::WifiBtn, cw, ch);
            assert!(wb.x + wb.w <= cw.max(MIN_CW) - 10);
            let k = place(Slot::Key, cw, ch);
            assert_eq!(k.x + k.w, cw.max(MIN_CW) - 10);
        }
    }

    #[test]
    fn scroll_bottom() {
        assert!(at_bottom(0, 0, 0));
        assert!(at_bottom(80, 21, 100));
        assert!(!at_bottom(10, 21, 100));
    }

    #[test]
    fn pe_isos_are_not_install_sources() {
        let v = |p: &str, l: &str| (p.to_string(), if l.is_empty() { None } else { Some(l.to_string()) });
        let (list, pre) = rank_images(&[
            v("E:\\ShellGatePE-amd64.iso", "SHELLGATEPE"), v("E:\\AI-PE-amd64.iso", "SGPE_7CC408A1"), v("E:\\AI-Rescue-PE.iso", ""),
            v("E:\\HotPE-Fusion-AIRescue-fixed.iso", ""), v("E:\\WePE_64_V2.3.iso", "WEPE"), v("E:\\iso\\tools.iso", "TOOLS"),
            v("E:\\Windows 7 All Versions SP1 x64-x86.iso", "GSP1RMCULFRER_CN_DVD"), v("E:\\iso\\zh-cn_win10_22h2.iso", "CCCOMA_X64FRE_ZH-CN_DV9"),
        ]);
        assert_eq!(list, vec!["E:\\iso\\zh-cn_win10_22h2.iso", "E:\\Windows 7 All Versions SP1 x64-x86.iso", "E:\\iso\\tools.iso"]);
        assert!(pre);
        let (list, pre) = rank_images(&[v("E:\\ShellGatePE-amd64.iso", ""), v("E:\\misc.iso", "DATA")]);
        assert_eq!(list, vec!["E:\\misc.iso"]);
        assert!(!pre, "an unknown ISO is listed but not preselected");
        assert_eq!(rank_images(&[]), (vec![], false));
    }

    #[test]
    fn usb_disks_are_not_targets() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let d = disk_items(&s(&["0", "1", "2"]), &s(&["WDC WDS120G2G0A-00JH30", "WDC WD5000AAKX-08U6AA0", "VendorCo ProductCode USB Device"]),
                           &s(&["120031511040", "500105249280", "15500574720"]), &s(&["IDE", "IDE", "USB"]));
        assert_eq!(d, vec!["0  WDC WDS120G2G0A-00JH30  120 GB", "1  WDC WD5000AAKX-08U6AA0  500 GB"]);
    }
}
