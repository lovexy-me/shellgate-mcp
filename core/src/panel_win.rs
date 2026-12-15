//! Win32 native panel (AI-PE): the only window after the PE boots. Lives in the ShellGate process on
//! its own UI thread and reads the same event bus as the web panel and the AI (net, playbook, log).
//! Plain user32 controls only (no comctl32, no COM), so it also runs in a bare WinPE.

use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{CreateFontW, GetStockObject, DEFAULT_GUI_FONT, HFONT};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::config::Settings;
use crate::panel_text::{fit, font_px, place_fit, Slot};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Scroll offset of the panel's canvas (only when even the smallest scale does not fit the screen).
static SCROLL_X: AtomicI32 = AtomicI32::new(0);
static SCROLL_Y: AtomicI32 = AtomicI32::new(0);
static LAYING_OUT: AtomicBool = AtomicBool::new(false);
/// The font in use: (pixel height, HFONT). Rebuilt when the scale changes.
static FONT: Mutex<(i32, isize)> = Mutex::new((0, 0));

fn make_font(px: i32) -> isize {
    unsafe {
        let f = CreateFontW(-px, 0, 0, 0, 400, 0, 0, 0, 134, 0, 0, 5, 0, wide("Microsoft YaHei").as_ptr());
        if f.is_null() { GetStockObject(DEFAULT_GUI_FONT) as isize } else { f as isize }
    }
}

/// The desktop's work area (the screen less any taskbar), for a first window that is never bigger.
fn work_area() -> (i32, i32, i32, i32) {
    let mut r: windows_sys::Win32::Foundation::RECT = unsafe { std::mem::zeroed() };
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut r as *mut _ as *mut core::ffi::c_void, 0) } != 0;
    if ok && r.right > r.left && r.bottom > r.top { (r.left, r.top, r.right - r.left, r.bottom - r.top) }
    else { (0, 0, unsafe { GetSystemMetrics(SM_CXSCREEN) }, unsafe { GetSystemMetrics(SM_CYSCREEN) }) }
}

struct Ui {
    s: Settings,
    rt: tokio::runtime::Handle,
    status: isize, hw: isize, prog: isize, log: isize, src: isize, disk: isize, user: isize, bkey: isize, ssid: isize, psk: isize,
    /// every child control and where it goes; WM_SIZE re-places them all
    slots: Vec<(isize, Slot)>,
}
static UI: OnceLock<Ui> = OnceLock::new();

/// What the hardware thread last read: the text, the target disks, the install images and whether to
/// preselect the first image.
#[derive(Clone, Default)]
struct HwInfo { text: String, disks: Vec<String>, images: Vec<String>, preselect: bool }
static HW_TEXT: Mutex<Option<HwInfo>> = Mutex::new(None);

const B_HEALTH: usize = 101; const B_FIXBOOT: usize = 102; const B_RESETPW: usize = 103; const B_INSTALL: usize = 104; const B_CANCEL: usize = 105;
const B_LOCAL: usize = 111; const B_LAN: usize = 112; const B_TUNNEL: usize = 113; const B_WIFI: usize = 114;
const B_CMD: usize = 121; const B_TOOLS: usize = 122; const B_REBOOT: usize = 123; const B_OFF: usize = 124;

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
fn set_text(h: isize, t: &str) {
    let w = wide(&crate::panel_text::to_control(t));
    unsafe { SetWindowTextW(h as HWND, w.as_ptr()); }
}
/// Rewrite a control only when its text changes (a rewrite repaints it: the once-a-second flash).
static SHOWN: Mutex<Option<crate::panel_text::TextCache>> = Mutex::new(None);
fn update_text(h: isize, t: &str) -> bool {
    let mut g = SHOWN.lock().unwrap_or_else(|e| e.into_inner());
    let Some(new) = g.get_or_insert_with(Default::default).changed(h, t) else { return false };
    drop(g);
    let w = wide(&new);
    unsafe { SetWindowTextW(h as HWND, w.as_ptr()); }
    true
}
fn get_text(h: isize) -> String {
    let mut b = vec![0u16; 1024];
    let n = unsafe { GetWindowTextW(h as HWND, b.as_mut_ptr(), b.len() as i32) };
    String::from_utf16_lossy(&b[..n.max(0) as usize]).trim().to_string()
}

/// Start the panel thread (returns at once).
pub fn start(s: Settings, rt: tokio::runtime::Handle) {
    std::thread::spawn(move || unsafe { run(s, rt) });
    std::thread::spawn(|| loop { refresh_hardware(); std::thread::sleep(std::time::Duration::from_secs(30)); });
}

/// Disks, network cards and devices without a driver, via wmic (hidden).
fn refresh_hardware() {
    let q = |args: &[&str]| -> String {
        let mut c = std::process::Command::new("wmic");
        crate::platform::scrub_env_std(&mut c);
        use std::os::windows::process::CommandExt;
        c.args(args).creation_flags(0x0800_0000).stdin(std::process::Stdio::null());
        c.output().map(|o| crate::platform::decode_output(&o.stdout)).unwrap_or_default()
    };
    let vals = |t: &str, k: &str| -> Vec<String> { t.lines().filter_map(|l| l.trim().strip_prefix(&format!("{k}=")).map(|v| v.trim().to_string())).collect() };
    let d = q(&["diskdrive", "get", "Index,InterfaceType,Model,Size", "/value"]);
    let (idx, iface, model, size) = (vals(&d, "Index"), vals(&d, "InterfaceType"), vals(&d, "Model"), vals(&d, "Size"));
    // every disk in the text; the install box offers only non-USB ones
    let all: Vec<String> = crate::panel_text::disk_items(&idx, &model, &size, &[]);
    let disks = crate::panel_text::disk_items(&idx, &model, &size, &iface);
    let nics = vals(&q(&["nic", "where", "PhysicalAdapter=TRUE", "get", "Name", "/value"]), "Name");
    // a driverless device often has no Name yet: show it as 未知设备 instead of an empty entry
    let bad: Vec<String> = vals(&q(&["path", "Win32_PnPEntity", "where", "ConfigManagerErrorCode<>0", "get", "Name", "/value"]), "Name")
        .into_iter().map(|n| if n.is_empty() { "未知设备".to_string() } else { n }).collect();
    let mut t = format!("硬盘：{}\n", if all.is_empty() { "没识别到（新笔记本可能要 Intel VMD/RST 驱动）".to_string() } else { format!("已识别 {} 块 — {}", all.len(), all.join("；")) });
    t += &format!("网卡：{}\n", if nics.is_empty() { "没识别到".to_string() } else { format!("已识别 {} 块 — {}", nics.len(), nics.join("；")) });
    t += &format!("缺驱动：{}", if bad.is_empty() { "无".to_string() } else { format!("{} 个 — {}", bad.len(), bad.join("；")) });
    if let Some(nd) = crate::events::state_of("netdrv") { t += &format!("\n万能网卡驱动：{}", crate::panel_text::netdrv_line(&nd)); }
    let (images, preselect) = images();
    if let Ok(mut h) = HW_TEXT.lock() { *h = Some(HwInfo { text: t, disks, images, preselect }); }
}

/// Install images on the stick, best first (no PE / rescue ISOs), and whether to preselect the first.
fn images() -> (Vec<String>, bool) {
    let stick = crate::playbook::builtin_vars().into_iter().find(|(k, _)| k == "stick").map(|x| x.1).unwrap_or_default();
    if stick.is_empty() { return (vec![], false); }
    let mut out = vec![];
    for d in ["", "iso", "ISO", "images", "windows", "shellgate\\fixtures"] {
        for e in std::fs::read_dir(format!("{stick}\\{d}")).into_iter().flatten().flatten() {
            let p = e.path();
            let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if ["iso", "wim", "esd"].contains(&ext.as_str()) {
                let label = if ext == "iso" { crate::ventoy::iso_volume_id(&p) } else { None };
                out.push((p.to_string_lossy().to_string(), label));
            }
        }
    }
    crate::panel_text::rank_images(&out)
}

fn status_text(s: &Settings) -> String {
    let st = crate::events::state();
    let net = &st["net"];
    let mode = match s.net.as_str() { "local" => "仅本机", "lan" => "本机+局域网", _ => "本机+局域网+隧道" };
    let up = crate::events::uptime() > 0 && !s.token.is_empty();
    let mut t = format!("ShellGate {}  {}   模式：{mode}\n", env!("CARGO_PKG_VERSION"), if up { "在线" } else { "未启动（U 盘里没有 shellgate\\shellgate.env，剧本照样能用）" });
    t += &format!("网络：{}   {}\n", net["phase"].as_str().unwrap_or("检测中"), net["summary"].as_str().unwrap_or(""));
    if s.net.uses_tunnel() {
        let c = crate::net::tunnel_log_state(&s.state_dir).0;
        t += &format!("隧道：{}\n", if c > 0 { format!("已连接（{c} 条）") } else { "未连接".into() });
    }
    if s.net.listens_lan() {
        if let Some(ip) = crate::net::primary_ipv4() { t += &format!("局域网管理：http://{ip}:{}/admin/\n", s.port); }
    }
    t
}

fn progress_text() -> String {
    let Some(p) = crate::events::state_of("playbook") else { return "还没跑过剧本".into() };
    let pct = p["pct"].as_u64().unwrap_or(0) as usize;
    let bar: String = (0..20).map(|i| if i * 5 < pct { '■' } else { '□' }).collect();
    let st = match p["state"].as_str() { Some("ok") => "完成", Some("fail") => "失败", _ => "进行中" };
    format!("{}  {bar} {pct}%  第 {}/{} 步  {st}：{}", p["title"].as_str().unwrap_or(""), p["step"], p["steps"], p["message"].as_str().unwrap_or(""))
}

unsafe fn ctl(parent: HWND, class: &str, text: &str, style: u32, x: i32, y: i32, w: i32, h: i32, id: usize, font: HFONT) -> isize {
    let hw = CreateWindowExW(0, wide(class).as_ptr(), wide(text).as_ptr(), WS_CHILD | WS_VISIBLE | style, x, y, w, h, parent, id as _, GetModuleHandleW(std::ptr::null()), std::ptr::null());
    SendMessageW(hw, WM_SETFONT, font as usize, 1);
    hw as isize
}

unsafe fn run(s: Settings, rt: tokio::runtime::Handle) {
    let cls = wide("ShellGateAIPEPanel");
    let wc = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: GetModuleHandleW(std::ptr::null()), lpszClassName: cls.as_ptr(),
        hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW), hbrBackground: 16 as _, ..std::mem::zeroed() };
    RegisterClassW(&wc);
    // never larger than the work area (an 800x600 Basic Display screen cut the old 1024x740 window off)
    let (wx, wy, ww, wh) = work_area();
    let w = CreateWindowExW(0, cls.as_ptr(), wide("ShellGate AI-PE 维护面板").as_ptr(), WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN | WS_VSCROLL | WS_HSCROLL,
        wx, wy, ww.min(1024), wh.min(740), std::ptr::null_mut(), std::ptr::null_mut(), GetModuleHandleW(std::ptr::null()), std::ptr::null());
    let (cw, ch) = client_size(w);
    let f0 = fit(cw, ch);
    let fpx = font_px(f0.scale);
    let font = make_font(fpx) as HFONT;
    if let Ok(mut g) = FONT.lock() { *g = (fpx, font as isize); }
    let st = WS_BORDER as u32;
    // read-only, word-wrapped, scrollable text (no ES_AUTOHSCROLL: long lines wrap instead of being cut)
    let ro = (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32 | WS_VSCROLL | WS_BORDER;
    let mut slots: Vec<(isize, Slot)> = vec![];
    let mut add = |class: &str, text: &str, style: u32, slot: Slot, id: usize| -> isize {
        let r = place_fit(slot, &f0);
        let h = if class == "COMBOBOX" { r.h + 240 } else { r.h };
        let hw = ctl(w, class, text, style, r.x, r.y, r.w, h, id, font);
        slots.push((hw, slot));
        hw
    };
    let status = add("STATIC", "启动中…", st, Slot::Status, 0);
    let hw = add("EDIT", "正在识别硬盘和网卡…", ro, Slot::Hw, 0);
    for (i, (id, t)) in [(B_HEALTH, "体检"), (B_FIXBOOT, "修复引导"), (B_RESETPW, "重置密码"), (B_INSTALL, "装系统"), (B_CANCEL, "停止剧本")].into_iter().enumerate() {
        add("BUTTON", t, BS_PUSHBUTTON as u32, Slot::Action(i as i32), id);
    }
    add("STATIC", "安装源", 0, Slot::LblSrc, 0);
    let src = add("COMBOBOX", "", (CBS_DROPDOWN | CBS_AUTOHSCROLL) as u32 | WS_VSCROLL, Slot::Src, 0);
    add("STATIC", "磁盘", 0, Slot::LblDisk, 0);
    let disk = add("COMBOBOX", "", CBS_DROPDOWNLIST as u32 | WS_VSCROLL, Slot::Disk, 0);
    add("STATIC", "账户", 0, Slot::LblUser, 0);
    let user = add("EDIT", "Administrator", (ES_AUTOHSCROLL as u32) | WS_BORDER, Slot::User, 0);
    add("STATIC", "BitLocker 恢复密钥（没加密就空着）", 0, Slot::LblKey, 0);
    let bkey = add("EDIT", "", (ES_AUTOHSCROLL as u32) | WS_BORDER, Slot::Key, 0);
    let prog = add("STATIC", "还没跑过剧本", st, Slot::Prog, 0);
    let log = add("EDIT", "", ro, Slot::Log, 0);
    for (i, (id, t)) in [(B_LOCAL, "仅本机"), (B_LAN, "本机+局域网"), (B_TUNNEL, "本机+局域网+隧道")].into_iter().enumerate() {
        add("BUTTON", t, BS_PUSHBUTTON as u32, Slot::Mode(i as i32), id);
    }
    add("STATIC", "Wi-Fi", 0, Slot::LblWifi, 0);
    let ssid = add("EDIT", &s.wifi_ssid, (ES_AUTOHSCROLL as u32) | WS_BORDER, Slot::Ssid, 0);
    let psk = add("EDIT", "", (ES_AUTOHSCROLL | ES_PASSWORD) as u32 | WS_BORDER, Slot::Psk, 0);
    add("BUTTON", "保存 Wi-Fi", BS_PUSHBUTTON as u32, Slot::WifiBtn, B_WIFI);
    for (i, (id, t)) in [(B_CMD, "命令行"), (B_TOOLS, "工具菜单"), (B_REBOOT, "重启"), (B_OFF, "关机")].into_iter().enumerate() {
        add("BUTTON", t, BS_PUSHBUTTON as u32, Slot::Tool(i as i32), id);
    }
    let _ = UI.set(Ui { s, rt, status, hw, prog, log, src, disk, user, bkey, ssid, psk, slots });
    ShowWindow(w, SW_MAXIMIZE);
    relayout(w);
    SetTimer(w, 1, 1000, None);
    let mut m: MSG = std::mem::zeroed();
    while GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

fn client_size(w: HWND) -> (i32, i32) {
    let mut r: windows_sys::Win32::Foundation::RECT = unsafe { std::mem::zeroed() };
    unsafe { GetClientRect(w, &mut r); }
    (r.right - r.left, r.bottom - r.top)
}

/// Set one scroll bar's range and page; returns the clamped position.
fn set_bar(w: HWND, bar: i32, canvas: i32, page: i32, pos: i32) -> i32 {
    let pos = pos.clamp(0, (canvas - page).max(0));
    unsafe {
        let mut si: SCROLLINFO = std::mem::zeroed();
        si.cbSize = std::mem::size_of::<SCROLLINFO>() as u32;
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        si.nMin = 0;
        si.nMax = if canvas > page { canvas - 1 } else { 0 };
        si.nPage = if canvas > page { page as u32 } else { 0 };
        si.nPos = pos;
        windows_sys::Win32::UI::Controls::SetScrollInfo(w, bar, &si, 1);
    }
    pos
}

/// Re-place every control for the current client size (WM_SIZE, scrolling, display changes): shrink
/// fonts and spacing to fit, down to MIN_SCALE, then scroll the rest. Redraws once at the end.
fn relayout(w: HWND) {
    let Some(u) = UI.get() else { return };
    if LAYING_OUT.swap(true, Ordering::SeqCst) { return; }
    // showing or hiding a scroll bar changes the client size: settle it in a second pass
    let mut f = fit(1, 1);
    let (mut cw, mut ch) = (0, 0);
    for _ in 0..3 {
        let (a, b) = client_size(w);
        if a <= 0 || b <= 0 { LAYING_OUT.store(false, Ordering::SeqCst); return; } // minimised
        if (a, b) == (cw, ch) { break; }
        (cw, ch) = (a, b);
        f = fit(cw, ch);
        SCROLL_X.store(set_bar(w, SB_HORZ as i32, f.canvas_w, cw, SCROLL_X.load(Ordering::Relaxed)), Ordering::Relaxed);
        SCROLL_Y.store(set_bar(w, SB_VERT as i32, f.canvas_h, ch, SCROLL_Y.load(Ordering::Relaxed)), Ordering::Relaxed);
    }
    let (sx, sy) = (SCROLL_X.load(Ordering::Relaxed), SCROLL_Y.load(Ordering::Relaxed));
    // a new scale gets a new font for every control
    let px = font_px(f.scale);
    let new_font = {
        let mut g = FONT.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != px { let old = g.1; *g = (px, make_font(px)); Some((g.1, old)) } else { None }
    };
    unsafe {
        if let Some((nf, old)) = new_font {
            for &(h, _) in &u.slots { SendMessageW(h as HWND, WM_SETFONT, nf as usize, 0); }
            if old != 0 { windows_sys::Win32::Graphics::Gdi::DeleteObject(old as _); }
        }
        let mut dwp = BeginDeferWindowPos(u.slots.len() as i32);
        for &(h, slot) in &u.slots {
            let mut r = place_fit(slot, &f);
            r.x -= sx;
            r.y -= sy;
            let hh = if is_combo(h, u) { r.h + 240 } else { r.h };
            if !dwp.is_null() { dwp = DeferWindowPos(dwp, h as HWND, std::ptr::null_mut(), r.x, r.y, r.w, hh, SWP_NOZORDER | SWP_NOACTIVATE); }
            else { MoveWindow(h as HWND, r.x, r.y, r.w, hh, 0); }
        }
        if !dwp.is_null() { EndDeferWindowPos(dwp); }
        windows_sys::Win32::Graphics::Gdi::InvalidateRect(w, std::ptr::null(), 1);
    }
    LAYING_OUT.store(false, Ordering::SeqCst);
}

/// WM_HSCROLL / WM_VSCROLL / wheel on the panel itself: move the canvas.
fn scroll(w: HWND, bar: i32, code: u32, wheel: i32) {
    let a = if bar == SB_HORZ as i32 { &SCROLL_X } else { &SCROLL_Y };
    let mut si: SCROLLINFO = unsafe { std::mem::zeroed() };
    si.cbSize = std::mem::size_of::<SCROLLINFO>() as u32;
    si.fMask = SIF_ALL;
    if unsafe { GetScrollInfo(w, bar, &mut si) } == 0 || si.nPage == 0 { return; }
    let line = 40;
    let page = si.nPage as i32;
    let pos = if wheel != 0 { si.nPos - wheel * line } else {
        match code as i32 {
            x if x == SB_LINEUP as i32 => si.nPos - line,
            x if x == SB_LINEDOWN as i32 => si.nPos + line,
            x if x == SB_PAGEUP as i32 => si.nPos - page,
            x if x == SB_PAGEDOWN as i32 => si.nPos + page,
            x if x == SB_THUMBTRACK as i32 || x == SB_THUMBPOSITION as i32 => si.nTrackPos,
            x if x == SB_TOP as i32 => 0,
            x if x == SB_BOTTOM as i32 => si.nMax,
            _ => return,
        }
    };
    a.store(pos.clamp(0, (si.nMax + 1 - page).max(0)), Ordering::Relaxed);
    relayout(w);
}
fn is_combo(h: isize, u: &Ui) -> bool { h == u.src || h == u.disk }

/// Refill a combo box, keeping the user's choice when it is still listed. `preselect`: select the first
/// item when nothing was chosen. (A CBS_DROPDOWNLIST ignores WM_SETTEXT, so the old refill lost the disk
/// choice on every hardware change and the box showed empty.)
fn combo_fill(h: isize, items: &[String], preselect: bool) {
    unsafe {
        let cur = get_text(h);
        SendMessageW(h as HWND, CB_RESETCONTENT, 0, 0);
        for it in items { SendMessageW(h as HWND, CB_ADDSTRING, 0, wide(it).as_ptr() as LPARAM); }
        let found = if cur.is_empty() { CB_ERR } else { SendMessageW(h as HWND, CB_FINDSTRINGEXACT, usize::MAX, wide(&cur).as_ptr() as LPARAM) as i32 };
        if found != CB_ERR { SendMessageW(h as HWND, CB_SETCURSEL, found as usize, 0); }
        else if cur.is_empty() && preselect && !items.is_empty() { SendMessageW(h as HWND, CB_SETCURSEL, 0, 0); }
        else if !cur.is_empty() && h == UI.get().map(|u| u.src).unwrap_or(0) { set_text(h, &cur); } // a typed path in the source box stays
    }
}

/// Set the log box, staying at the bottom only when the reader was already there.
fn set_log(h: isize, text: &str) {
    unsafe {
        let mut si: SCROLLINFO = std::mem::zeroed();
        si.cbSize = std::mem::size_of::<SCROLLINFO>() as u32;
        si.fMask = SIF_ALL;
        let had = GetScrollInfo(h as HWND, SB_VERT as i32, &mut si) != 0;
        let follow = !had || crate::panel_text::at_bottom(si.nPos, si.nPage, si.nMax);
        let first = SendMessageW(h as HWND, 0x00CE, 0, 0) as isize; // EM_GETFIRSTVISIBLELINE
        if !update_text(h, text) { return; }
        if follow { SendMessageW(h as HWND, 0x00B6, 0, 100000); } // EM_LINESCROLL to the end
        else if first > 0 { SendMessageW(h as HWND, 0x00B6, 0, first); }
    }
}

static LAST_HW: Mutex<String> = Mutex::new(String::new());

fn tick(u: &Ui) {
    update_text(u.status, &status_text(&u.s));
    update_text(u.prog, &progress_text());
    let mut log = crate::playbook::log_tail(60);
    if log.is_empty() {
        log = crate::events::recent(30).into_iter().map(|(_, m)| m).collect::<Vec<_>>().join("\n");
    }
    set_log(u.log, &log);
    let Some(hi) = HW_TEXT.lock().ok().and_then(|h| h.clone()) else { return };
    let mut last = LAST_HW.lock().unwrap_or_else(|e| e.into_inner());
    let key = format!("{}\u{1}{}\u{1}{}", hi.text, hi.disks.join("\u{2}"), hi.images.join("\u{2}"));
    if *last != key {
        update_text(u.hw, &hi.text);
        combo_fill(u.disk, &hi.disks, true); // first non-USB disk (user's choice 2026-12-14)
        combo_fill(u.src, &hi.images, hi.preselect);
        *last = key;
    }
}

fn ask(text: &str) -> bool {
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("ShellGate AI-PE").as_ptr(), MB_OKCANCEL | MB_ICONWARNING) == IDOK }
}
fn say(text: &str) {
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("ShellGate AI-PE").as_ptr(), MB_OK); }
}

fn start_playbook(u: &Ui, id: &str, params: serde_json::Value) {
    if crate::playbook::running() { say("有剧本还在跑，先等它结束或点「停止剧本」。"); return; }
    let p = match crate::playbook::find(&u.s, id) { Ok(p) => p, Err(e) => { say(&e); return; } };
    let vals = match p.bind(&params) { Ok(v) => v, Err(e) => { say(&format!("参数不对：{e}")); return; } };
    let warn = match p.danger.as_str() { "destroy" => Some(format!("{}\n\n会清空数据，确定继续？", p.summary)), "change" => Some(format!("{}\n\n确定继续？", p.summary)), _ => None };
    if let Some(w) = warn { if !ask(&w) { return; } }
    u.rt.spawn(crate::playbook::run(u.s.clone(), p, vals));
}

fn set_mode(u: &Ui, m: &str) {
    if u.s.token.is_empty() { say("U 盘里没有 shellgate\\shellgate.env，没法切换。"); return; }
    match crate::config::set_keys(std::path::Path::new(&u.s.env_file), &[("net", Some(m.to_string()))]) {
        Ok(()) => { u.rt.spawn(async { crate::request_restart() }); }
        Err(e) => say(&format!("保存失败：{e}")),
    }
}

fn shell(cmd: &str, args: &[&str]) {
    let _ = std::process::Command::new(cmd).args(args).spawn();
}

unsafe extern "system" fn wndproc(w: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let Some(u) = UI.get() else { return DefWindowProcW(w, msg, wp, lp) };
    match msg {
        WM_TIMER => { tick(u); 0 }
        WM_SIZE => { relayout(w); 0 }
        WM_VSCROLL => { scroll(w, SB_VERT as i32, (wp & 0xffff) as u32, 0); 0 }
        WM_HSCROLL => { scroll(w, SB_HORZ as i32, (wp & 0xffff) as u32, 0); 0 }
        WM_MOUSEWHEEL => { scroll(w, SB_VERT as i32, 0, ((wp >> 16) as u16 as i16 as i32) / 120); 0 }
        WM_DISPLAYCHANGE | WM_SETTINGCHANGE => {
            // a new resolution (or work area): stay maximised and fit it
            if IsZoomed(w) != 0 { ShowWindow(w, SW_MAXIMIZE); }
            relayout(w);
            DefWindowProcW(w, msg, wp, lp)
        }
        WM_GETMINMAXINFO => {
            // keep the client area at least the layout's minimum (plus the frame)
            let mi = &mut *(lp as *mut MINMAXINFO);
            // small enough for any screen: the panel shrinks, then scrolls
            mi.ptMinTrackSize.x = 480;
            mi.ptMinTrackSize.y = 360;
            0
        }
        WM_CLOSE => { if ask("关闭面板？（关掉后在命令行运行 shellgate --panel 可重新打开）") { DestroyWindow(w); } 0 }
        WM_DESTROY => { PostQuitMessage(0); 0 }
        WM_COMMAND => {
            let disk = get_text(u.disk).split_whitespace().next().unwrap_or("").to_string();
            match wp & 0xffff {
                B_HEALTH => start_playbook(u, "health", serde_json::json!({})),
                B_FIXBOOT => start_playbook(u, "fixboot", serde_json::json!({})),
                B_RESETPW => start_playbook(u, "resetpw", serde_json::json!({"user": get_text(u.user), "bitlocker_key": get_text(u.bkey)})),
                B_INSTALL => {
                    let src = get_text(u.src);
                    if src.trim().is_empty() { say("先在「安装源」里选或填 Windows 安装镜像（ISO / WIM / ESD）。"); }
                    else if disk.is_empty() { say("先在「磁盘」里选要装系统的盘（会清空这块盘）。U 盘不在列表里。"); }
                    else { start_playbook(u, "install", serde_json::json!({"source": src, "disk": disk, "user": "User"})); }
                }
                B_CANCEL => { if crate::playbook::cancel() { say("已停止。"); } }
                B_LOCAL => set_mode(u, "local"),
                B_LAN => set_mode(u, "lan"),
                B_TUNNEL => set_mode(u, "tunnel"),
                B_WIFI => {
                    let (ss, pk) = (get_text(u.ssid), get_text(u.psk));
                    if !pk.is_empty() && !(8..=63).contains(&pk.chars().count()) { say("Wi-Fi 密码要 8 到 63 位。"); }
                    else if u.s.token.is_empty() { say("U 盘里没有 shellgate\\shellgate.env，没法保存。"); }
                    else if crate::config::set_keys(std::path::Path::new(&u.s.env_file), &[("wifi_ssid", Some(ss).filter(|x| !x.is_empty())), ("wifi_psk", Some(pk).filter(|x| !x.is_empty()))]).is_ok() {
                        u.rt.spawn(async { crate::request_restart() });
                    }
                }
                B_CMD => shell("cmd.exe", &["/k", "cd /d X:\\"]),
                B_TOOLS => shell("mshta.exe", &["X:\\Program Files\\ShellGatePE\\menu.hta"]),
                B_REBOOT => { if ask("重启电脑？") { shell("wpeutil", &["reboot"]); } }
                B_OFF => { if ask("关机？") { shell("wpeutil", &["shutdown"]); } }
                _ => {}
            }
            0
        }
        _ => DefWindowProcW(w, msg, wp, lp),
    }
}
