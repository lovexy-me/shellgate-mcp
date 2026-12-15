//! Uplinks and automatic network bring-up (AI-PE phase 1: Windows / WinPE).
//! `links()` lists wired, Wi-Fi and USB-tethering (RNDIS / CDC) adapters; `autonet()` keeps the box
//! online: DHCP renew on a cabled adapter without an address, and the configured Wi-Fi (`wifi_ssid`,
//! `wifi_psk`, or exported profiles in `<config dir>/wifi/*.xml`) when nothing else is up.
//! Phase 2 hook: Linux returns no links here yet (nmcli/ip later); XP has no gateway list (Vista+ struct).

use serde_json::{json, Value};
use std::time::Duration;

use crate::config::Settings;

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub kind: &'static str, // wired | wifi | usb | other
    pub name: String,
    pub up: bool,
    pub ipv4: Option<String>,
    pub gateway: bool,
}

impl Link {
    pub fn usable(&self) -> bool {
        self.up && self.ipv4.is_some() && self.gateway
    }
    pub fn json(&self) -> Value {
        json!({"kind": self.kind, "name": self.name, "up": self.up, "ipv4": self.ipv4, "gateway": self.gateway})
    }
}

/// Adapter kind from its interface type and description (phones show up as RNDIS / CDC Ethernet).
pub fn classify(if_type: u32, desc: &str) -> &'static str {
    let d = desc.to_lowercase();
    if if_type == 71 {
        "wifi"
    } else if ["rndis", "remote ndis", "usb ethernet", "cdc ethernet", "cdc ncm", "android", "iphone", "apple mobile"].iter().any(|k| d.contains(k)) {
        "usb"
    } else if if_type == 6 {
        "wired"
    } else {
        "other"
    }
}

/// netsh WLAN profile for one network: WPA2-PSK/AES with a key, open without one.
pub fn wifi_profile_xml(ssid: &str, psk: &str) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;");
    let (auth, enc, key) = if psk.is_empty() {
        ("open", "none", String::new())
    } else {
        ("WPA2PSK", "AES", format!("<sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey>", esc(psk)))
    };
    format!(concat!(r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">"#,
        "<name>{n}</name><SSIDConfig><SSID><name>{n}</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode>",
        "<MSM><security><authEncryption><authentication>{a}</authentication><encryption>{e}</encryption><useOneX>false</useOneX></authEncryption>{k}</security></MSM></WLANProfile>"),
        n = esc(ssid), a = auth, e = enc, k = key)
}

/// One short line for logs and the panel.
pub fn summary(links: &[Link], online: bool) -> String {
    let up: Vec<String> = links.iter().filter(|l| l.usable()).map(|l| format!("{}:{}", l.kind, l.ipv4.as_deref().unwrap_or(""))).collect();
    format!("{} | internet {}", if up.is_empty() { "no uplink".to_string() } else { up.join(", ") }, if online { "ok" } else { "down" })
}

/// Internet reachability: a TCP connect to a public resolver (AliDNS first, works in mainland China).
pub fn online() -> bool {
    ["223.5.5.5:53", "1.1.1.1:443"].iter().any(|a| {
        a.parse().ok().map(|sa| std::net::TcpStream::connect_timeout(&sa, Duration::from_secs(3)).is_ok()).unwrap_or(false)
    })
}

#[cfg(not(windows))]
pub fn links() -> Vec<Link> {
    vec![]
}

#[cfg(windows)]
pub fn links() -> Vec<Link> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};
    let wide = |p: *const u16| -> String {
        if p.is_null() { return String::new(); }
        let mut n = 0;
        unsafe { while *p.add(n) != 0 { n += 1; } String::from_utf16_lossy(std::slice::from_raw_parts(p, n)) }
    };
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = vec![];
    for _ in 0..3 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        let r = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, GAA_FLAG_INCLUDE_GATEWAYS, std::ptr::null(), buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH, &mut size) };
        if r == 0 { break; }
        if r != 111 { return vec![]; } // ERROR_BUFFER_OVERFLOW: retry with `size`
    }
    let mut out = vec![];
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        let a = unsafe { &*p };
        p = a.Next;
        if a.IfType == 24 || a.IfType == 131 { continue; } // loopback, tunnel pseudo-interfaces
        let desc = wide(a.Description);
        let mut ipv4 = None;
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            let ua = unsafe { &*u };
            let sa = ua.Address.lpSockaddr;
            if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                let b = unsafe { (*(sa as *const SOCKADDR_IN)).sin_addr.S_un.S_addr }.to_ne_bytes();
                if b[0] != 169 { ipv4 = Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])); }
            }
            u = ua.Next;
        }
        out.push(Link { kind: classify(a.IfType, &desc), name: desc, up: a.OperStatus == 1, ipv4, gateway: !a.FirstGatewayAddress.is_null() });
    }
    out
}

#[cfg(windows)]
async fn run(exe: &str, args: &[&str]) -> String {
    let Some(path) = crate::platform::which(exe) else { return format!("{exe} not found") };
    let mut c = crate::platform::new_command(&path);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    match tokio::time::timeout(Duration::from_secs(60), c.output()).await {
        Ok(Ok(o)) => crate::net::exit_text(o.status.code()),
        Ok(Err(e)) => format!("cannot run: {e}"),
        Err(_) => "timed out".into(),
    }
}

/// Import the configured Wi-Fi network and any exported profiles, then connect. The key only ever
/// sits in a private temp file for the duration of `netsh wlan add profile`.
#[cfg(windows)]
async fn wifi_connect(s: &Settings) {
    let dir = std::path::Path::new(&s.env_file).parent().map(|d| d.join("wifi"));
    if let Some(d) = dir.filter(|d| d.is_dir()) {
        for f in std::fs::read_dir(&d).into_iter().flatten().flatten().filter(|f| f.path().extension().is_some_and(|e| e.eq_ignore_ascii_case("xml"))) {
            let r = run("netsh", &["wlan", "add", "profile", &format!("filename={}", f.path().display()), "user=all"]).await;
            crate::events::ev(format!("network: Wi-Fi profile {} imported ({r})", f.file_name().to_string_lossy()));
        }
    }
    if s.wifi_ssid.is_empty() { return; }
    let tmp = std::env::temp_dir().join(format!("sgwifi-{}.xml", crate::policy::random_hex(4)));
    let ok = {
        use std::io::Write;
        crate::platform::private_opts().write(true).create_new(true).open(&tmp)
            .and_then(|mut f| f.write_all(wifi_profile_xml(&s.wifi_ssid, &s.wifi_psk).as_bytes())).is_ok()
    };
    if ok {
        let r = run("netsh", &["wlan", "add", "profile", &format!("filename={}", tmp.display()), "user=all"]).await;
        crate::events::ev(format!("network: Wi-Fi profile {} saved ({r})", s.wifi_ssid));
    }
    let _ = std::fs::remove_file(&tmp);
    let r = run("netsh", &["wlan", "connect", &format!("name={}", s.wifi_ssid)]).await;
    crate::events::ev(format!("network: connecting Wi-Fi {} ({r})", s.wifi_ssid));
}

// ---------------------------------------------------------------- hot-plugged phone tethering (WinPE)
// A phone turned to USB tethering can sit in Device Manager as "RNDIS" with problem 28 (no driver).
// Real machine 12-14 (setupapi.dev.log): Android phones expose RNDIS as USB\Class_E0&SubClass_01&Prot_03,
// and no INF in WinPE matches it - rndiscmp.inf only lists USB\MS_COMP_RNDIS&MS_SUBCOMP_5162001 and
// USB\Class_EF&SubClass_04&Prot_01 (full Windows uses wceisvista.inf, which WinPE lacks). The PE build
// therefore stages its own sg-rndis.inf (those IDs -> netrndis.inf) so PnP binds the phone itself; as a
// fallback each autonet round looks for such devices and `drvload`s sg-rndis.inf (then the in-box INFs)
// once per device instance. Logs carry the class / hardware ID only (never the instance path, which can hold
// the phone's serial number).

/// Which in-box driver a driverless USB function wants, from its compatible / hardware IDs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tether { Rndis, Ncm, Ecm }

#[cfg_attr(not(windows), allow(dead_code))]
impl Tether {
    pub fn name(&self) -> &'static str {
        match self { Tether::Rndis => "RNDIS", Tether::Ncm => "CDC NCM", Tether::Ecm => "CDC ECM" }
    }
    /// INFs to try, in order: ShellGate's own (under Program Files\ShellGate\drivers, put there by the PE
    /// build) first, then in-box ones under <windir>\INF. Only files that exist are run.
    pub fn infs(&self) -> &'static [&'static str] {
        match self {
            Tether::Rndis => &["@sg-rndis\\sg-rndis.inf", "rndiscmp.inf", "netrndis.inf"],
            Tether::Ncm | Tether::Ecm => &["usbncm.inf", "usbecm.inf"],
        }
    }
    /// Full path of one entry of `infs()`: `@dir\\file` is under `sg_drivers`, the rest under `<windir>\INF`.
    pub fn inf_path(entry: &str, windir: &str, sg_drivers: &str) -> String {
        match entry.strip_prefix('@') {
            Some(rel) => format!("{sg_drivers}\\{rel}"),
            None => format!("{windir}\\INF\\{entry}"),
        }
    }
}

/// PnP problem code "drivers for this device are not installed" (CM_PROB_FAILED_INSTALL).
pub const PROB_NO_DRIVER: u32 = 28;

/// The tethering kind and the ID that matched it. `USB\Class_02&SubClass_02` without `Prot_FF` is a
/// modem (usbser), not RNDIS, so the protocol must match where it is listed.
pub fn tether_kind(ids: &[String]) -> Option<(Tether, String)> {
    const PATS: [(&str, Tether); 6] = [
        ("USB\\CLASS_E0&SUBCLASS_01&PROT_03", Tether::Rndis), // wireless controller / RNDIS (Android)
        ("USB\\CLASS_EF&SUBCLASS_04&PROT_01", Tether::Rndis), // misc / RNDIS over Ethernet
        ("USB\\MS_COMP_RNDIS", Tether::Rndis),                // MS OS descriptor compatible ID
        ("USB\\CLASS_02&SUBCLASS_02&PROT_FF", Tether::Rndis), // CDC ACM with vendor protocol = RNDIS
        ("USB\\CLASS_02&SUBCLASS_0D", Tether::Ncm),
        ("USB\\CLASS_02&SUBCLASS_06", Tether::Ecm),
    ];
    let norm: Vec<String> = ids.iter().map(|i| i.trim().to_ascii_uppercase()).collect();
    for (pat, kind) in PATS {
        if let Some(i) = norm.iter().position(|id| id.strip_prefix(pat).is_some_and(|rest| rest.is_empty() || rest.starts_with('&'))) {
            return Some((kind, ids[i].trim().to_string()));
        }
    }
    None
}

/// A device that may need a driver: its instance ID (kept in memory only), PnP problem code,
/// hardware IDs and compatible IDs.
#[derive(Clone, Debug, Default)]
pub struct PnpDev { pub instance: String, pub problem: u32, pub hwids: Vec<String>, pub compat: Vec<String> }

/// Devices to fix now: driverless (problem 28), tethering-shaped, not tried before. Returns
/// (index into `devs`, kind, matched ID).
pub fn tether_fixes(devs: &[PnpDev], tried: &std::collections::HashSet<String>) -> Vec<(usize, Tether, String)> {
    devs.iter().enumerate()
        .filter(|(_, d)| d.problem == PROB_NO_DRIVER && !d.instance.is_empty() && !tried.contains(&d.instance.to_ascii_uppercase()))
        .filter_map(|(i, d)| tether_kind(&[d.compat.clone(), d.hwids.clone()].concat()).map(|(k, id)| (i, k, id)))
        .collect()
}

// ---------------------------------------------------------------- universal NIC drivers (WinPE)
// The PE build puts SDIO's LAN + WLAN drivers on the ISO as \sgdrv\<arch>\netdrv.7z with index.tsv
// (hwid, folder id, INF name, DriverVer date, version, class, min OS; see editions/pe/pe-build/netdrv.py).
// Each autonet round, a driverless (problem 28) PCI / USB / SDIO device whose hardware or compatible
// ID is in the index gets its INF folder extracted to X:\sgdrv and drvloaded, once per device.

/// One index row: folder id, INF file name, DriverVer date (m/d/yyyy).
#[derive(Clone, Debug, PartialEq)]
pub struct NetDrv { pub id: String, pub inf: String, pub date: String }

/// index.tsv -> upper-case hardware ID -> rows.
pub fn parse_netidx(t: &str) -> std::collections::HashMap<String, Vec<NetDrv>> {
    let mut m: std::collections::HashMap<String, Vec<NetDrv>> = std::collections::HashMap::new();
    for l in t.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 4 || f[0].is_empty() { continue; }
        m.entry(f[0].trim().to_ascii_uppercase()).or_default().push(NetDrv { id: f[1].into(), inf: f[2].into(), date: f[3].into() });
    }
    m
}

fn date_key(d: &str) -> (u32, u32, u32) {
    let p: Vec<u32> = d.split('/').filter_map(|x| x.trim().parse().ok()).collect();
    if p.len() == 3 { (p[2], p[0], p[1]) } else { (0, 0, 0) }
}

/// The driver for a device: the most specific of its IDs that the index knows (hardware IDs in order,
/// then compatible IDs; never a bare class ID), newest DriverVer among that ID's rows.
pub fn netdrv_match(idx: &std::collections::HashMap<String, Vec<NetDrv>>, d: &PnpDev) -> Option<(NetDrv, String)> {
    let bus_ok = |id: &str| ["PCI\\", "USB\\", "SDIO\\"].iter().any(|b| id.starts_with(b));
    for id in d.hwids.iter().chain(d.compat.iter()) {
        let u = id.trim().to_ascii_uppercase();
        if !bus_ok(&u) || u.starts_with("PCI\\CC_") || u.starts_with("USB\\CLASS_") { continue; }
        if let Some(rows) = idx.get(&u) {
            if let Some(best) = rows.iter().max_by_key(|r| date_key(&r.date)) { return Some((best.clone(), id.trim().to_string())); }
        }
    }
    None
}

/// The device's first hardware ID for logs (vendor / product / interface, no serial), capped.
pub fn hwid_for_log(d: &PnpDev) -> String {
    d.hwids.first().map(|h| h.chars().take(60).collect()).unwrap_or_else(|| "?".into())
}

/// REG_MULTI_SZ (UTF-16, NUL-separated, double-NUL ended) to strings.
pub fn parse_multi_sz(b: &[u16]) -> Vec<String> {
    b.split(|c| *c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

#[cfg(windows)]
mod pnp {
    use super::{parse_multi_sz, PnpDev};
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;

    fn prop(inst: u32, which: u32) -> Vec<String> {
        let mut len: u32 = 0;
        unsafe { CM_Get_DevNode_Registry_PropertyW(inst, which, std::ptr::null_mut(), std::ptr::null_mut(), &mut len, 0) };
        if len == 0 { return vec![]; }
        let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
        let mut l2 = (buf.len() * 2) as u32;
        if unsafe { CM_Get_DevNode_Registry_PropertyW(inst, which, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut l2, 0) } != CR_SUCCESS { return vec![]; }
        parse_multi_sz(&buf)
    }

    /// Problem code of a present device (0 = none), None when it is not present.
    pub fn problem_of(instance: &str) -> Option<u32> {
        let w = crate::platform::wide(instance);
        let mut inst = 0u32;
        if unsafe { CM_Locate_DevNodeW(&mut inst, w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) } != CR_SUCCESS { return None; }
        let (mut st, mut prob) = (0u32, 0u32);
        if unsafe { CM_Get_DevNode_Status(&mut st, &mut prob, inst, 0) } != CR_SUCCESS { return None; }
        Some(if st & DN_HAS_PROBLEM != 0 { prob } else { 0 })
    }

    /// Present devices that have a problem, with their IDs.
    pub fn problem_devices() -> Vec<PnpDev> {
        let mut len = 0u32;
        if unsafe { CM_Get_Device_ID_List_SizeW(&mut len, std::ptr::null(), 0) } != CR_SUCCESS || len == 0 { return vec![]; }
        let mut buf = vec![0u16; len as usize + 2];
        if unsafe { CM_Get_Device_ID_ListW(std::ptr::null(), buf.as_mut_ptr(), buf.len() as u32, 0) } != CR_SUCCESS { return vec![]; }
        let mut out = vec![];
        for id in parse_multi_sz(&buf) {
            let w = crate::platform::wide(&id);
            let mut inst = 0u32;
            if unsafe { CM_Locate_DevNodeW(&mut inst, w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) } != CR_SUCCESS { continue; } // not present
            let (mut st, mut prob) = (0u32, 0u32);
            if unsafe { CM_Get_DevNode_Status(&mut st, &mut prob, inst, 0) } != CR_SUCCESS || st & DN_HAS_PROBLEM == 0 { continue; }
            out.push(PnpDev { instance: id, problem: prob, hwids: prop(inst, CM_DRP_HARDWAREID), compat: prop(inst, CM_DRP_COMPATIBLEIDS) });
        }
        out
    }

    /// Ask PnP to look at the whole tree again (what "Scan for hardware changes" does).
    pub fn rescan() -> bool {
        let mut root = 0u32;
        unsafe { CM_Locate_DevNodeW(&mut root, std::ptr::null(), CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS
            && CM_Reenumerate_DevNode(root, CM_REENUMERATE_SYNCHRONOUS) == CR_SUCCESS }
    }

    /// newdev!UpdateDriverForPlugAndPlayDevicesW for `id` with `inf`, loaded at run time so a PE
    /// without newdev.dll still starts. Returns a short result for the log.
    pub fn force_inf(id: &str, inf: &str) -> String {
        use windows_sys::Win32::Foundation::{GetLastError, BOOL};
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        type F = unsafe extern "system" fn(isize, *const u16, *const u16, u32, *mut BOOL) -> BOOL;
        let lib = unsafe { LoadLibraryW(crate::platform::wide("newdev.dll").as_ptr()) };
        if lib.is_null() { return "newdev.dll not available".into(); }
        let Some(f) = (unsafe { GetProcAddress(lib, c"UpdateDriverForPlugAndPlayDevicesW".as_ptr().cast()) }) else { return "UpdateDriverForPlugAndPlayDevicesW not found".into() };
        let f: F = unsafe { std::mem::transmute(f) };
        let (wid, winf) = (crate::platform::wide(id), crate::platform::wide(inf));
        let mut reboot: BOOL = 0;
        if unsafe { f(0, wid.as_ptr(), winf.as_ptr(), 1 /* INSTALLFLAG_FORCE */, &mut reboot) } != 0 { "ok".into() } else { format!("error {}", unsafe { GetLastError() }) }
    }
}

#[cfg(windows)]
async fn run_out(exe: &str, args: &[&str]) -> String {
    let Some(path) = crate::platform::which(exe) else { return format!("{exe} not found") };
    let mut c = crate::platform::new_command(&path);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    match tokio::time::timeout(Duration::from_secs(90), c.output()).await {
        Ok(Ok(o)) => {
            let t = crate::platform::decode_output(&[o.stdout, o.stderr].concat()).split_whitespace().collect::<Vec<_>>().join(" ");
            format!("{}{}{}", crate::net::exit_text(o.status.code()), if t.is_empty() { "" } else { ": " }, t.chars().take(160).collect::<String>())
        }
        Ok(Err(e)) => format!("cannot run: {e}"),
        Err(_) => "timed out".into(),
    }
}

/// WinPE: where the ISO's NIC driver pack is (the volume with \sgdrv\<arch>\index.tsv, the boot ISO first).
#[cfg(windows)]
fn netdrv_pack() -> Option<String> {
    let arch = if cfg!(target_pointer_width = "64") { "amd64" } else { "x86" };
    let id = std::env::var("SystemRoot").ok().and_then(|r| std::fs::read_to_string(std::path::Path::new(&r).join("System32").join("sgpe-id.txt")).ok()).unwrap_or_default();
    let mut vs = crate::platform::volumes();
    vs.sort_by_key(|v| !v.label.eq_ignore_ascii_case(id.trim()));
    vs.into_iter().map(|v| format!("{}sgdrv\\{arch}", if v.root.ends_with('\\') { v.root.clone() } else { format!("{}\\", v.root) }))
        .find(|d| std::path::Path::new(&format!("{d}\\index.tsv")).is_file())
}

#[cfg(windows)]
async fn run_path(exe: &str, args: &[&str]) -> (bool, String) {
    let mut c = crate::platform::new_command(exe);
    c.args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    match tokio::time::timeout(Duration::from_secs(180), c.output()).await {
        Ok(Ok(o)) => (o.status.success(), crate::platform::decode_output(&[o.stdout, o.stderr].concat()).split_whitespace().collect::<Vec<_>>().join(" ").chars().take(160).collect()),
        Ok(Err(e)) => (false, format!("cannot run: {e}")),
        Err(_) => (false, "timed out".into()),
    }
}

/// WinPE only: load the ISO pack's driver for driverless NICs. Results go to state "netdrv" (the panel
/// and /admin show them) and the event log. Returns true when it acted.
#[cfg(windows)]
async fn netpack_drivers(s: &Settings, tried: &mut std::collections::HashSet<String>, results: &mut Vec<Value>) -> bool {
    if !crate::platform::is_winpe() { return false; }
    let devs = tokio::task::spawn_blocking(pnp::problem_devices).await.unwrap_or_default();
    let todo: Vec<&PnpDev> = devs.iter().filter(|d| d.problem == PROB_NO_DRIVER && !d.instance.is_empty()
        && !tried.contains(&format!("nd:{}", d.instance.to_ascii_uppercase()))
        && tether_kind(&[d.compat.clone(), d.hwids.clone()].concat()).is_none()).collect();
    if todo.is_empty() { return false; }
    let log = |m: String| { crate::net::pe_log(&s.state_dir, &m); crate::events::ev(format!("network: {m}")); };
    let Some(pack) = tokio::task::spawn_blocking(netdrv_pack).await.ok().flatten() else {
        for d in &todo { tried.insert(format!("nd:{}", d.instance.to_ascii_uppercase())); }
        crate::events::set_state("netdrv", json!({"pack": null, "results": results}));
        log("no NIC driver pack (\\sgdrv) on any volume".into());
        return false;
    };
    let idx = parse_netidx(&std::fs::read_to_string(format!("{pack}\\index.tsv")).unwrap_or_default());
    let sz = std::env::var("ProgramFiles").unwrap_or_else(|_| "X:\\Program Files".into());
    let seven = [format!("{sz}\\ShellGatePE\\7zip\\7za.exe"), format!("{sz}\\ShellGatePE\\7zip-full\\7z.exe")].into_iter().find(|p| std::path::Path::new(p).is_file());
    let mut acted = false;
    for d in todo {
        tried.insert(format!("nd:{}", d.instance.to_ascii_uppercase()));
        let Some((drv, id)) = netdrv_match(&idx, d) else { continue };
        acted = true;
        let dir = format!("X:\\sgdrv\\drv\\{}", drv.id);
        let outcome = if let Some(sev) = &seven {
            let (ok, msg) = run_path(sev, &["x", "-y", "-oX:\\sgdrv", &format!("{pack}\\netdrv.7z"), &format!("drv\\{}\\*", drv.id)]).await;
            let inf = format!("{dir}\\{}", drv.inf);
            if !ok || !std::path::Path::new(&inf).is_file() { format!("extract failed: {msg}") } else {
                log(format!("drvload {} ({}) for {id} -> {}", drv.inf, drv.id, run_out("drvload", &[&inf]).await));
                let inst = d.instance.clone();
                let mut prob = tokio::task::spawn_blocking(move || { pnp::rescan(); std::thread::sleep(Duration::from_secs(3)); pnp::problem_of(&inst) }).await.ok().flatten();
                if prob == Some(PROB_NO_DRIVER) {
                    let (id2, inst) = (id.clone(), d.instance.clone());
                    let r = tokio::task::spawn_blocking(move || { let r = pnp::force_inf(&id2, &inf); pnp::rescan(); std::thread::sleep(Duration::from_secs(3)); (r, pnp::problem_of(&inst)) }).await.unwrap_or_default();
                    log(format!("still no driver after drvload; UpdateDriverForPlugAndPlayDevices -> {}", r.0));
                    prob = r.1;
                }
                match prob { Some(0) => "ok".into(), Some(p) => format!("problem code {p}"), None => "device gone".into() }
            }
        } else { "7-Zip not in the image".into() };
        log(format!("NIC driver {} for {}: {outcome}", drv.inf, hwid_for_log(d)));
        results.push(json!({"hwid": hwid_for_log(d), "matched": id, "inf": drv.inf, "id": drv.id, "date": drv.date, "result": outcome}));
    }
    crate::events::set_state("netdrv", json!({"pack": pack, "results": results}));
    acted
}

/// WinPE only: install the in-box driver for phones plugged in after boot. Returns true when it acted.
#[cfg(windows)]
async fn tether_drivers(s: &Settings, tried: &mut std::collections::HashSet<String>) -> bool {
    if !crate::platform::is_winpe() { return false; }
    let devs = tokio::task::spawn_blocking(pnp::problem_devices).await.unwrap_or_default();
    let todo = tether_fixes(&devs, tried);
    if todo.is_empty() { return false; }
    let log = |m: String| { crate::net::pe_log(&s.state_dir, &m); crate::events::ev(format!("network: {m}")); };
    let windir = std::env::var("SystemRoot").or_else(|_| std::env::var("windir")).unwrap_or_else(|_| "X:\\Windows".into());
    // the PE build copies sg-rndis.inf to X:\Program Files\ShellGate\drivers (next to shellgate.exe there)
    let sg_drivers = std::env::var("ProgramFiles").map(|p| format!("{p}\\ShellGate\\drivers")).unwrap_or_else(|_| "X:\\Program Files\\ShellGate\\drivers".into());
    for (i, kind, id) in todo {
        let d = &devs[i];
        tried.insert(d.instance.to_ascii_uppercase());
        let infs: Vec<String> = kind.infs().iter().map(|f| Tether::inf_path(f, &windir, &sg_drivers)).filter(|p| std::path::Path::new(p).is_file()).collect();
        log(format!("USB tethering device {} ({} via {id}) has no driver (code 28)", hwid_for_log(d), kind.name()));
        if infs.is_empty() {
            log(format!("no {} driver INF in {sg_drivers} or {windir}\\INF; add one to the stick's drivers", kind.name()));
            continue;
        }
        for inf in &infs {
            log(format!("drvload {inf} -> {}", run_out("drvload", &[inf]).await));
        }
        let inst = d.instance.clone();
        let mut prob = tokio::task::spawn_blocking(move || { pnp::rescan(); std::thread::sleep(Duration::from_secs(3)); pnp::problem_of(&inst) }).await.ok().flatten();
        if prob == Some(PROB_NO_DRIVER) {
            let (id2, inf0, inst) = (id.clone(), infs[0].clone(), d.instance.clone());
            let r = tokio::task::spawn_blocking(move || { let r = pnp::force_inf(&id2, &inf0); pnp::rescan(); std::thread::sleep(Duration::from_secs(3)); (r, pnp::problem_of(&inst)) }).await.unwrap_or_default();
            log(format!("still no driver after drvload; UpdateDriverForPlugAndPlayDevices({id}) -> {}", r.0));
            prob = r.1;
        }
        log(match prob {
            Some(0) => format!("{} driver installed for {}", kind.name(), hwid_for_log(d)),
            Some(p) => format!("{} after driver install: device problem code {p}", hwid_for_log(d)),
            None => format!("{} is gone (unplugged?)", hwid_for_log(d)),
        });
    }
    let ls = tokio::task::spawn_blocking(links).await.unwrap_or_default();
    let usb: Vec<&Link> = ls.iter().filter(|l| l.kind == "usb").collect();
    log(format!("links re-read: {} USB tethering adapter(s), {} with an address", usb.len(), usb.iter().filter(|l| l.ipv4.is_some()).count()));
    true
}

// ---------------------------------------------------------------- state machine
// Online(kind) while a usable uplink reaches the internet; otherwise one round of
// TryWired -> TryWifi (saved/configured networks) -> TryUsb (RNDIS), then Wait with a growing pause
// (8 s doubling to 60 s) and another round. Every phase change is published as event kind `net`.

#[derive(Clone, Debug, PartialEq)]
pub enum Phase { Probe, Online(&'static str), TryWired, TryWifi, TryUsb, Wait(u32) }

#[derive(Clone, Debug, PartialEq)]
pub enum Action { None, Renew(&'static str), WifiConnect }

impl Phase {
    pub fn name(&self) -> String {
        match self { Phase::Probe => "probe".into(), Phase::Online(k) => format!("online:{k}"), Phase::TryWired => "try-wired".into(),
                     Phase::TryWifi => "try-wifi".into(), Phase::TryUsb => "try-usb".into(), Phase::Wait(n) => format!("wait:{n}") }
    }
}

/// One step: the phase to move to, what to do now, and how long to wait before the next look.
pub fn step(ph: &Phase, links: &[Link], online: bool, wifi_known: bool) -> (Phase, Action, u64) {
    let usable = ["wired", "wifi", "usb"].into_iter().find(|k| links.iter().any(|l| l.kind == *k && l.usable()));
    if let (true, Some(k)) = (online, usable) {
        return (Phase::Online(k), Action::None, 30);
    }
    let up_no_ip = |k: &str| links.iter().any(|l| l.kind == k && l.up && l.ipv4.is_none());
    match ph {
        Phase::Probe | Phase::Online(_) | Phase::Wait(_) => (Phase::TryWired, if up_no_ip("wired") { Action::Renew("wired") } else { Action::None }, 3),
        Phase::TryWired => (Phase::TryWifi, if wifi_known && links.iter().any(|l| l.kind == "wifi") { Action::WifiConnect } else { Action::None }, 3),
        Phase::TryWifi => (Phase::TryUsb, if up_no_ip("usb") { Action::Renew("usb") } else { Action::None }, 3),
        Phase::TryUsb => (Phase::Wait(0), Action::None, 8),
    }
}

/// Pause before the next round after `n` failed rounds: 8, 16, 32, 60, 60 ... seconds.
pub fn backoff(n: u32) -> u64 {
    (8u64 << n.min(3)).min(60)
}

/// Keep the machine online (Windows / WinPE, `autonet=1`).
pub async fn autonet(s: Settings) {
    if !cfg!(windows) || !s.autonet {
        return;
    }
    let wifi_known = !s.wifi_ssid.is_empty() || std::path::Path::new(&s.env_file).parent().map(|d| d.join("wifi").is_dir()).unwrap_or(false);
    let mut ph = Phase::Probe;
    let mut rounds: u32 = 0;
    let mut last = String::new();
    #[cfg(windows)]
    let mut tried = std::collections::HashSet::new();
    #[cfg(windows)]
    let mut nd_results: Vec<Value> = vec![];
    #[cfg(windows)]
    if crate::platform::is_winpe() {
        let pack = tokio::task::spawn_blocking(netdrv_pack).await.ok().flatten();
        crate::events::set_state("netdrv", json!({"pack": pack, "results": []}));
    }
    loop {
        // a phone plugged in after boot gets no driver from WinPE's PnP: install it before looking at links
        #[cfg(windows)]
        tether_drivers(&s, &mut tried).await;
        // NICs WinPE has no driver for: the ISO's SDIO pack, matched by hardware ID
        #[cfg(windows)]
        netpack_drivers(&s, &mut tried, &mut nd_results).await;
        let (ls, on) = tokio::task::spawn_blocking(|| (links(), online())).await.unwrap_or_default();
        let (next, act, mut wait) = step(&ph, &ls, on, wifi_known);
        match (&ph, &next) {
            (Phase::TryUsb, Phase::Wait(_)) => { wait = backoff(rounds); rounds += 1; }
            (_, Phase::Online(_)) => rounds = 0,
            _ => {}
        }
        let sum = summary(&ls, on);
        if next.name() != last || matches!(act, Action::Renew(_) | Action::WifiConnect) {
            crate::events::set_state("net", json!({"phase": next.name(), "online": on, "summary": sum, "round": rounds,
                "links": ls.iter().map(Link::json).collect::<Vec<_>>()}));
            if next.name() != last { crate::events::ev(format!("network: {} ({sum})", next.name())); }
            last = next.name();
        }
        #[cfg(windows)]
        match act {
            Action::Renew(k) => crate::events::ev(format!("network: {k} link without address, DHCP renew ({})", run("ipconfig", &["/renew"]).await)),
            Action::WifiConnect => wifi_connect(&s).await,
            Action::None => {}
        }
        #[cfg(not(windows))]
        let _ = act;
        ph = next;
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn netdrv_index_match() {
        let idx = parse_netidx("PCI\\VEN_10EC&DEV_8139\tabc\tnetrtl.inf\t1/2/2008\t5.1\tnet\t5.1\nPCI\\VEN_10EC&DEV_8139\tdef\trtl8139.inf\t6/30/2015\t6.1\tnet\t6.1\nPCI\\VEN_8086&DEV_15BC&SUBSYS_000\tx1\te1d.inf\t3/1/2024\t12\tnet\t10.0\nPCI\\CC_0200\tbad\tcls.inf\t1/1/2030\t1\tnet\t10.0\n");
        let d = |h: &[&str], c: &[&str]| PnpDev { instance: "PCI\\X".into(), problem: 28, hwids: h.iter().map(|s| s.to_string()).collect(), compat: c.iter().map(|s| s.to_string()).collect() };
        let (r, id) = netdrv_match(&idx, &d(&["PCI\\VEN_10EC&DEV_8139&SUBSYS_11001AF4&REV_20", "PCI\\VEN_10EC&DEV_8139"], &["PCI\\CC_0200"])).unwrap();
        assert_eq!((r.id.as_str(), id.as_str()), ("def", "PCI\\VEN_10EC&DEV_8139"));   // newest DriverVer
        assert!(netdrv_match(&idx, &d(&["PCI\\VEN_1234&DEV_1111"], &["PCI\\CC_0200"])).is_none());   // never a class ID
        assert!(netdrv_match(&idx, &d(&["ACPI\\VEN_10EC&DEV_8139"], &[])).is_none());
        assert_eq!(netdrv_match(&idx, &d(&["pci\\ven_8086&dev_15bc&subsys_000"], &[])).unwrap().0.inf, "e1d.inf");
    }
    use super::*;

    #[test]
    fn classify_kinds() {
        assert_eq!(classify(71, "Intel Wi-Fi 6 AX201"), "wifi");
        assert_eq!(classify(6, "Remote NDIS based Internet Sharing Device"), "usb");
        assert_eq!(classify(6, "Intel(R) PRO/1000 MT Network Connection"), "wired");
        assert_eq!(classify(6, "Apple Mobile Device Ethernet"), "usb");
        assert_eq!(classify(23, "WAN Miniport (PPPOE)"), "other");
    }

    #[test]
    fn wifi_xml_escapes_and_modes() {
        let x = wifi_profile_xml("Home & <5G>", "p\"w'd<1>");
        assert!(x.contains("<name>Home &amp; &lt;5G&gt;</name>"));
        assert!(x.contains("<keyMaterial>p&quot;w&apos;d&lt;1&gt;</keyMaterial>"));
        assert!(x.contains("WPA2PSK") && x.contains("AES"));
        let o = wifi_profile_xml("Cafe", "");
        assert!(o.contains("<authentication>open</authentication>") && !o.contains("sharedKey"));
    }

    #[test]
    fn state_machine_order_and_backoff() {
        let l = |k: &'static str, up: bool, ip: bool| Link { kind: k, name: k.into(), up, ipv4: ip.then(|| "10.0.0.2".into()), gateway: ip };
        // offline, cable plugged without address: renew wired, then Wi-Fi, then USB, then wait
        let ls = vec![l("wired", true, false), l("wifi", false, false), l("usb", true, false)];
        let (p, a, _) = step(&Phase::Probe, &ls, false, true);
        assert_eq!((p.clone(), a), (Phase::TryWired, Action::Renew("wired")));
        let (p, a, _) = step(&p, &ls, false, true);
        assert_eq!((p.clone(), a), (Phase::TryWifi, Action::WifiConnect));
        let (p, a, _) = step(&p, &ls, false, true);
        assert_eq!((p.clone(), a), (Phase::TryUsb, Action::Renew("usb")));
        let (p, _, _) = step(&p, &ls, false, true);
        assert_eq!(p, Phase::Wait(0));
        assert_eq!(step(&p, &ls, false, true).0, Phase::TryWired);
        // no saved Wi-Fi: no connect attempt
        assert_eq!(step(&Phase::TryWired, &ls, false, false).1, Action::None);
        // online through the phone: Online(usb) from any phase
        let ok = vec![l("wired", false, false), l("usb", true, true)];
        assert_eq!(step(&Phase::TryWifi, &ok, true, true).0, Phase::Online("usb"));
        // a usable link but no internet keeps trying
        assert_eq!(step(&Phase::Online("wired"), &ok, false, true).0, Phase::TryWired);
        assert_eq!((backoff(0), backoff(1), backoff(2), backoff(3), backoff(9)), (8, 16, 32, 60, 60));
    }

    #[test]
    fn summary_line() {
        let l = vec![
            Link { kind: "usb", name: "RNDIS".into(), up: true, ipv4: Some("192.168.42.2".into()), gateway: true },
            Link { kind: "wired", name: "e1000".into(), up: false, ipv4: None, gateway: false },
        ];
        assert_eq!(summary(&l, true), "usb:192.168.42.2 | internet ok");
        assert_eq!(summary(&l[1..], false), "no uplink | internet down");
    }

    #[test]
    fn tether_ids() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // the real phone from the bug report (Xiaomi, USB tethering)
        let phone = v(&["USB\\Class_e0&SubClass_01&Prot_03", "USB\\Class_e0&SubClass_01", "USB\\Class_e0"]);
        assert_eq!(tether_kind(&phone), Some((Tether::Rndis, "USB\\Class_e0&SubClass_01&Prot_03".into())));
        assert_eq!(tether_kind(&v(&["USB\\Class_EF&SubClass_04&Prot_01"])).unwrap().0, Tether::Rndis);
        assert_eq!(tether_kind(&v(&["USB\\MS_COMP_RNDIS"])).unwrap().0, Tether::Rndis);
        assert_eq!(tether_kind(&v(&["USB\\Class_02&SubClass_02&Prot_FF"])).unwrap().0, Tether::Rndis);
        assert_eq!(tether_kind(&v(&["USB\\Class_02&SubClass_0D&Prot_00", "USB\\Class_02"])).unwrap().0, Tether::Ncm);
        assert_eq!(tether_kind(&v(&["USB\\Class_02&SubClass_06"])).unwrap().0, Tether::Ecm);
        // RNDIS wins over ECM when a function lists both
        assert_eq!(tether_kind(&v(&["USB\\Class_02&SubClass_06", "USB\\MS_COMP_RNDIS"])).unwrap().0, Tether::Rndis);
        // not tethering: a CDC ACM modem, a mass-storage stick, a near miss on the subclass, the bare class
        assert_eq!(tether_kind(&v(&["USB\\Class_02&SubClass_02&Prot_01", "USB\\Class_02&SubClass_02"])), None);
        assert_eq!(tether_kind(&v(&["USB\\Class_08&SubClass_06&Prot_50"])), None);
        assert_eq!(tether_kind(&v(&["USB\\Class_02&SubClass_060"])), None);
        assert_eq!(tether_kind(&v(&["USB\\Class_e0"])), None);
        assert_eq!(tether_kind(&[]), None);
        assert_eq!(Tether::Rndis.infs(), &["@sg-rndis\\sg-rndis.inf", "rndiscmp.inf", "netrndis.inf"]);
        assert_eq!(Tether::inf_path(Tether::Rndis.infs()[0], "X:\\Windows", "X:\\Program Files\\ShellGate\\drivers"),
                   "X:\\Program Files\\ShellGate\\drivers\\sg-rndis\\sg-rndis.inf");
        assert_eq!(Tether::inf_path("rndiscmp.inf", "X:\\Windows", "D"), "X:\\Windows\\INF\\rndiscmp.inf");
    }

    #[test]
    fn tether_fix_once_per_instance() {
        let dev = |inst: &str, prob: u32, compat: &[&str]| PnpDev { instance: inst.into(), problem: prob,
            hwids: vec!["USB\\VID_2717&PID_FF88&MI_00".into()], compat: compat.iter().map(|s| s.to_string()).collect() };
        let devs = vec![
            dev("USB\\VID_2717&PID_FF88&MI_00\\7&1&0&0000", 28, &["USB\\Class_e0&SubClass_01&Prot_03"]),
            dev("USB\\VID_2717&PID_FF88&MI_01\\7&1&0&0001", 28, &["USB\\Class_ff&SubClass_42&Prot_01"]), // adb interface
            dev("USB\\VID_0525&PID_A4A2\\1", 10, &["USB\\Class_02&SubClass_06"]),                         // has a driver, failed to start
            dev("", 28, &["USB\\MS_COMP_RNDIS"]),
        ];
        let mut tried = std::collections::HashSet::new();
        let f = tether_fixes(&devs, &tried);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].0, f[0].1), (0, Tether::Rndis));
        tried.insert(devs[0].instance.to_ascii_uppercase());
        assert!(tether_fixes(&devs, &tried).is_empty());
        // the log line carries the hardware ID, never the instance path (it can hold the serial)
        assert_eq!(hwid_for_log(&devs[0]), "USB\\VID_2717&PID_FF88&MI_00");
        assert!(!hwid_for_log(&devs[0]).contains("7&1"));
    }

    #[test]
    fn multi_sz() {
        let w: Vec<u16> = "A\0BC\0\0".encode_utf16().collect();
        assert_eq!(parse_multi_sz(&w), vec!["A".to_string(), "BC".to_string()]);
        assert!(parse_multi_sz(&[0, 0]).is_empty());
    }
}
