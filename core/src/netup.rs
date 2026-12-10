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
        Ok(Ok(o)) => format!("exit {:?}", o.status.code()),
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
    loop {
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
}
