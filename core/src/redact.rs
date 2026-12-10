//! Output redaction, identical in behaviour to src/shellgate/redact.py.
//!
//! Every rule is "candidate regex + boundary/validity check in code" (the regex crate has no
//! look-around). Placeholders: <ip> <ipv6> <mac> <key> <token> <uuid> <x> <domain>, and with pii on
//! <email> <phone> <imei> <serial> <ssid>. tests/redact_corpus.tsv is shared with the Python build.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::Ipv6Addr;
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde_json::Value;

pub const ORDER: &[&str] = &["ip", "ipv6", "mac", "key", "token", "uuid", "secret", "domain", "pii"];
const SECRET_NAMES: &str = "password|passwd|passphrase|secret|token|api[_-]?key|apikey|private[_-]?key\
|preshared[_-]?key|wpapsk[0-9]{0,2}|psk_keys|psk[0-9]{1,2}|psk|authorization|bearer|keys|key|pass";
const NEED_SEP: &[&str] = &["key", "token", "psk", "secret", "bearer", "pass"];

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Counts(pub BTreeMap<&'static str, usize>);

impl Counts {
    fn hit(&mut self, kind: &'static str) {
        *self.0.entry(kind).or_insert(0) += 1;
    }
    pub fn is_empty(&self) -> bool {
        self.0.values().all(|v| *v == 0)
    }
    pub fn footer(&self) -> String {
        let parts: Vec<String> = ORDER.iter()
            .filter_map(|k| self.0.get(k).filter(|n| **n > 0).map(|n| format!("{k}={n}")))
            .collect();
        if parts.is_empty() { String::new() } else { format!("[redacted: {}]", parts.join(" ")) }
    }
}

struct Rx {
    pem: Regex,
    kv: Regex,
    uci: Regex,
    bearer: Regex,
    jwt: Regex,
    vendor: Regex,
    cli_pw: Regex,
    uuid: Regex,
    ipv4: Regex,
    ipv4_prefix: Regex,
    ipv4_underscore: Regex,
    version_ctx: Regex,
    ipv6: Regex,
    ipv6_port: Regex,
    ipv6_looks_global: Regex,
    mac: Regex,
    bridge_id: Regex,
    run: Regex,
}

/// Stable per-process tag for a MAC: same device -> same tag within one server run, so
/// clients can be told apart, but the keyed hash (random key per start) can't be reversed
/// or linked across restarts.
fn mac_tag(hex12: &str) -> String {
    static K: OnceLock<RandomState> = OnceLock::new();
    let mut h = K.get_or_init(RandomState::new).build_hasher();
    h.write(hex12.to_ascii_lowercase().as_bytes());
    format!("<mac:{:06x}>", h.finish() & 0xff_ffff)
}

/// Compile a redaction pattern with a small lazy-DFA cache: the default (2 MB per pattern) let a
/// big output grow the process by several MB; 256 KB keeps the speed on logs and caps the memory.
fn re_new(p: &str) -> Result<Regex, regex::Error> {
    regex::RegexBuilder::new(p).dfa_size_limit(256 << 10).build()
}

fn rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| Rx {
        pem: re_new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
        kv: re_new(&format!(
            r#"(?i)([A-Za-z0-9_.-]*?)({SECRET_NAMES})(["']?[ \t]*[:=][ \t]*)("[^"\n]*"|'[^'\n]*'|(?:bearer|basic)[ \t]+[^\s"',;]+|[^\s"',;]+)"#
        )).unwrap(),
        uci: re_new(&format!(
            r#"(?i)\b(option|list)([ \t]+)({SECRET_NAMES})([ \t]+)('[^'\n]*'|"[^"\n]*"|[^\s'"]+)"#
        )).unwrap(),
        bearer: re_new(r"(?i)\b(bearer)([ \t]+)([A-Za-z0-9._~+/=-]{8,})").unwrap(),
        jwt: re_new(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*").unwrap(),
        vendor: re_new(r"(?:sk-(?:proj-|ant-|or-)?|gsk_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[abposr]-|ibp_|cfat_|cfut_|glpat-|hf_|xai-|AIza)[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}").unwrap(),
        cli_pw: re_new(r#"\b(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass)\b([^\n|;&]*?[ \t]-p)([ \t]*)([^\s'"]+|'[^'\n]*'|"[^"\n]*")"#).unwrap(),
        uuid: re_new(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}").unwrap(),
        ipv4: re_new(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}").unwrap(),
        // partial prefixes: "198.51.100." "198.51.100.x" "198.51.100.*" "198.51.100/24" "198.51.*.*"
        ipv4_prefix: re_new(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,2}(?:\.[*xX]){0,2}\.?(?:/[0-9]{1,2})?").unwrap(),
        // identifier form: Allow_198_51_100_Net, from_203_0_113_7
        ipv4_underscore: re_new(r"[0-9]{1,3}(?:_[0-9]{1,3}){2,3}").unwrap(),
        version_ctx: re_new(r"(?i)(?:\b(?:version|ver|release|build|kernel|firmware|fw|v|rev|revision|driver|bios)[ \t]*[:=]?[ \t]*|[ \t(][A-Za-z][A-Za-z0-9_.-]{1,30}/)$").unwrap(),
        ipv6: re_new(r"[0-9A-Fa-f]{0,5}(?::[0-9A-Fa-f]{0,5}){2,8}(?:%[A-Za-z0-9_.-]+)?").unwrap(),
        ipv6_port: re_new(r"^(.*[0-9A-Fa-f:]):([0-9]{1,5})$").unwrap(),
        ipv6_looks_global: re_new(r"(?:^|:)[23][0-9A-Fa-f]{3}(?::[0-9A-Fa-f]{0,5}){3,}").unwrap(),
        mac: re_new(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}").unwrap(),
        // Linux bridge id: 8000.0242ac110002 (priority.mac)
        bridge_id: re_new(r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{12}").unwrap(),
        run: re_new(r"[A-Za-z0-9+/_-]{43,}={0,2}").unwrap(), // shorter runs are never redacted
    })
}

// ---------------------------------------------------------------- extra rules (v0.2.7)
// Same table as _EXTRA_SPEC in redact.py: (name, pattern, group (0 = whole), replacement, kind,
// left, right, pii). left/right: None = no check; Some(set) = the neighbouring char must not be an
// ASCII letter/digit/underscore nor in set. Replacement "=" keeps quotes (<x>).
type ExtraSpec = (&'static str, &'static str, usize, &'static str, &'static str, Option<&'static str>, Option<&'static str>, bool);
const EXTRA_SPEC: &[ExtraSpec] = &[
    ("crypt", r"\$(?:1|2[abxy]|5|6|y|gy|7|apr1)\$[./A-Za-z0-9$=,+-]{8,}", 0, "<x>", "secret", Some("$"), None, false),
    ("aws_secret", r"[A-Za-z0-9/+]{40}", 0, "<x>", "secret", Some("/+="), Some("/+="), false),
    ("prefixed", concat!(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}",
        r"|sk-(?:proj-|ant-(?:api[0-9]+-)?|or-v1-|svcacct-)?[A-Za-z0-9_-]{20,}|gsk_[A-Za-z0-9]{40,}",
        r"|xox[abprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}",
        r"|hf_[A-Za-z0-9]{30,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}",
        r"|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"), 0, "<token>", "token", Some("-"), Some(""), false),
    ("url_userinfo", r"([A-Za-z][A-Za-z0-9+.-]{1,15}://)([^\s/@:<>]*):([^\s/@<>]+)@", 3, "<x>", "secret", None, None, false),
    ("proxy_userinfo", r"(?i)(?:^|[^A-Za-z0-9+.-])((?:ss|ssr|trojan|hysteria2?|hy2|tuic|anytls|socks5?h?)://)([^\s@/:<>]+)@", 2, "<x>", "secret", Some(""), None, false),
    ("vmess", r"(?:^|[^A-Za-z0-9+.-])(vmess://)([A-Za-z0-9+/=_-]{16,})", 2, "<x>", "secret", Some(""), None, false),
    ("mysql_p", r#"\b(?:mysql\w*|mariadb[\w-]*)[^\n]*?[ \t]-p([^\s'"<]\S*|'[^'\n]*'|"[^"\n]*")"#, 1, "=", "secret", None, None, false),
    ("sshpass_p", r#"\bsshpass\b[^\n]*?[ \t]-p[ \t]*([^\s'"<]\S*|'[^'\n]*'|"[^"\n]*")"#, 1, "=", "secret", None, None, false),
    ("user_pass_flag", r#"(?m)(?:^|[ \t])(?:-u|--user|--proxy-user|--http-user)(?:[ \t]+|=)['"]?([^\s:'"<]+):([^\s'"]+)"#, 2, "<x>", "secret", None, None, false),
    ("smb_user_pass", r#"(?m)(?:^|[ \t])-U[ \t]*['"]?([^\s%'"]+)%([^\s'"]+)"#, 2, "<x>", "secret", None, None, false),
    ("secret_flag", concat!(r"(?im)(?:^|[ \t])--?(?:password|passwd|pass|pwd|token|secret|api-?key|auth-?key|access-?token",
        r"|psk|cookie|http-password|ftp-password|proxy-password|tunnel-token)(?:[ \t]+|=)",
        r#"([^\s'"<-][^\s'"]*|'[^'\n]*'|"[^"\n]*")"#), 1, "=", "secret", None, None, false),
    ("udp_tunnel_key", r#"(?im)\b(?:udp2raw\w*|speederv2\w*|tinyvpn\w*|tinyfecvpn\w*)\b[^\n]*?[ \t](?:-k|--key)(?:[ \t]+|=)([^\s'"<-][^\s'"]*|'[^'\n]*'|"[^"\n]*")"#, 1, "=", "secret", None, None, false),
    ("wifi_conf", concat!(r"(?im)^([ \t]*(?:WPAPSK[0-9]*|WPA_PSK[0-9]*|PSK_KEYS|RADIUS_Key[0-9]*|WEP_?KEY[0-9_]*",
        r"|Key[1-4]Str[0-9]*|sae_password|wpa_passphrase|wpa_psk)[ \t]*=[ \t]*)([^\r\n]+)"), 2, "<x>", "secret", None, None, false),
    ("netsh_key", r"(?im)^([ \t]*(?:Key Content|关键内容|密钥内容)[ \t]*:[ \t]*)([^\r\n]+)", 2, "<x>", "secret", None, None, false),
    ("cookie_header", r"(?im)^([ \t<>]*(?:set-cookie|cookie)[ \t]*:[ \t]*)([^\r\n]+)", 2, "<x>", "secret", None, None, false),
    ("cookie_quoted", r#"(?i)(["'](?:set-)?cookie["'][ \t]*:[ \t]*)("[^"\n]*"|'[^'\n]*')"#, 2, "=", "secret", None, None, false),
    ("chap_secrets", r#"(?m)^([ \t]*"[^"\n]+"[ \t]+(?:\*|"[^"\n]*"|[^\s"]+)[ \t]+)("[^"\n]+")"#, 2, "=", "secret", None, None, false),
    ("url_key", r"([#?&](?:k|admin_key)=)([A-Za-z0-9_-]{16,})", 2, "<x>", "secret", None, Some(""), false),
    ("hex_in_key_ctx", r"(?i)\b(?:key|token|secret|password|passwd|psk|hmac|apikey)\b[^\n]{0,24}?([0-9a-fA-F]{32,128})", 1, "<x>", "secret", Some(""), Some(""), false),
    ("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.([A-Za-z]{2,})", 0, "<email>", "pii", Some(".%+-"), Some(""), true),
    ("cn_mobile", r"(?:\+?86[- ]?)?1[3-9][0-9](?:[- ]?[0-9]{4}){2}", 0, "<phone>", "pii", Some("._+/:-"), Some("._"), true),
    ("imei", r"(?i)\b(?:imei|meid)[0-9]?[^\n0-9<]{0,12}([0-9]{14,17})", 1, "<imei>", "pii", Some(""), Some(""), true),
    ("serial", r#"(?i)(ro\.(?:boot\.)?serialno|\bserial[ _]?(?:number|no)?)([\]"']?[ \t]*[:=][ \t]*[\["']?)([A-Za-z0-9][A-Za-z0-9._-]{5,})"#, 3, "<serial>", "pii", None, Some(""), true),
    ("ssid", r#"(?im)(^[ \t]*|[ \t,{;"'])(e?ssid[ \t]*[0-9]*)(["']?[ \t]*[:=][ \t]*|[ \t]+)("[^"\n]*"|'[^'\n]*'|[^\r\n,;}"'<]+)"#, 4, "<ssid>", "pii", None, None, true),
];
const LOCAL_TLDS: &[&str] = &["local", "lan", "home", "internal", "localdomain", "arpa", "localhost", "intranet"];

struct Extra {
    name: &'static str,
    re: Regex,
    group: usize,
    rep: &'static str,
    kind: &'static str,
    left: Option<&'static str>,
    right: Option<&'static str>,
    pii: bool,
}

fn extras() -> &'static Vec<Extra> {
    static E: OnceLock<Vec<Extra>> = OnceLock::new();
    E.get_or_init(|| EXTRA_SPEC.iter().map(|&(name, p, group, rep, kind, left, right, pii)| Extra {
        name, re: re_new(p).unwrap_or_else(|e| panic!("extra rule {name}: {e}")), group, rep, kind, left, right, pii,
    }).collect())
}

fn blocked(c: Option<char>, set: Option<&str>) -> bool {
    set.is_some_and(|s| is_word(c) || is_in(c, s))
}

fn extra_ok(name: &str, m: &Captures, g: usize, t: &str) -> bool {
    let mg = m.get(g).unwrap();
    let v = mg.as_str();
    match name {
        "aws_secret" => {
            if !(v.bytes().any(|b| b.is_ascii_uppercase()) && v.bytes().any(|b| b.is_ascii_lowercase())
                && v.bytes().any(|b| b.is_ascii_digit()) && (v.contains('/') || v.contains('+'))) {
                return false;
            }
            let m0 = m.get(0).unwrap();
            let ls = t[..m0.start()].rfind('\n').map_or(0, |i| i + 1);
            let le = t[m0.end()..].find('\n').map_or(t.len(), |i| m0.end() + i);
            let line = t[ls..le].to_lowercase();
            line.contains("aws") || line.contains("akia") || line.contains("asia")
        }
        "email" => {
            let local = v.split('@').next().unwrap_or("");
            let tld = m.get(1).unwrap().as_str().to_lowercase();
            !local.eq_ignore_ascii_case("git") && !LOCAL_TLDS.contains(&tld.as_str())
        }
        "user_pass_flag" => {
            let user = m.get(1).unwrap().as_str();
            let digits = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit());
            !(digits(user) && digits(v))
        }
        "ssid" => !v.trim().trim_matches(|c| c == '\'' || c == '"').trim().is_empty(),
        _ => true,
    }
}

fn extra_rep(name: &str, rep: &str, v: &str) -> String {
    if rep == "=" {
        return mask_value(v);
    }
    let q = v.chars().next();
    if let Some(q) = q.filter(|c| *c == '\'' || *c == '"') {
        if v.len() >= 2 && v.ends_with(q) && (name == "ssid" || name == "serial") {
            return format!("{q}{rep}{q}");
        }
    }
    if name == "ssid" {
        return format!("{rep}{}", &v[v.trim_end().len()..]);
    }
    rep.to_string()
}

/// Up to 40 chars before i; a leading space stands for the start of the text.
fn ctx(t: &str, i: usize) -> String {
    let mut st = i.saturating_sub(40);
    while !t.is_char_boundary(st) { st += 1; }
    format!("{}{}", if st == 0 { " " } else { "" }, &t[st..i])
}

fn before(t: &str, i: usize) -> Option<char> {
    t[..i].chars().next_back()
}
fn after(t: &str, j: usize) -> Option<char> {
    t[j..].chars().next()
}
fn is_alnum(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric())
}
fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}
fn is_in(c: Option<char>, set: &str) -> bool {
    c.is_some_and(|c| set.contains(c))
}

/// Replace each match with f(caps, text); None keeps the original.
/// Like `sub`, in place: the string is rebuilt only when a replacement happens, so a pass that
/// finds nothing costs one scan and no copy.
fn sub_in<F: FnMut(&Captures, &str) -> Option<String>>(re: &Regex, t: &mut String, mut f: F) {
    let mut out = String::new();
    let mut last = 0;
    for caps in re.captures_iter(t) {
        let m = caps.get(0).unwrap();
        if let Some(rep) = f(&caps, t) {
            if out.capacity() == 0 {
                out.reserve(t.len());
            }
            out.push_str(&t[last..m.start()]);
            out.push_str(&rep);
            last = m.end();
        }
    }
    if out.capacity() == 0 {
        return;
    }
    out.push_str(&t[last..]);
    *t = out;
}

#[allow(dead_code)]
fn sub<F: FnMut(&Captures, &str) -> Option<String>>(re: &Regex, text: &str, mut f: F) -> String {
    let mut out = String::new();
    let mut last = 0;
    let mut changed = false;
    for caps in re.captures_iter(text) {
        let m = caps.get(0).unwrap();
        if let Some(rep) = f(&caps, text) {
            out.push_str(&text[last..m.start()]);
            out.push_str(&rep);
            last = m.end();
            changed = true;
        }
    }
    if !changed {
        return text.to_string();
    }
    out.push_str(&text[last..]);
    out
}

/// s[i-1] is ':'; true when it ends a label such as "Sta:" rather than a hex chain.
fn label_colon(s: &str, i: usize) -> bool {
    let b = s.as_bytes();
    if i == 0 || b[i - 1] != b':' {
        return false;
    }
    let mut j = i - 1;
    while j > 0 && b[j - 1].is_ascii_alphanumeric() {
        j -= 1;
    }
    let seg = &b[j..i - 1];
    !seg.is_empty() && !seg.iter().all(|c| c.is_ascii_hexdigit()) && (j == 0 || b[j - 1] != b':')
}

fn is_placeholder(v: &str) -> bool {
    let v = v.trim_matches(|c| c == '\'' || c == '"');
    v.len() >= 3 && v.starts_with('<') && v.ends_with('>')
}

fn mask_value(v: &str) -> String {
    let first = v.chars().next();
    if let Some(q) = first.filter(|c| *c == '\'' || *c == '"') {
        if v.len() >= 2 && v.ends_with(q) {
            return format!("{q}<x>{q}");
        }
    }
    "<x>".into()
}

/// Some(true) = redact, Some(false) = keep, None = not an IPv4 address.
pub fn ipv4_is_public(addr: &str) -> Option<bool> {
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut o = [0u32; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        o[i] = p.parse().ok()?;
        if o[i] > 255 {
            return None;
        }
    }
    let [a, b, _, _] = o;
    let n = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
    if a == 0 || a == 10 || a == 127 {
        return Some(false);
    }
    if (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || (a == 169 && b == 254) {
        return Some(false);
    }
    if a == 100 && (64..=127).contains(&b) {
        return Some(false);
    }
    if (224..=239).contains(&a) || n == 0xFFFF_FFFF {
        return Some(false);
    }
    if a == 255 {
        let inv = !n;
        if inv & inv.wrapping_add(1) == 0 {
            return Some(false);
        }
    }
    Some(true)
}

/// Some(true) for 2000::/3 global unicast, Some(false) for other valid addresses, None if invalid.
pub fn ipv6_is_global(addr: &str) -> Option<bool> {
    let a = addr.split('%').next().unwrap_or("");
    let ip: Ipv6Addr = a.parse().ok()?;
    Some(ip.segments()[0] >> 13 == 0b001)
}

/// The redactor a running server uses: configured domains plus the public URL's host (always
/// masked, even when SHELLGATE_REDACT_DOMAINS does not list it), its own tokens, the PII switch.
pub fn for_settings(settings: &crate::config::Settings, enabled: bool) -> Redactor {
    let mut domains = settings.redact_domains.clone();
    if let Some(host) = settings.public_url.split("://").nth(1).and_then(|r| r.split(['/', ':']).next()) {
        if host.contains('.') && host.parse::<std::net::IpAddr>().is_err() {
            domains.push(host.to_string());
        }
    }
    Redactor::new(enabled, &domains)
        .with_secrets(&[settings.token.clone(), settings.tunnel_token.clone(), settings.wifi_psk.clone()])
        .with_secret_files(if settings.state_dir.trim().is_empty() { vec![] } else {
            let d = std::path::Path::new(&settings.state_dir);
            vec![d.join("admin.key"), d.join("a11y.json")]
        })
        .with_pii(settings.redact_pii)
}

/// cloudflared prints its remote ingress config (`"hostname":"x.example.com"`): mask those names
/// even when the domain is not configured, so a pasted log does not give the tunnel away.
#[allow(dead_code)]
pub fn mask_ingress_hosts(line: &str) -> String {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| re_new(r#"(\\?"hostname\\?"\s*:\s*\\?")[^"\\]+"#).unwrap())
        .replace_all(line, "${1}<host>").into_owned()
}

pub struct Redactor {
    pub enabled: bool,
    domain: Option<Regex>,
    /// exact secret values this server knows (its own access token, tunnel token): always masked
    secrets: Vec<String>,
    /// personal data rules (email, CN mobile, IMEI, serial, SSID); SHELLGATE_REDACT_PII=0 turns them off
    pii: bool,
    /// private files whose secret values appear later (admin.key, the Android a11y.json bridge
    /// secret, the adb key dir's pairing state): re-read when their mtime changes, always masked
    secret_files: Vec<std::path::PathBuf>,
    file_secrets: std::sync::Mutex<(Vec<Option<std::time::SystemTime>>, Vec<String>)>,
}

/// Secret-looking values inside a private file: the whole trimmed text when it is one token,
/// and every JSON string value under a key that names a secret.
fn secrets_in_file(text: &str) -> Vec<String> {
    let t = text.trim();
    let mut out = vec![];
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
        fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
            match v {
                serde_json::Value::Object(m) => for (k, x) in m {
                    let k = k.to_lowercase();
                    if let serde_json::Value::String(s) = x {
                        if ["secret", "key", "token", "password", "code"].iter().any(|n| k.contains(n)) {
                            out.push(s.clone());
                        }
                    } else {
                        walk(x, out);
                    }
                },
                serde_json::Value::Array(a) => for x in a { walk(x, out) },
                _ => {}
            }
        }
        walk(&v, &mut out);
    } else if !t.is_empty() && !t.contains(char::is_whitespace) {
        out.push(t.to_string());
    }
    out.retain(|x| x.len() >= 12);
    out
}

impl Redactor {
    pub fn new(enabled: bool, domains: &[String]) -> Self {
        let mut suffixes: Vec<String> = domains.iter()
            .map(|d| d.trim().trim_matches('.').to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        suffixes.sort();
        suffixes.dedup();
        suffixes.sort_by(|a, b| b.len().cmp(&a.len()));
        let domain = (!suffixes.is_empty()).then(|| {
            let alts: Vec<String> = suffixes.iter().map(|s| regex::escape(s)).collect();
            re_new(&format!(r"(?i)(?:[A-Za-z0-9-]+\.)*(?:{})", alts.join("|"))).unwrap()
        });
        Self { enabled, domain, secrets: Vec::new(), pii: true, secret_files: Vec::new(), file_secrets: Default::default() }
    }

    pub fn with_secrets(mut self, secrets: &[String]) -> Self {
        let mut v: Vec<String> = secrets.iter().filter(|x| x.len() >= 8).cloned().collect();
        v.sort();
        v.dedup();
        v.sort_by(|a, b| b.len().cmp(&a.len()));
        self.secrets = v;
        self
    }

    /// Mask the secret values held in these private files (read lazily, refreshed on change).
    pub fn with_secret_files(mut self, files: Vec<std::path::PathBuf>) -> Self {
        self.secret_files = files;
        self
    }

    fn current_file_secrets(&self) -> Vec<String> {
        if self.secret_files.is_empty() {
            return vec![];
        }
        let mtimes: Vec<Option<std::time::SystemTime>> = self.secret_files.iter()
            .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok()).collect();
        let mut g = self.file_secrets.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != mtimes {
            let mut v: Vec<String> = self.secret_files.iter()
                .filter_map(|p| std::fs::read_to_string(p).ok())
                .flat_map(|t| secrets_in_file(&t)).collect();
            v.sort();
            v.dedup();
            v.sort_by(|a, b| b.len().cmp(&a.len()));
            *g = (mtimes, v);
        }
        g.1.clone()
    }

    pub fn with_pii(mut self, on: bool) -> Self {
        self.pii = on;
        self
    }

    fn extra(&self, text: String, c: &mut Counts) -> String {
        let mut t = text;
        for e in extras() {
            if e.pii && !self.pii {
                continue;
            }
            sub_in(&e.re, &mut t, |m, s| {
                let mg = m.get(e.group)?;
                let v = mg.as_str();
                if v.is_empty() || is_placeholder(v) {
                    return None;
                }
                if blocked(before(s, mg.start()), e.left) || blocked(after(s, mg.end()), e.right) {
                    return None;
                }
                if !extra_ok(e.name, m, e.group, s) {
                    return None;
                }
                c.hit(e.kind);
                let m0 = m.get(0).unwrap();
                Some(format!("{}{}{}", &s[m0.start()..mg.start()], extra_rep(e.name, e.rep, v), &s[mg.end()..m0.end()]))
            });
        }
        t
    }

    pub fn text(&self, text: &str, c: &mut Counts) -> String {
        if !self.enabled || text.is_empty() {
            return text.to_string();
        }
        let r = rx();
        let mut t = text.to_string();
        sub_in(&r.pem, &mut t, |_, _| { c.hit("key"); Some("<key>".into()) });
        let dynamic = self.current_file_secrets();
        for sec in self.secrets.iter().chain(dynamic.iter()) {
            let n = t.matches(sec.as_str()).count();
            if n > 0 {
                for _ in 0..n { c.hit("secret"); }
                t = t.replace(sec.as_str(), "<x>");
            }
        }
        t = self.extra(t, c);

        sub_in(&r.kv, &mut t, |m, s| {
            let (prefix, value) = (m.get(1).unwrap().as_str(), m.get(4).unwrap().as_str());
            let name = m.get(2).unwrap().as_str().to_lowercase();
            if !prefix.is_empty() && !prefix.ends_with(['_', '.', '-']) && NEED_SEP.contains(&name.as_str()) {
                return None;
            }
            let b = before(s, m.get(0).unwrap().start());
            if is_word(b) || is_in(b, ".-") {
                return None;
            }
            if is_placeholder(value) || value == "''" || value == "\"\"" {
                return None;
            }
            c.hit("secret");
            Some(format!("{}{}{}{}", prefix, &m[2], &m[3], mask_value(value)))
        });
        sub_in(&r.uci, &mut t, |m, _| {
            let value = m.get(5).unwrap().as_str();
            if is_placeholder(value) || value == "''" || value == "\"\"" {
                return None;
            }
            c.hit("secret");
            Some(format!("{}{}{}{}{}", &m[1], &m[2], &m[3], &m[4], mask_value(value)))
        });
        sub_in(&r.bearer, &mut t, |m, _| {
            if is_placeholder(&m[3]) {
                return None;
            }
            c.hit("secret");
            Some(format!("{}{}<x>", &m[1], &m[2]))
        });
        sub_in(&r.jwt, &mut t, |m, s| {
            let b = before(s, m.get(0).unwrap().start());
            if is_word(b) || is_in(b, "-") {
                return None;
            }
            c.hit("token");
            Some("<token>".into())
        });
        sub_in(&r.vendor, &mut t, |m, s| {
            let b = before(s, m.get(0).unwrap().start());
            if is_word(b) || is_in(b, "-") {
                return None;
            }
            c.hit("token");
            Some("<token>".into())
        });
        sub_in(&r.cli_pw, &mut t, |m, _s| {
            if is_placeholder(&m[4]) {
                return None;
            }
            c.hit("secret");
            Some(format!("{}{}{}<x>", &m[1], &m[2], &m[3]))
        });
        if let Some(d) = &self.domain {
            sub_in(d, &mut t, |m, s| {
                let m0 = m.get(0).unwrap();
                let (b, a) = (before(s, m0.start()), after(s, m0.end()));
                if is_alnum(b) || is_in(b, ".-_") || is_word(a) || is_in(a, "-") {
                    return None;
                }
                if a == Some('.') && is_alnum(after(s, m0.end() + 1)) {
                    return None;
                }
                c.hit("domain");
                Some("<domain>".into())
            });
        }
        sub_in(&r.uuid, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let (b, a) = (before(s, m0.start()), after(s, m0.end()));
            if is_word(b) || is_in(b, "-") || is_word(a) || is_in(a, "-") {
                return None;
            }
            c.hit("uuid");
            Some("<uuid>".into())
        });
        sub_in(&r.ipv4, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let b = before(s, m0.start());
            // a glued CLI flag like -r1.2.3.4:4096 (udp2raw/speederv2) still counts as an address
            let flag_glued = b.is_some_and(|c| c.is_ascii_alphabetic()) && m0.start() >= 2 && before(s, m0.start() - 1) == Some('-');
            if (is_alnum(b) && !flag_glued) || is_in(b, "._") {
                return None;
            }
            let a = after(s, m0.end());
            if a == Some('.') && after(s, m0.end() + 1).is_some_and(|c| c.is_ascii_digit()) {
                // tcpdump-style a.b.c.d.port: a 2-5 digit port (<= 65535), then a non-word, non-dot boundary
                let bytes = s.as_bytes();
                let mut j = m0.end() + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() { j += 1; }
                let port = &s[m0.end() + 1..j];
                let n = after(s, j);
                if !(2..=5).contains(&port.len()) || port.parse::<u32>().map_or(true, |p| p > 65535)
                    || is_alnum(n) || n == Some('.') {
                    return None;
                }
            } else if is_alnum(a) {
                return None;
            }
            // version strings: 5.15.153.1-microsoft, "version 1.2.3.4", "ver: 1.0.0.12"
            if a == Some('-') && after(s, m0.end() + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
                return None;
            }
            // file names: pkg-1.2.3.4.tar.gz, setup.10.0.1.2.exe (but 8.8.8.8.nip.io is an address)
            if a == Some('.') && after(s, m0.end() + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
                let rest = &s[m0.end() + 1..];
                let word: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase();
                if !["nip", "sslip", "xip"].contains(&word.as_str()) {
                    return None;
                }
            }
            if r.version_ctx.is_match(&ctx(s, m0.start())) {
                return None;
            }
            if ipv4_is_public(m0.as_str()) == Some(true) {
                c.hit("ip");
                Some("<ip>".into())
            } else {
                None
            }
        });
        sub_in(&r.ipv4_prefix, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let whole = m0.as_str();
            let b = before(s, m0.start());
            if is_alnum(b) || is_in(b, ".") {
                return None;
            }
            let a = after(s, m0.end());
            if is_alnum(a) || is_in(a, "*/")
                || (a == Some('.') && after(s, m0.end() + 1).is_some_and(|c| c.is_ascii_digit())) {
                return None;
            }
            let (core, cidr) = match whole.split_once('/') {
                Some((x, y)) => (x, Some(y)),
                None => (whole, None),
            };
            let trailing = core.ends_with('.');
            let parts: Vec<&str> = core.trim_end_matches('.').split('.').collect();
            let n = parts.iter().take_while(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).count();
            let wild = parts.len() - n;
            if parts[n..].iter().any(|p| p.bytes().any(|b| b.is_ascii_digit())) || parts.len() > 4 {
                return None;
            }
            if parts[..n].iter().any(|p| p.parse::<u32>().map_or(true, |v| v > 255)) {
                return None;
            }
            if let Some(cv) = cidr {
                if cv.parse::<u32>().map_or(true, |v| v > 32) || n != 3 || wild > 0 || trailing {
                    return None;
                }
            }
            if !((n == 3 && (trailing || wild > 0 || cidr.is_some())) || (n == 2 && wild > 0)) {
                return None;
            }
            if r.version_ctx.is_match(&ctx(s, m0.start())) {
                return None;
            }
            let mut full: Vec<&str> = parts[..n].to_vec();
            while full.len() < 4 { full.push("0"); }
            if ipv4_is_public(&full.join(".")) != Some(true) {
                return None;
            }
            let num_len = parts[..n].join(".").len();
            c.hit("ip");
            Some(format!("<ip>{}", &whole[num_len..]))
        });
        sub_in(&r.ipv4_underscore, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let (b, a) = (before(s, m0.start()), after(s, m0.end()));
            if is_alnum(b) || is_alnum(a) {
                return None;
            }
            if (b == Some('_') && before(s, m0.start() - 1).is_some_and(|c| c.is_ascii_digit()))
                || (a == Some('_') && after(s, m0.end() + 1).is_some_and(|c| c.is_ascii_digit())) {
                return None;
            }
            let nums: Vec<&str> = m0.as_str().split('_').collect();
            if nums.iter().any(|p| p.parse::<u32>().map_or(true, |v| v > 255)) {
                return None;
            }
            if m0.as_str().len() - (nums.len() - 1) < 5 {
                return None;
            }
            let mut full = nums.clone();
            while full.len() < 4 { full.push("0"); }
            if ipv4_is_public(&full.join(".")) != Some(true) {
                return None;
            }
            c.hit("ip");
            Some("<ip>".into())
        });
        sub_in(&r.ipv6, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let cand = m0.as_str();
            if is_word(after(s, m0.end())) {
                return None;
            }
            let mut core = cand;
            let mut port = String::new();
            let mut whole = ipv6_is_global(core);
            if whole.is_none() {
                if let Some(pm) = r.ipv6_port.captures(cand) {
                    let a = pm.get(1).unwrap().as_str();
                    if ipv6_is_global(a).is_some() {
                        core = a;
                        port = format!(":{}", pm.get(2).unwrap().as_str());
                        whole = ipv6_is_global(core);
                    }
                }
            }
            let b = before(s, m0.start());
            let boundary_ok = !(is_word(b) || is_in(b, ":."));
            if boundary_ok && whole == Some(true) {
                c.hit("ipv6");
                return Some(format!("<ipv6>{}", port));
            }
            if boundary_ok && whole.is_some() {
                return None;
            }
            // "label:2001:db8::1" - try the part after each single colon
            let bytes = cand.as_bytes();
            for i in 0..bytes.len() {
                if bytes[i] != b':' || i + 1 >= bytes.len() || bytes[i + 1] == b':' || (i > 0 && bytes[i - 1] == b':') {
                    continue;
                }
                let rest = &cand[i + 1..];
                if (rest.contains("::") || rest.matches(':').count() == 7) && ipv6_is_global(rest) == Some(true) {
                    c.hit("ipv6");
                    return Some(format!("{}<ipv6>", &cand[..i + 1]));
                }
            }
            if r.ipv6_looks_global.is_match(cand) {
                c.hit("ipv6");
                return Some("<ipv6>".into());
            }
            None
        });
        sub_in(&r.mac, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let (b, a) = (before(s, m0.start()), after(s, m0.end()));
            let label = b == Some(':') && label_colon(s, m0.start());
            if (!label && (is_word(b) || is_in(b, ":-."))) || is_word(a) || is_in(a, ":-.") {
                return None;
            }
            let hex: String = m0.as_str().chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
            if hex == "000000000000" || hex == "ffffffffffff" {
                return None;
            }
            c.hit("mac");
            Some(mac_tag(&hex))
        });
        sub_in(&r.bridge_id, &mut t, |m, s| {
            let m0 = m.get(0).unwrap();
            let (b, a) = (before(s, m0.start()), after(s, m0.end()));
            if is_word(b) || is_in(b, ":-.") || is_word(a) || is_in(a, ":-.") {
                return None;
            }
            let tail = m0.as_str()[5..].to_ascii_lowercase();
            if tail == "000000000000" || tail == "ffffffffffff" {
                return None;
            }
            c.hit("mac");
            Some(format!("{}{}", &m0.as_str()[..5], mac_tag(&tail)))
        });
        sub_in(&r.run, &mut t, |m, _| {
            let s = m.get(0).unwrap().as_str();
            if s.len() == 44 && s.ends_with('=') && !s[..43].contains('=')
                && s[..43].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
                c.hit("key");
                return Some("<key>".into());
            }
            let core = s.trim_end_matches('=');
            if core.len() >= 60 && !core.starts_with('/') && core.matches('/').count() <= 3
                && core.bytes().any(|b| b.is_ascii_uppercase())
                && core.bytes().any(|b| b.is_ascii_lowercase())
                && core.bytes().any(|b| b.is_ascii_digit()) {
                c.hit("token");
                return Some("<token>".into());
            }
            None
        });
        t
    }

    /// Redact every string inside a JSON value (keys are left alone).
    pub fn value(&self, v: &mut Value, c: &mut Counts) {
        if !self.enabled {
            return;
        }
        match v {
            Value::String(s) => {
                let r = self.text(s, c);
                if r != *s {
                    *s = r;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.value(x, c)),
            Value::Object(m) => m.values_mut().for_each(|x| self.value(x, c)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ingress_hosts_masked() {
        let l = r#"INF Updated to new configuration config="{\"ingress\":[{\"hostname\":\"phone.example.net\", \"service\":\"http://localhost:8790\"}]}" version=1"#;
        let m = super::mask_ingress_hosts(l);
        assert!(!m.contains("phone.example.net") && m.contains("<host>") && m.contains("localhost:8790"), "{m}");
    }

    use super::*;

    fn red(t: &str) -> (String, String) {
        let r = Redactor::new(true, &["example.org".into(), ".example.net".into()]);
        let mut c = Counts::default();
        let out = r.text(t, &mut c);
        let out = Regex::new(r"<mac:[0-9a-f]{6}>").unwrap().replace_all(&out, "<mac>").into_owned();
        (out, c.footer())
    }

    #[test]
    fn ipv4_per_token() {
        let (o, f) = red("src 192.168.1.10 dst 203.0.113.7 via 10.0.0.1 nat 198.51.100.2/24 cgn 100.64.1.1");
        assert_eq!(o, "src 192.168.1.10 dst <ip> via 10.0.0.1 nat <ip>/24 cgn 100.64.1.1");
        assert_eq!(f, "[redacted: ip=2]");
        for keep in ["127.0.0.1", "172.16.5.4", "172.31.255.1", "169.254.1.1", "0.0.0.0", "255.255.255.0",
                     "255.255.255.255", "224.0.0.251"] {
            assert_eq!(red(&format!("addr {keep}:80")).0, format!("addr {keep}:80"));
        }
        assert_eq!(red("172.32.0.1").0, "<ip>");
        assert_eq!(red("v1.2.3.4.5 and 999.1.1.1").1, "");
        assert_eq!(red("peer=203.0.113.9:51820,").0, "peer=<ip>:51820,");
        let v = "Linux version 5.15.153.1-microsoft-standard-WSL2, Version: 8.8.4.4, fw 1.1.1.1, ver=9.9.9.9";
        assert_eq!(red(v).0, v);
        assert_eq!(red("dns 8.8.4.4 conversion 8.8.8.8").0, "dns <ip> conversion <ip>");
        assert_eq!(red("range 8.8.8.8-9").0, "range <ip>-9");
    }

    #[test]
    fn ipv4_tcpdump_port_suffix() {
        let (o, f) = red("IP 198.51.100.7.58686 > 203.0.113.9.123: UDP, length 148\nIP 192.168.1.2.22 > 10.0.0.1.53: x\n  2 IP 203.0.113.9.58686");
        assert_eq!(o, "IP <ip>.58686 > <ip>.123: UDP, length 148\nIP 192.168.1.2.22 > 10.0.0.1.53: x\n  2 IP <ip>.58686");
        assert_eq!(f, "[redacted: ip=3]");
        for keep in ["1.2.3.4.5", "8.8.8.8.123456", "8.8.8.8.99999", "8.8.8.8.53.1", "8.8.8.8.53a", "v9.9.9.9.80"] {
            assert_eq!(red(keep).0, keep, "{keep}");
        }
    }

    #[test]
    fn mac_after_label_and_bridge_id() {
        let (o, f) = red("New Sta:02:42:ac:11:00:02 Del Sta:0a:1b:2c:3d:4e:5f\nbr-lan 7fff.0242ac110002 no eth0");
        assert_eq!(o, "New Sta:<mac> Del Sta:<mac>\nbr-lan 7fff.<mac> no eth0");
        assert_eq!(f, "[redacted: mac=3]");
        for keep in ["key sha1!! c9:6d:d9:2e:73:f9:93:c3:c1:d9:8f:59:60:cc:7c:96:1d:36:59:a4 from x",
                     "fe80::aa:bb:cc:dd:ee:ff", "x:aa:02:42:ac:11:00:02", "8000.000000000000",
                     "sha 1234.0242ac110002abcd"] {
            assert_eq!(red(keep).0, keep);
        }
    }

    #[test]
    fn ipv4_partial_prefixes() {
        for (src, want) in [
            ("WHITELIST=\"192.168.1. 198.51.100. 172.16. 203.0.113.\"", "WHITELIST=\"192.168.1. <ip>. 172.16. <ip>.\""),
            ("allow 198.51.100.x and 203.0.113.* and 198.51.*.*", "allow <ip>.x and <ip>.* and <ip>.*.*"),
            ("src 198.51.100/24 lan 192.168.1/24", "src <ip>/24 lan 192.168.1/24"),
            ("option name 'Allow_198_51_100_Net_To_vlmcsd'", "option name 'Allow_<ip>_Net_To_vlmcsd'"),
            ("--comment \"!fw4: from_203_0_113_7\"", "--comment \"!fw4: from_<ip>\""),
        ] {
            assert_eq!(red(src).0, want);
        }
        for keep in ["pkg 1.2.3.tar.gz", "openwrt-23.05.3", "version 22.03.5.", "v1.2.3.", "192.168.1.10 and 10.26.0.",
                     "backup_20261029", "rule_1_2_3", "a_1_2_3_4_5_6", "255.255.255.", "ratio 1.5 and 3.14.",
                     "100.64.1.", "file_v2_1_0", "1.2.3.4.5"] {
            assert_eq!(red(keep).0, keep);
        }
    }

    #[test]
    fn ipv6_with_port_and_fail_closed() {
        let t = "tcp 2001:db8:1101:694c:319a:4f87:3571:dc00:25932 x\ntcp 2409:8a00:111f:40d0::1:53 y\nudp [2001:db8::5]:51820 z\nfd00::1:53 fe80::e2ef:2ff:fe56:df30:53";
        let (o, _) = red(t);
        assert!(!o.contains("2001:db8") && !o.contains("2409:"), "{o}");
        assert!(o.contains("<ipv6>:25932"));
        assert!(o.contains("fd00::1:53") && o.contains("fe80::e2ef:2ff:fe56:df30:53"));
        assert_eq!(red("time 12:34:56 mac-ish c9:6d:d9:2e").0, "time 12:34:56 mac-ish c9:6d:d9:2e");
    }

    #[test]
    fn ipv6() {
        let (o, f) = red("inet6 2001:db8::1/64 scope global\ninet6 fe80::1%eth0 ::1 fd12:3456::9 addr:2001:db8:0:1::5");
        assert_eq!(o, "inet6 <ipv6>/64 scope global\ninet6 fe80::1%eth0 ::1 fd12:3456::9 addr:<ipv6>");
        assert_eq!(f, "[redacted: ipv6=2]");
        assert_eq!(red("at 12:34:56 and std::vector").1, "");
        assert_eq!(red("ipv6:240e::1").0, "ipv6:<ipv6>");
    }

    #[test]
    fn mac() {
        let (o, f) = red("link/ether 02:42:AC:11:00:02 brd ff:ff:ff:ff:ff:ff  hw 0A-1B-2C-3D-4E-5F");
        assert_eq!(o, "link/ether <mac> brd ff:ff:ff:ff:ff:ff  hw <mac>");
        assert_eq!(f, "[redacted: mac=2]");
    }

    #[test]
    fn keys_tokens_uuid() {
        let key = format!("{}E=", "Q".repeat(42));
        let (o, f) = red(&format!("peer: {key}\n  endpoint: 203.0.113.1:51820"));
        assert_eq!(o, "peer: <key>\n  endpoint: <ip>:51820");
        assert_eq!(f, "[redacted: ip=1 key=1]");
        assert_eq!(red("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlX2hlcmU ok").0, "jwt <token> ok");
        assert_eq!(red(&format!("tok {}", "aZ9".repeat(21))).0, "tok <token>");
        let plain = format!("/usr/lib/{} sha256:{}", "a".repeat(80), "ab12".repeat(16));
        assert_eq!(red(&plain).0, plain);
        assert_eq!(red("UUID=123e4567-e89b-12d3-a456-426614174000 type").0, "UUID=<uuid> type");
        let pem = "x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\ny";
        assert_eq!(red(pem).0, "x\n<key>\ny");
    }

    #[test]
    fn domains() {
        let (o, f) = red("https://a.b.example.org/x user@Example.ORG host.example.net notexample.org example.org.cn");
        assert_eq!(o, "https://<domain>/x <email> <domain> notexample.org example.org.cn");
        assert_eq!(f, "[redacted: domain=2 pii=1]");
        let mut c = Counts::default();
        assert_eq!(Redactor::new(true, &[]).text("a.example.org", &mut c), "a.example.org");
    }

    #[test]
    fn secrets() {
        for (src, want) in [
            ("password=hunter2", "password=<x>"),
            ("DB_PASSWORD='p w'", "DB_PASSWORD='<x>'"),
            (r#"{"api_key": "abc", "token":""}"#, r#"{"api_key": "<x>", "token":""}"#),
            ("Authorization: Bearer abc.def.ghi", "Authorization: <x>"),
            ("curl -H 'X: y' bearer abcdefgh12345", "curl -H 'X: y' bearer <x>"),
            ("PrivateKey = c2VjcmV0", "PrivateKey = <x>"),
            ("preshared_key: zzz", "preshared_key: <x>"),
            ("wireless.radio0.key='wifipass'", "wireless.radio0.key='<x>'"),
            ("\toption key 'wifipass'", "\toption key '<x>'"),
            ("monkey=1 tokens: 3 secret_name=a", "monkey=1 tokens: 3 secret_name=a"),
            ("mypassword: abc", "mypassword: <x>"),
        ] {
            assert_eq!(red(src).0, want, "{src}");
        }
    }

    #[test]
    fn idempotent_values_and_disabled() {
        let (once, _) = red("ip 203.0.113.5 password=x mac 02:00:00:00:00:01");
        let (twice, f) = red(&once);
        assert_eq!(once, twice);
        assert_eq!(f, "");
        let r = Redactor::new(true, &[]);
        let mut v = serde_json::json!({"stdout": "203.0.113.1", "list": ["02:42:ac:11:00:02"], "n": 3});
        let mut c = Counts::default();
        r.value(&mut v, &mut c);
        assert_eq!(v["stdout"], "<ip>");
        assert!(v["list"][0].as_str().unwrap().starts_with("<mac:"));
        assert_eq!(c.footer(), "[redacted: ip=1 mac=1]");
        let off = Redactor::new(false, &["example.org".into()]);
        assert_eq!(off.text("203.0.113.1 a.example.org", &mut Counts::default()), "203.0.113.1 a.example.org");
    }

    #[test]
    fn mtk_psk_and_mac_tag() {
        assert_eq!(red("WPAPSK1=abcdefgh123\nWPAPSK=xy\nPSK_KEYS=zzzzzz11\nwpa_passphrase=hello1").0,
                   "WPAPSK1=<x>\nWPAPSK=<x>\nPSK_KEYS=<x>\nwpa_passphrase=<x>");
        let r = Redactor::new(true, &[]);
        let mut c = Counts::default();
        let o = r.text("a 02:11:22:33:44:55 b 02:11:22:33:44:55 c 02:11:22:33:44:56", &mut c);
        let tags: Vec<&str> = o.split(' ').filter(|w| w.starts_with("<mac:")).collect();
        assert_eq!(tags.len(), 3);
        assert_eq!(tags[0], tags[1]);
        assert_ne!(tags[0], tags[2]);
    }

    #[test]
    fn vendor_keys_and_cli_passwords() {
        let (o, _) = red("a gsk_AbCdEf1234567890XYZabc b ghp_AbCdEf1234567890XYZabcdefghij c sk-abcdefghijklmnop1234 d AKIAABCDEFGHIJKLMNOP f ibp_ruNAxxxxxxxxxxxxxxxx g mysql -uroot -pS3cretPw world h sshpass -p 'pw here' ssh x i mysql -p");
        for leak in ["gsk_Ab", "ghp_Ab", "sk-abc", "AKIAAB", "ibp_ru", "S3cretPw", "pw here"] {
            assert!(!o.contains(leak), "{leak} leaked: {o}");
        }
        assert!(o.contains("mysql -uroot -p<x> world"), "{o}");
        assert!(o.ends_with("i mysql -p"), "{o}");
    }

    #[test]
    fn shared_corpus() {
        let r = Redactor::new(true, &["example.com".to_string()]).with_secrets(&["known-secret-value-123456".to_string()]);
        let unesc = |x: &str| x.replace("\\n", "\n").replace("\\t", "\t");
        let mut n = 0;
        for line in include_str!("../../tests/redact_corpus.tsv").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 3, "bad corpus line: {line}");
            let mut c = Counts::default();
            let got = r.text(&unesc(f[1]), &mut c);
            let got = Regex::new(r"<mac:[0-9a-f]{6}>").unwrap().replace_all(&got, "<mac>").into_owned();
            assert_eq!(got, unesc(f[2]), "corpus case {}", f[0]);
            n += 1;
        }
        assert!(n >= 80);
    }

    #[test]
    fn pii_off_and_short_secret() {
        let r = Redactor::new(true, &[]).with_pii(false).with_secrets(&["short".to_string()]);
        let s = "mail alice@gmail.com tel 13812345678 SSID: Home-5G a short word";
        assert_eq!(r.text(s, &mut Counts::default()), s);
    }

    #[test]
    fn secret_files_masked_and_refreshed() {
        let dir = std::env::temp_dir().join(format!("sg-secfile-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let key = dir.join("admin.key");
        let a11y = dir.join("a11y.json");
        std::fs::write(&key, "0123456789abcdef0123456789abcdef01234567").unwrap();
        std::fs::write(&a11y, r#"{"port":40123,"secret":"a11ysecretvalue000111222333444555666777888999"}"#).unwrap();
        let r = Redactor::new(true, &[]).with_secret_files(vec![key.clone(), a11y.clone()]);
        let mut c = Counts::default();
        let out = r.text("k=0123456789abcdef0123456789abcdef01234567 s a11ysecretvalue000111222333444555666777888999 port 40123", &mut c);
        assert!(!out.contains("0123456789abcdef0123456789abcdef01234567"), "{out}");
        assert!(!out.contains("a11ysecretvalue000111222333444555666777888999"), "{out}");
        assert!(out.contains("40123"));
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&key, "fedcba9876543210fedcba9876543210fedcba98").unwrap();
        let _ = std::fs::File::options().write(true).open(&key).and_then(|f| f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5)));
        let out = r.text("new fedcba9876543210fedcba9876543210fedcba98", &mut c);
        assert!(!out.contains("fedcba9876543210fedcba9876543210fedcba98"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod bench_passes {
    use super::*;
    /// SG_BENCH_FILE=/tmp/big.log cargo test --release bench_passes -- --ignored --nocapture
    #[test]
    #[ignore]
    fn bench_passes() {
        let Ok(p) = std::env::var("SG_BENCH_FILE") else { return };
        let text = std::fs::read_to_string(p).unwrap();
        let r = rx();
        let t = |name: &str, re: &Regex| {
            let t0 = std::time::Instant::now();
            let n = re.captures_iter(&text).count();
            eprintln!("{name:18} {n:8} matches {:8.1} ms", t0.elapsed().as_secs_f64() * 1e3);
        };
        for (n, re) in [("pem", &r.pem), ("kv", &r.kv), ("uci", &r.uci), ("bearer", &r.bearer), ("jwt", &r.jwt), ("vendor", &r.vendor),
                        ("cli_pw", &r.cli_pw), ("uuid", &r.uuid), ("ipv4", &r.ipv4), ("ipv4_prefix", &r.ipv4_prefix),
                        ("ipv4_us", &r.ipv4_underscore), ("ipv6", &r.ipv6), ("mac", &r.mac), ("bridge", &r.bridge_id), ("run", &r.run)] {
            t(n, re);
        }
        for e in extras() { t(e.name, &e.re); }
        let red = Redactor::new(true, &["example.org".to_string()]);
        let t0 = std::time::Instant::now();
        let mut c = Counts::default();
        let out = red.text(&text, &mut c);
        eprintln!("TOTAL text()        {:8.1} ms ({} -> {} bytes)", t0.elapsed().as_secs_f64() * 1e3, text.len(), out.len());
    }
}
