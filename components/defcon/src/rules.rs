//! Turns one log line into zero or more scored events. Pure regex/JSON logic, no LLM.
//!
//! DEFCON 5 normal · 4 hostile but routine · 3 notable (batched) · 2 serious (page) · 1 critical.

use crate::config::{Config, NetList, Net};
use crate::util::{first_ipv4, kv, sanitize};
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Debug)]
pub struct Ev {
    pub level: u8,
    pub rule: &'static str,
    pub key: String,
    pub host: String,
    pub text: String,
}

pub struct Line<'a> {
    pub ts: &'a str,
    pub host: &'a str,
    pub prog: &'a str,
    pub msg: &'a str,
}

/// rsyslog "Line" template: `%timereported:::date-rfc3339% %HOSTNAME% %programname%: %msg%`
pub fn split(line: &str) -> Option<Line<'_>> {
    let (ts, rest) = line.split_once(' ')?;
    let (host, rest) = rest.split_once(' ')?;
    let (prog, msg) = rest.split_once(": ").unwrap_or((rest.trim_end_matches(':'), ""));
    Some(Line { ts, host, prog, msg: msg.trim() })
}

/// defcon's own lines (alerts in dry-run, "counted" lines) are never input: if its journal
/// ever reaches the log directory, it must not match a rule, mark a host as alive or keep
/// log-silence quiet.
pub fn own(l: &Line) -> bool {
    l.prog == "defcon"
}

pub struct Rules {
    cfg: Config,
    trusted: NetList,
    internal: NetList,
    containers: NetList,
    windows: HashMap<(&'static str, String), VecDeque<u64>>,
    honey_seen: HashMap<String, u64>,
    probe_seen: HashMap<String, u64>,
    re_accept: Regex,
}

impl Rules {
    pub fn new(cfg: &Config) -> Self {
        let list = |v: &[String]| NetList(v.iter().filter_map(|s| Net::parse(s)).collect());
        Rules {
            cfg: cfg.clone(),
            trusted: list(&cfg.trusted),
            internal: list(&cfg.internal),
            containers: list(&cfg.containers),
            windows: HashMap::new(),
            honey_seen: HashMap::new(),
            probe_seen: HashMap::new(),
            re_accept: Regex::new(r"^Accepted (\S+) for (\S+) from (\S+) port").unwrap(),
        }
    }

    /// Record a hit; returns true exactly when the count in the window reaches `thr`.
    fn crosses(&mut self, name: &'static str, key: &str, now: u64, span: u64, thr: usize) -> bool {
        let q = self.windows.entry((name, key.to_string())).or_default();
        q.push_back(now);
        while q.front().is_some_and(|&t| t + span < now) {
            q.pop_front();
        }
        q.len() == thr
    }

    pub fn prune(&mut self, now: u64) {
        self.windows.retain(|_, q| q.back().is_some_and(|&t| t + 3600 > now));
        self.honey_seen.retain(|_, &mut t| t + 3600 > now);
        self.probe_seen.retain(|_, &mut t| t + 3600 > now);
    }

    pub fn process(&mut self, raw: &str, now: u64, out: &mut Vec<Ev>) {
        let Some(l) = split(raw) else { return };
        if own(&l) {
            return;
        }
        let host = l.host.to_string();
        let mut ev = |level: u8, rule: &'static str, key: &str, text: String| {
            out.push(Ev { level, rule, key: key.to_string(), host: host.clone(), text });
        };
        let mut evs = Vec::new();
        {
            let mut push = |level, rule, key: &str, text| evs.push((level, rule, key.to_string(), text));
            match l.prog {
                "kernel" => self.kernel(l.msg, now, &mut push),
                // OpenSSH 10 (Debian 13) logs sessions and authentication as sshd-session (and
                // sshd-auth), only the listener as sshd: every name is the same sshd here
                "sshd" | "sshd-session" | "sshd-auth" => self.sshd(l.msg, &mut push),
                "sudo" => {
                    if l.msg.contains("incorrect password attempt") {
                        push(3, "sudo-fail", "", format!("sudo password failure on {}: {}", l.host, sanitize(l.msg)));
                    }
                }
                "useradd" | "adduser" => {
                    if l.msg.contains("new user") {
                        // keyed per host and account: a second new account is its own incident,
                        // not folded into (and hidden by) an earlier one that is still open
                        let name = l.msg.split("name=").nth(1).and_then(|r| r.split([',', ' ']).next()).unwrap_or("?");
                        let key = format!("{}:{}", l.host, name);
                        push(2, "user-added", &key, format!("new account created on {}: {}", l.host, sanitize(l.msg)));
                    }
                }
                "named" => self.named(l.msg, now, &mut push),
                "znc" => {
                    let m = l.msg.to_lowercase();
                    if m.contains("fail") && (m.contains("login") || m.contains("auth") || m.contains("password")) {
                        let ip = first_ipv4(l.msg).unwrap_or("").to_string();
                        push(3, "znc-auth-fail", &ip, format!("ZNC login failure: {}", sanitize(l.msg)));
                    }
                }
                "dnscheck" => Self::dnscheck(l.msg, &mut push),
                "vh-backup-export" => {
                    // vanityhost 11-backup: the nightly export on the host
                    if let Some(why) = l.msg.strip_prefix("FAILED") {
                        push(2, "backup-export-failed", l.host, format!("the nightly backup export on {} failed:{}", l.host, sanitize(why)));
                    } else if l.msg.starts_with("ok ") {
                        push(5, "backup-export-ok", l.host, format!("backup export on {}: {}", l.host, sanitize(l.msg)));
                    }
                }
                "caddy-access" => self.caddy(l.msg, now, &mut push),
                "opencanary" => self.canary(l.host, l.msg, now, &mut push),
                _ => {}
            }
        }
        for (level, rule, key, text) in evs {
            ev(level, rule, &key, text);
        }
    }

    fn kernel(&mut self, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let src = kv(msg, "SRC").unwrap_or("").to_string();
        let dst = kv(msg, "DST").unwrap_or("");
        let dpt = kv(msg, "DPT").unwrap_or("-");
        let proto = kv(msg, "PROTO").unwrap_or("?");
        if msg.starts_with("TELESCOPE:") {
            push(5, "telescope", &src, format!("{proto}/{dpt} → {dst}"));
            let t = self.cfg.thresholds.clone();
            if self.crosses("scanner", &src, now, 600, t.scanner_per_ip_10m) {
                push(4, "scanner", &src, format!("{src} sent {} probes to the telescope in 10 min", t.scanner_per_ip_10m));
            }
            if self.crosses("telescope-surge", "", now, 60, t.telescope_global_1m) {
                push(3, "telescope-surge", "", "telescope log limiter saturated (≥1000 hits/min): heavy scanning or a flood".into());
            }
        } else if msg.starts_with("CANARY-OUT:") {
            // the internal canary has no legitimate egress at all (only logmon:514, allowed)
            push(2, "canary-egress", dst, format!("the internal canary tried to connect OUT to {dst} {proto}/{dpt} — possible canary compromise"));
        } else if msg.starts_with("HONEY-OUT:") {
            let port: u16 = dpt.parse().unwrap_or(0);
            if !self.cfg.honey_out_ignore_ports.contains(&port) {
                push(2, "honeypot-egress", dst, format!("honeypot container tried to connect OUT to {dst} {proto}/{dpt} — possible honeypot compromise"));
            }
        } else if msg.starts_with("FWD-DROP:") {
            let unicast = is_unicast(dst, kv(msg, "MAC").unwrap_or(""));
            if self.containers.contains(&src) && unicast {
                push(2, "internal-blocked", &src, format!("container {src} blocked going to {dst} {proto}/{dpt}: lateral movement? investigate now"));
            } else if self.internal.contains(&src) {
                push(3, "internal-blocked", &src, format!("internal host {src} blocked going to {dst} {proto}/{dpt} (lateral movement?)"));
            } else {
                push(5, "fwd-drop", &src, format!("{proto}/{dpt} → {dst}"));
                if dpt == "53" {
                    let thr = self.cfg.thresholds.dns_drops_per_min;
                    if self.crosses("dns-flood", "", now, 60, thr) {
                        push(3, "dns-flood", "", format!("{thr}+ blocked DNS packets to ns in 1 min (latest from {src}): reflection/flood attempt, firewall is dropping it"));
                    }
                }
            }
        }
    }

    fn sshd(&self, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        // a backup pull: the pull user's session ran to its end (main tracks backup-overdue)
        let pu = &self.cfg.backup_pull_user;
        if !pu.is_empty() {
            if let Some(rest) = msg.strip_prefix("Disconnected from user ") {
                if rest.split(' ').next() == Some(pu.as_str()) {
                    let ip = first_ipv4(rest).unwrap_or("").to_string();
                    push(5, "backup-pull", &ip, format!("backup pull by {pu} from {ip} completed"));
                    return;
                }
            }
        }
        if let Some(c) = self.re_accept.captures(msg) {
            let (method, user, ip) = (&c[1], &c[2], &c[3]);
            if self.trusted.contains(ip) {
                push(5, "ssh-login", ip, format!("{user} logged in from {ip} ({method})"));
            } else {
                push(1, "ssh-login-untrusted", ip, format!("SUCCESSFUL SSH login as {} from UNTRUSTED {ip} ({method})", sanitize(user)));
            }
            return;
        }
        let failed = msg.starts_with("Invalid user")
            || msg.starts_with("Failed ")
            || msg.contains("authenticating user")
            || msg.contains("maximum authentication attempts")
            || msg.contains("not allowed because");   // "User root from … not allowed because not listed in AllowUsers"
        if failed {
            let ip = first_ipv4(msg).unwrap_or("").to_string();
            if self.trusted.contains(&ip) {
                push(4, "ssh-fail-trusted", &ip, format!("ssh auth failure from trusted {ip}: {}", sanitize(msg)));
            } else {
                // Public sshd only admits the home IP; anything else means the firewall is not doing its job.
                push(2, "ssh-fail-untrusted", &ip, format!("ssh auth attempt from {ip} reached sshd (firewall should block this): {}", sanitize(msg)));
            }
        }
    }

    fn named(&mut self, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let ip = first_ipv4(msg).unwrap_or("").to_string();
        if msg.contains("(REFUSED)") || msg.contains("rate limit") {
            let thr = self.cfg.thresholds.dns_refused_per_min;
            if self.crosses("dns-refused", "", now, 60, thr) {
                push(3, "dns-refused-burst", &ip, format!("{thr}+ refused/rate-limited DNS answers in 1 min (latest client {ip}): queries are reaching BIND, check the .221 firewall rule"));
            }
            return;
        }
        if msg.contains("denied") && (msg.contains("AXFR") || msg.contains("IXFR") || msg.contains("transfer")) {
            push(4, "dns-axfr-denied", &ip, format!("zone transfer refused for {ip}"));
        } else if msg.contains("transfer of") && msg.contains("started") {
            push(5, "dns-axfr-ok", &ip, format!("zone transfer to {ip}"));
        }
    }

    /// Findings from dnscheck.timer on the host (logger -t dnscheck, local6).
    fn dnscheck(msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let field = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(k).and_then(|v| v.strip_prefix('='))).unwrap_or("");
        let (zone, server) = (field("zone"), field("server"));
        if msg.starts_with("STALE ") {
            push(3, "dns-secondary-stale", server, format!(
                "{server} still serves {zone} serial {} but the primary has {} (for {} min): it missed the NOTIFY/transfer, the public DNS is out of date",
                field("serial"), field("primary"), field("behind_min")));
        } else if msg.starts_with("PRIMARY-DOWN") {
            push(2, "dns-primary-down", zone, format!("hidden primary not answering for {zone}: named in ns is down; secondaries keep serving the old zone until SOA expire"));
        } else if msg.starts_with("XFER-FAIL ") {
            push(3, "dns-xfer-fail", "", format!("zone transfer/NOTIFY failure: {}", sanitize(&msg[10..])));
        } else if msg.starts_with("UNREACHABLE") {
            push(4, "dns-secondary-unreachable", server, format!("{server} did not answer an SOA query for {zone}"));
        }
    }

    fn caddy(&mut self, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let r = &v["request"];
        let ip = r["client_ip"].as_str().or(r["remote_ip"].as_str()).unwrap_or("").to_string();
        let uri = r["uri"].as_str().unwrap_or("");
        let method = r["method"].as_str().unwrap_or("");
        let ua = r["headers"]["User-Agent"][0].as_str().unwrap_or("");
        let status = v["status"].as_u64().unwrap_or(0);
        let luri = uri.to_lowercase();
        let lua = ua.to_lowercase();
        let t = self.cfg.thresholds.clone();
        let short = format!("{method} {} → {status}", sanitize(&crate::util::clip(uri, 120)));

        if self.cfg.attack_paths.iter().any(|p| luri.contains(p.as_str())) {
            push(4, "web-probe", &ip, short.clone());
            self.probe_seen.insert(ip.clone(), now);
            if self.honey_seen.contains_key(&ip) {
                push(3, "multi-vector", &ip, format!("{ip} hit the honeypot AND probed the web server: {short}"));
            }
            if self.crosses("web-probe-burst", &ip, now, 600, t.web_probe_per_ip_10m) {
                push(3, "web-probe-burst", &ip, format!("{ip} sent {} exploit probes in 10 min (latest: {short})", t.web_probe_per_ip_10m));
            }
        } else if status >= 500 {
            push(4, "web-5xx", &ip, short.clone());
        } else if (400..500).contains(&status) {
            push(5, "web-4xx", &ip, short.clone());
        } else if self.cfg.crawlers.iter().any(|c| lua.contains(c.as_str())) {
            push(5, "web-crawler", &ip, format!("{} {short}", sanitize(&crate::util::clip(ua, 60))));
        } else {
            push(5, "web-ok", &ip, short.clone());
        }
        if status >= 500 && self.crosses("web-5xx-burst", "", now, 300, t.web_5xx_global_5m) {
            push(3, "web-5xx-burst", "", format!("{} server errors in 5 min — site may be broken", t.web_5xx_global_5m));
        }
        if (400..500).contains(&status) && self.crosses("web-4xx-burst", &ip, now, 300, t.web_4xx_per_ip_5m) {
            push(3, "web-4xx-burst", &ip, format!("{ip} triggered {} client errors in 5 min (scanner/fuzzer)", t.web_4xx_per_ip_5m));
        }
    }

    /// OpenCanary events. Host "canary" is the internal canary (nothing legitimate talks to
    /// it: any hit is DEFCON 1); any other host is the public honeypot.
    fn canary(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let ip = v["src_host"].as_str().unwrap_or("").to_string();
        let logtype = v["logtype"].as_u64().unwrap_or(0);
        if ip.is_empty() || logtype < 2000 {
            return; // 1xxx = OpenCanary's own startup/status messages
        }
        let port = v["dst_port"].as_u64().unwrap_or(0);
        let svc = match port {
            21 => "ftp", 22 => "ssh", 23 => "telnet", 80 => "http", 445 => "smb", 1433 => "mssql",
            3306 => "mysql", 3389 => "rdp", 6379 => "redis", _ => "?",
        };
        if host == "canary" {
            // Never forward passwords; the user name only.
            let ld = &v["logdata"];
            let user = ld["USERNAME"].as_str().or(ld["username"].as_str()).map(|u| format!(" as '{}'", sanitize(u))).unwrap_or_default();
            if self.internal.contains(&ip) {
                push(1, "canary-hit", &ip, format!("INTERNAL CANARY hit from {ip} ({svc}{user}): something inside is exploring the network — treat as compromise, rebuild on a clean server"));
            } else {
                push(1, "canary-hit", &ip, format!("INTERNAL CANARY hit from non-internal {ip} ({svc}{user}): the canary has no public path — treat as compromise"));
            }
            return;
        }
        if self.containers.contains(&ip) {
            // a container touching the public honeypot: nothing inside has a reason to,
            // trusted range or not. DEFCON 1, like the internal canary.
            push(1, "honey-internal", &ip, format!("public HONEYPOT {svc} hit from container {ip}: something inside is exploring — treat as compromise, rebuild on a clean server"));
            return;
        }
        if self.trusted.contains(&ip) {
            push(5, "honey-test", &ip, format!("trusted {ip} touched honeypot {svc}"));
            return;
        }
        let ld = &v["logdata"];
        // Never forward passwords: a real one typed by mistake must not end up in Discord.
        let user = ld["USERNAME"].as_str().or(ld["username"].as_str());
        self.honey_seen.insert(ip.clone(), now);
        if let Some(u) = user {
            push(4, "honey-login", &ip, format!("{svc} login attempt as '{}'", sanitize(u)));
            let t = self.cfg.thresholds.honey_logins_per_ip_10m;
            if self.crosses("honey-brute", &ip, now, 600, t) {
                push(3, "honey-brute", &ip, format!("{ip} made {t} {svc} login attempts on the honeypot in 10 min"));
            }
        } else {
            push(4, "honey-touch", &ip, format!("{svc} connection (logtype {logtype})"));
        }
        if self.probe_seen.contains_key(&ip) {
            push(3, "multi-vector", &ip, format!("{ip} probed the web server AND hit the honeypot ({svc})"));
        }
    }
}

/// A FWD-DROP to a unicast destination: not multicast (224/4), not the limited broadcast,
/// not to a broadcast/multicast MAC (the log's MAC= starts with the destination MAC).
fn is_unicast(dst: &str, mac: &str) -> bool {
    let m = mac.to_ascii_lowercase();
    if m.starts_with("ff:ff:ff:ff:ff:ff") || m.starts_with("01:00:5e") || m.starts_with("33:33") {
        return false;
    }
    match dst.parse::<std::net::Ipv4Addr>() {
        Ok(a) => !(a.is_multicast() || a.is_broadcast()),
        Err(_) => !dst.to_ascii_lowercase().starts_with("ff"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(lines: &[&str]) -> Vec<Ev> {
        let mut r = Rules::new(&Config::default());
        let mut out = Vec::new();
        for l in lines {
            r.process(l, 1000, &mut out);
        }
        out
    }
    #[test]
    fn backup_lines() {
        let cfg = Config { backup_pull_user: "vhbackup".into(), ..cfg_lab() };
        let e = run_cfg(cfg.clone(), &[
            "2026-12-03T02:31:00+00:00 irc vh-backup-export: FAILED site: incus exec www tar exited 2",
            "2026-12-03T02:31:00+00:00 irc vh-backup-export: ok 41234567 bytes, manifest 1a2b",
            "2026-12-03T03:00:01+00:00 irc sshd: Disconnected from user vhbackup 10.20.0.5 port 40000",
            "2026-12-03T03:00:01+00:00 irc sshd: Disconnected from user admin 10.20.0.2 port 40001",
        ]);
        assert_eq!((e[0].rule, e[0].level, e[0].key.as_str()), ("backup-export-failed", 2, "irc"));
        assert!(e[0].text.contains("incus exec www tar exited 2"));
        assert_eq!((e[1].rule, e[1].level), ("backup-export-ok", 5));
        assert_eq!((e[2].rule, e[2].level, e[2].key.as_str()), ("backup-pull", 5, "10.20.0.5"));
        assert_eq!(e.len(), 3, "another user's disconnect is not a pull: {e:?}");
        // no pull user configured: no pull events at all
        let e = run_cfg(cfg_lab(), &["2026-12-03T03:00:01+00:00 irc sshd: Disconnected from user vhbackup 10.20.0.5 port 40000"]);
        assert!(e.is_empty());
    }
    #[test]
    fn own_lines_raise_nothing() {
        // its own "counted" line and a dry-run alert, with text that other rules would match
        let e = run(&[
            "2026-12-03T20:00:00+00:00 logmon defcon: defcon: counted DEFCON 2 honeypot-egress key 1.1.1.1 (x5, incident open, unacknowledged): see docs/runbook.md#counted",
            "2026-12-03T20:00:00+00:00 logmon defcon: TELESCOPE: SRC=45.1.2.3 DST=198.51.100.218 PROTO=TCP DPT=23",
            "2026-12-03T20:00:00+00:00 logmon defcon: Accepted publickey for root from 45.1.2.3 port 5555 ssh2",
            "2026-12-03T20:00:00+00:00 logmon defcon: new user: name=evil, UID=1001",
        ]);
        assert!(e.is_empty(), "defcon's own lines raised {e:?}");
        // and the main loop drops them before they count as "logs flowing" or a live host
        let l = "2026-12-03T20:00:00+00:00 logmon defcon: defcon: counted DEFCON 2 x key - (x2, incident open, unacknowledged)";
        assert!(own(&split(l).unwrap()));
        assert!(!own(&split("2026-12-03T20:00:00+00:00 logmon heartbeat: alive").unwrap()));
        // the same text from another program does raise: the exclusion is by program, not text
        let e = run(&["2026-12-03T20:00:00+00:00 irc sshd: Accepted publickey for root from 45.1.2.3 port 5555 ssh2"]);
        assert!(!e.is_empty());
    }
    #[test]
    fn telescope() {
        let e = run(&["2026-11-29T16:00:00+00:00 irc kernel: TELESCOPE: IN=enp5s0f0 OUT= MAC=aa SRC=45.1.2.3 DST=198.51.100.218 LEN=40 PROTO=TCP SPT=4444 DPT=23 WINDOW=1 SYN"]);
        assert_eq!(e[0].rule, "telescope");
        assert_eq!(e[0].key, "45.1.2.3");
        assert!(e[0].text.contains("TCP/23"));
    }
    fn cfg_lab() -> Config {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        Config {
            trusted: s(&["10.20.0.0/24"]),
            internal: s(&["10.10.10.0/24", "10.10.20.0/24", "10.20.0.0/24"]),
            containers: s(&["10.10.10.0/24", "10.10.20.0/24"]),
            ..Config::default()
        }
    }
    fn run_cfg(cfg: Config, lines: &[&str]) -> Vec<Ev> {
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        for l in lines {
            r.process(l, 1000, &mut out);
        }
        out
    }
    #[test]
    fn no_builtin_trusted() {
        // 0.4.1: nothing is trusted unless defcon.toml says so
        let e = run(&["2026-11-29T16:00:00+00:00 irc sshd: Accepted publickey for admin from 10.20.0.2 port 5555 ssh2: ED25519 SHA256:x"]);
        assert_eq!((e[0].rule, e[0].level), ("ssh-login-untrusted", 1));
        assert!(Config::default().trusted.is_empty() && Config::default().internal.is_empty());
    }
    #[test]
    fn canary_doctrine() {
        let e = run_cfg(cfg_lab(), &[
            r#"2026-12-01T20:00:00+00:00 canary opencanary: {"dst_port":80,"logtype":3001,"src_host":"10.10.10.219","logdata":{"USERNAME":"admin","PASSWORD":"secret1"}}"#,
            r#"2026-12-01T20:00:00+00:00 canary opencanary: {"dst_port":22,"logtype":4002,"src_host":"10.20.0.2","logdata":{}}"#,
            r#"2026-12-01T20:00:00+00:00 canary opencanary: {"dst_port":445,"logtype":1001,"src_host":"","logdata":{}}"#,
        ]);
        assert_eq!(e.len(), 2);
        assert!(e.iter().all(|x| x.rule == "canary-hit" && x.level == 1));
        assert!(e[0].text.contains("admin") && !e[0].text.contains("secret1"));
    }
    #[test]
    fn internal_blocked_levels() {
        let e = run_cfg(cfg_lab(), &[
            // container unicast -> 2
            "2026-12-01T20:00:00+00:00 irc kernel: FWD-DROP: IN=veth1 OUT=veth2 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=10.10.10.221 PROTO=TCP SPT=1 DPT=22",
            // WireGuard source -> 3
            "2026-12-01T20:00:00+00:00 irc kernel: FWD-DROP: IN=wg0 OUT=incusbr0 SRC=10.20.0.2 DST=10.10.10.221 PROTO=TCP SPT=1 DPT=22",
            // container multicast / broadcast -> not 2 (the firewall should drop them unlogged anyway)
            "2026-12-01T20:00:00+00:00 irc kernel: FWD-DROP: IN=veth1 OUT=veth2 MAC=01:00:5e:00:00:16:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=224.0.0.22 PROTO=2",
            "2026-12-01T20:00:00+00:00 irc kernel: FWD-DROP: IN=veth1 OUT=veth2 MAC=ff:ff:ff:ff:ff:ff:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=255.255.255.255 PROTO=UDP SPT=68 DPT=67",
        ]);
        assert_eq!((e[0].rule, e[0].level), ("internal-blocked", 2));
        assert_eq!((e[1].rule, e[1].level), ("internal-blocked", 3));
        assert!(e[2..].iter().all(|x| x.level >= 3));
    }
    #[test]
    fn user_added_per_account() {
        let e = run(&[
            "2026-12-01T20:00:00+00:00 znc useradd: new user: name=viewer, UID=1000, GID=1000, home=/home/viewer, shell=/bin/sh",
            "2026-12-01T20:01:00+00:00 znc useradd: new user: name=evil, UID=1001, GID=1001, home=/home/evil, shell=/bin/sh",
        ]);
        assert_eq!((e[0].rule, e[0].level, e[0].key.as_str()), ("user-added", 2, "znc:viewer"));
        assert_eq!(e[1].key, "znc:evil");
    }
    #[test]
    fn canary_egress_and_honey_internal() {
        let e = run_cfg(cfg_lab(), &[
            "2026-12-01T20:00:00+00:00 irc kernel: CANARY-OUT: IN=incusbr0 OUT=enp5s0f0 SRC=10.10.10.230 DST=1.1.1.1 PROTO=TCP SPT=1 DPT=443",
            r#"2026-12-01T20:00:00+00:00 honey opencanary: {"dst_port":21,"logtype":2000,"src_host":"10.10.10.219","logdata":{}}"#,
        ]);
        assert_eq!((e[0].rule, e[0].level), ("canary-egress", 2));
        assert!(e.iter().any(|x| x.rule == "honey-internal" && x.level == 1));
    }
    #[test]
    fn ssh() {
        let mut r = Rules::new(&cfg_lab());
        let mut e = Vec::new();
        for l in &[
            "2026-11-29T16:00:00+00:00 irc sshd: Accepted publickey for admin from 10.20.0.2 port 5555 ssh2: ED25519 SHA256:x",
            "2026-11-29T16:00:00+00:00 irc sshd: Accepted publickey for admin from 8.8.8.8 port 5555 ssh2: ED25519 SHA256:x",
            "2026-11-29T16:00:00+00:00 irc sshd: Invalid user admin from 9.9.9.9 port 4",
        ] {
            r.process(l, 1000, &mut e);
        }
        assert_eq!((e[0].level, e[1].level, e[2].level), (5, 1, 2));
    }
    #[test]
    fn debian13_sshd_session() {
        // verbatim OpenSSH 10.0p1 (Debian 13) lines as logmon writes them (program sshd-session,
        // two spaces after the colon), addresses replaced: 10.20.0.x trusted, 203.0.113.x not
        let cfg = Config { backup_pull_user: "vhbackup".into(), ..cfg_lab() };
        let lines = [
            "2026-12-03T23:56:40+00:00 irc sshd-session:  Accepted publickey for admin from 10.20.0.2 port 55970 ssh2: ED25519 SHA256:REDACTED",
            "2026-12-03T23:56:41+00:00 irc sshd-session:  Accepted publickey for admin from 203.0.113.50 port 55971 ssh2: ED25519 SHA256:REDACTED",
            "2026-12-03T23:56:37+00:00 irc sshd-session:  Invalid user nosuchuser from 203.0.113.51 port 43370",
            "2026-12-03T23:56:37+00:00 irc sshd-session:  User root from 203.0.113.52 not allowed because not listed in AllowUsers",
            "2026-12-03T23:56:51+00:00 irc sshd-session:  Connection closed by authenticating user vhbackup 203.0.113.53 port 52374 [preauth]",
            "2026-12-03T23:56:55+00:00 irc sshd-session:  error: maximum authentication attempts exceeded for vhbackup from 203.0.113.54 port 52384 ssh2 [preauth]",
            "2026-12-03T22:15:40+00:00 irc sshd-session:  Disconnected from user vhbackup 10.20.0.5 port 39894",
            "2026-12-03T22:15:40+00:00 irc sshd-session:  pam_unix(sshd:session): session closed for user vhbackup",
            "2026-12-03T22:15:40+00:00 irc sshd-auth:  Accepted publickey for admin from 203.0.113.55 port 1 ssh2: ED25519 SHA256:REDACTED",
        ];
        let e = run_cfg(cfg, &lines);
        let got: Vec<(&str, u8, &str)> = e.iter().map(|x| (x.rule, x.level, x.key.as_str())).collect();
        assert_eq!(got, vec![
            ("ssh-login", 5, "10.20.0.2"),
            ("ssh-login-untrusted", 1, "203.0.113.50"),
            ("ssh-fail-untrusted", 2, "203.0.113.51"),
            ("ssh-fail-untrusted", 2, "203.0.113.52"),
            ("ssh-fail-untrusted", 2, "203.0.113.53"),
            ("ssh-fail-untrusted", 2, "203.0.113.54"),
            ("backup-pull", 5, "10.20.0.5"),
            ("ssh-login-untrusted", 1, "203.0.113.55"),
        ]);
    }
    #[test]
    fn web_and_honey() {
        let e = run(&[
            r#"2026-11-29T16:00:00+00:00 www caddy-access: {"request":{"client_ip":"5.5.5.5","method":"GET","uri":"/.env","headers":{"User-Agent":["x"]}},"status":404}"#,
            r#"2026-11-29T16:00:00+00:00 honey opencanary: {"dst_port":3306,"logtype":8001,"src_host":"5.5.5.5","logdata":{"USERNAME":"root","PASSWORD":"hunter2"}}"#,
        ]);
        assert!(e.iter().any(|x| x.rule == "web-probe"));
        assert!(e.iter().any(|x| x.rule == "honey-login" && !x.text.contains("hunter2")));
        assert!(e.iter().any(|x| x.rule == "multi-vector" && x.level == 3));
    }
    #[test]
    fn dns_flood() {
        let mut r = Rules::new(&Config::default());
        let mut out = Vec::new();
        for _ in 0..300 {
            r.process("2026-11-29T16:00:00+00:00 irc kernel: FWD-DROP: IN=enp5s0f0 OUT=incusbr0 SRC=34.53.155.213 DST=10.10.10.221 PROTO=UDP SPT=31250 DPT=53", 1000, &mut out);
        }
        assert_eq!(out.iter().filter(|e| e.rule == "dns-flood" && e.level == 3).count(), 1);
        let mut out2 = Vec::new();
        for _ in 0..200 {
            r.process("2026-11-29T13:30:00+00:00 ns named: client @0x7f 34.53.155.213#31250 (duo.nl): query failed (REFUSED) for duo.nl/IN/ANY at query.c:5745", 1000, &mut out2);
        }
        assert_eq!(out2.iter().filter(|e| e.rule == "dns-refused-burst").count(), 1);
    }
    #[test]
    fn dnscheck() {
        let e = run(&[
            "2026-11-30T05:00:00+00:00 irc dnscheck: STALE zone=example.com server=ns2.he.net serial=2026112901 primary=2026113001 behind_min=90",
            "2026-11-30T05:00:00+00:00 irc dnscheck: UNREACHABLE zone=example.com server=ns3.he.net",
            "2026-11-30T05:00:00+00:00 irc dnscheck: PRIMARY-DOWN zone=example.com primary=10.10.10.221",
            "2026-11-30T05:00:00+00:00 irc dnscheck: ok zones=example.com",
        ]);
        assert_eq!(e.len(), 3);
        assert_eq!((e[0].rule, e[0].level, e[0].key.as_str()), ("dns-secondary-stale", 3, "ns2.he.net"));
        assert!(e[0].text.contains("2026113001") && e[0].text.contains("90 min"));
        assert_eq!((e[1].rule, e[1].level), ("dns-secondary-unreachable", 4));
        assert_eq!((e[2].rule, e[2].level), ("dns-primary-down", 2));
    }
    #[test]
    fn honey_out() {
        let e = run(&[
            "2026-11-29T16:00:00+00:00 irc kernel: HONEY-OUT: IN=honeynet OUT=enp5s0f0 SRC=10.10.20.220 DST=1.1.1.1 PROTO=UDP SPT=1 DPT=123",
            "2026-11-29T16:00:00+00:00 irc kernel: HONEY-OUT: IN=honeynet OUT=enp5s0f0 SRC=10.10.20.220 DST=6.6.6.6 PROTO=TCP SPT=1 DPT=4444",
        ]);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].level, 2);
    }
}
