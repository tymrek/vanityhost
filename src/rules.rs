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

pub struct Rules {
    cfg: Config,
    trusted: NetList,
    internal: NetList,
    windows: HashMap<(&'static str, String), VecDeque<u64>>,
    honey_seen: HashMap<String, u64>,
    probe_seen: HashMap<String, u64>,
    re_accept: Regex,
}

impl Rules {
    pub fn new(cfg: &Config) -> Self {
        let trusted = NetList(cfg.trusted.iter().filter_map(|s| Net::parse(s)).collect());
        let internal =
            NetList(["10.10.10.0/24", "10.10.20.0/24"].iter().filter_map(|s| Net::parse(s)).collect());
        Rules {
            cfg: cfg.clone(),
            trusted,
            internal,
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
        let host = l.host.to_string();
        let mut ev = |level: u8, rule: &'static str, key: &str, text: String| {
            out.push(Ev { level, rule, key: key.to_string(), host: host.clone(), text });
        };
        let mut evs = Vec::new();
        {
            let mut push = |level, rule, key: &str, text| evs.push((level, rule, key.to_string(), text));
            match l.prog {
                "kernel" => self.kernel(l.msg, now, &mut push),
                "sshd" => self.sshd(l.msg, &mut push),
                "sudo" => {
                    if l.msg.contains("incorrect password attempt") {
                        push(3, "sudo-fail", "", format!("sudo password failure on {}: {}", l.host, sanitize(l.msg)));
                    }
                }
                "useradd" | "adduser" => {
                    if l.msg.contains("new user") {
                        push(2, "user-added", "", format!("new account created on {}: {}", l.host, sanitize(l.msg)));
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
                "caddy-access" => self.caddy(l.msg, now, &mut push),
                "opencanary" => self.canary(l.msg, now, &mut push),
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
        } else if msg.starts_with("HONEY-OUT:") {
            let port: u16 = dpt.parse().unwrap_or(0);
            if !self.cfg.honey_out_ignore_ports.contains(&port) {
                push(2, "honeypot-egress", dst, format!("honeypot container tried to connect OUT to {dst} {proto}/{dpt} — possible honeypot compromise"));
            }
        } else if msg.starts_with("FWD-DROP:") {
            if self.internal.contains(&src) {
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
            || msg.contains("maximum authentication attempts");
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

    fn canary(&mut self, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let Ok(v) = serde_json::from_str::<Value>(msg) else { return };
        let ip = v["src_host"].as_str().unwrap_or("").to_string();
        let logtype = v["logtype"].as_u64().unwrap_or(0);
        if ip.is_empty() || logtype < 2000 {
            return; // 1xxx = OpenCanary's own startup/status messages
        }
        let port = v["dst_port"].as_u64().unwrap_or(0);
        let svc = match port {
            21 => "ftp", 22 => "ssh", 23 => "telnet", 80 => "http", 1433 => "mssql",
            3306 => "mysql", 3389 => "rdp", 6379 => "redis", _ => "?",
        };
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
    fn telescope() {
        let e = run(&["2026-11-29T16:00:00+00:00 irc kernel: TELESCOPE: IN=enp5s0f0 OUT= MAC=aa SRC=45.1.2.3 DST=198.51.100.218 LEN=40 PROTO=TCP SPT=4444 DPT=23 WINDOW=1 SYN"]);
        assert_eq!(e[0].rule, "telescope");
        assert_eq!(e[0].key, "45.1.2.3");
        assert!(e[0].text.contains("TCP/23"));
    }
    #[test]
    fn ssh() {
        let e = run(&[
            "2026-11-29T16:00:00+00:00 irc sshd: Accepted publickey for admin from 10.20.0.2 port 5555 ssh2: ED25519 SHA256:x",
            "2026-11-29T16:00:00+00:00 irc sshd: Accepted publickey for admin from 8.8.8.8 port 5555 ssh2: ED25519 SHA256:x",
            "2026-11-29T16:00:00+00:00 irc sshd: Invalid user admin from 9.9.9.9 port 4",
        ]);
        assert_eq!((e[0].level, e[1].level, e[2].level), (5, 1, 2));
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
