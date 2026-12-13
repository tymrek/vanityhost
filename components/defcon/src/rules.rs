//! Turns one log line into zero or more scored events. Pure regex/JSON logic, no LLM.
//!
//! DEFCON 5 normal · 4 hostile but routine · 3 notable (batched) · 2 serious (page) · 1 critical.

use crate::config::{Config, ExpectedAccount, NetList, Net};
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
/// "key=value" in a ", "-separated shadow log line: the value up to "," or whitespace.
fn shadow_kv<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("{key}=");
    msg.split([',', ' ']).map(str::trim).find_map(|f| f.strip_prefix(pat.as_str())).filter(|v| !v.is_empty())
}

pub fn split(line: &str) -> Option<Line<'_>> {
    let (ts, rest) = line.split_once(' ')?;
    let (host, rest) = rest.split_once(' ')?;
    let (prog, msg) = rest.split_once(": ").unwrap_or((rest.trim_end_matches(':'), ""));
    Some(Line { ts, host, prog, msg: msg.trim() })
}

/// defcon's own lines (alerts in dry-run, "counted" lines) are never input: if its journal
/// ever reaches the log directory, it must not match a rule, mark a host as alive or keep
/// log-silence quiet.
/// Every program name process() dispatches on (SR-15); a unit test keeps it equal to the
/// match arms. `defcon --programs` prints it with the configured ignore list.
pub const HANDLED_PROGRAMS: &[&str] = &[
    "kernel", "sshd", "sshd-session", "sshd-auth", "sudo", "su", "vh-view", "passwd", "chpasswd",
    "gpasswd", "groupadd", "groupmod", "groupdel", "useradd", "adduser", "usermod", "vh-disk",
    "vh-updates", "userdel", "deluser", "named", "znc", "dnscheck", "vh-backup-export",
    "caddy-access", "opencanary", "heartbeat", "audispd", "vh-phase", "vh-aide", "vh-incus", "vh-wg",
    "systemd", "vh-backup-pull", "vh-fix", "chsh", "honey-untrusted", "ircbot", "ircbot-fetch",
    "tarssh",
];

/// Programs only the host runs (0.8.1, source binding): a line under one of these names from
/// any other sender is a forgery. Bound to `host_name` unless `[program_sources]` says
/// otherwise; with `host_name` unset (a pre-0.5 config) not bound.
pub const HOST_PROGRAMS: &[&str] = &[
    "kernel", "vh-view", "vh-disk", "vh-updates", "dnscheck", "vh-backup-export", "audispd",
    "vh-phase", "vh-aide", "vh-incus", "vh-wg", "vh-backup-pull", "vh-fix",
];

/// Programs only one service's containers run (0.8.1): their default senders, logmon's
/// source names for vanityhost's default container names. `[program_sources]` (rendered from
/// the config's names) overrides them. A wrong name is loud, not silent: the real lines go to
/// the rename guard (unknown-log-program, DEFCON 3).
pub const SERVICE_PROGRAMS: &[(&str, &[&str])] = &[
    ("opencanary", &["honey", "canary"]), ("named", &["ns"]), ("caddy-access", &["www"]), ("znc", &["znc"]),
    ("honey-untrusted", &["honey"]),
    // 0.8.3: roles/ircbot (render binds every manifest program to its containers' names)
    ("ircbot", &["ircbot"]), ("ircbot-fetch", &["ircbot-fetch"]),
    // 0.8.7: roles/tarpit (tarssh on honeynet; always DEFCON 5, forged sender -> log-forgery)
    ("tarssh", &["tarpit"]),
];

/// systemd units whose stop or failure matters (SR-08, 0.7.0): (unit prefix, DEFCON outside a
/// change window). Security plumbing at 2 (logging, the watches, the firewall, defcon); the
/// services at 3. Any other unit's stop is DEFCON 5 (recorded only).
const UNITS_WATCHED: &[(&str, u8)] = &[
    ("rsyslog.service", 2), ("heartbeat.timer", 2), ("auditd.service", 2), ("nftables.service", 2),
    ("defcon.service", 2), ("defcon-heartbeat.timer", 2), ("apparmor.service", 2), ("vh-aide.timer", 2),
    ("vh-incus-events.service", 2), ("vh-wgcheck.timer", 2), ("systemd-journald.service", 2),
    ("ssh.service", 3), ("caddy.service", 3), ("named.service", 3), ("znc.service", 3),
    ("opencanary.service", 3), ("smbd.service", 3), ("incus.service", 3), ("wg-quick@", 3),
    ("vh-diskcheck.timer", 3), ("vh-ct-update.timer", 3), ("vh-backup-export.timer", 3), ("dnscheck.timer", 3),
    ("ircbot.service", 3), ("ircbot-fetch.service", 3), ("tarpit.service", 3),
];

/// 0.7.1 (SR-33): only logmon's own defcon; "defcon" from any other host is input (and, being
/// no program defcon handles there, unknown-log-program).
pub fn own(l: &Line, self_name: &str) -> bool {
    l.prog == "defcon" && l.host == self_name
}

/// The six viewers vh-view runs, with the arguments it accepts (templates/host/usr/local/bin/
/// vh-view): weblog [-w] [-n N] · scopelog|honeylog|defconlog [-n N] · attackcheck [N] ·
/// dnscheck. 0.7.1 (SR-01): a refused request that fits this grammar is a viewer this host
/// doesn't have (a client/version mismatch); anything else is probing.
fn viewer_request(cmd: &str) -> bool {
    let a: Vec<&str> = cmd.split_whitespace().collect();
    let Some((&name, args)) = a.split_first() else { return false };
    let num = |s: &str| !s.is_empty() && s.len() <= 6 && s.bytes().all(|b| b.is_ascii_digit());
    match name {
        "weblog" | "scopelog" | "honeylog" | "defconlog" => {
            let mut i = 0;
            while i < args.len() {
                match args[i] {
                    "-w" if name == "weblog" => i += 1,
                    "-n" if args.get(i + 1).is_some_and(|x| num(x)) => i += 2,
                    _ => return false,
                }
            }
            true
        }
        "attackcheck" => args.is_empty() || (args.len() == 1 && num(args[0])),
        "dnscheck" => args.is_empty(),
        _ => false,
    }
}

/// Non-login shells, exactly (0.7.1, SR-07: a suffix match let /tmp/nologin pass).
const NOLOGIN_SHELLS: &[&str] = &["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"];

pub struct Rules {
    cfg: Config,
    trusted: NetList,
    internal: NetList,
    containers: NetList,
    windows: HashMap<(&'static str, String), VecDeque<u64>>,
    honey_seen: HashMap<String, u64>,
    probe_seen: HashMap<String, u64>,
    re_accept: Regex,
    /// (host, name) -> last expected creation: a repeat within suppress_hours is DEFCON 3
    acct_seen: HashMap<(String, String), u64>,
    /// vh-disk MEAS lines from the host: (run, target) -> when seen; a CLEAR needs one
    disk_meas: HashMap<(String, String), u64>,
    /// verified disk CLEARs for the engine: (rule, key, text)
    pub clears: Vec<(&'static str, String, String)>,
    /// the last vh-disk line from the host (disk-check-overdue)
    pub last_disk: Option<u64>,
    /// last vh-updates line from host_name (updates-check-overdue, 0.5.1)
    pub last_updates: Option<u64>,
    /// last vh-aide line from host_name (aide-overdue, 0.7.0)
    pub last_aide: Option<u64>,
    /// vh-phase change windows from host_name: (phase, start, end) by the lines' own epoch
    /// times (t=), the last 3 h (0.7.0)
    windows_chg: Vec<(String, u64, Option<u64>)>,
    /// the audit event being assembled (SYSCALL, then its PATH lines, then PROCTITLE)
    audit_cur: Option<AuditEv>,
    /// complete watch events held until the change windows around them are known: the
    /// vh-phase lines are in another file and may be read a poll later (arrival, event)
    audit_held: VecDeque<(u64, AuditEv)>,
    /// other events scored by change window (vh-incus, systemd), held like the audit events:
    /// (arrival, event time, (level, rule) outside, (level, rule) inside, key, host, text)
    win_held: VecDeque<WinEv>,
    /// 0.8.8: trusted Failed publickey held briefly per (host, ip, port) so a client offering
    /// a refused key before its accepted key does not false-alarm as ssh-fail-trusted.
    /// Bounded to 1024 entries; untrusted IPs never enter this map (alert immediately).
    ssh_pending: HashMap<(String, String, u16), (u64, String)>,
}

type WinEv = (u64, u64, (u8, &'static str), (u8, &'static str), String, String, String);

/// One audit watch event (14-integrity): the SYSCALL record with a "vh-<group>:<where>" key
/// and the paths of its PATH records.
#[derive(Clone, Debug)]
pub struct AuditEv {
    serial: String,
    t: u64,
    group: String,
    place: String,
    op: String,
    ok: bool,
    comm: String,
    exe: String,
    uid: String,
    auid: String,
    paths: Vec<String>,
}

/// An audit record's field: quoted, or bare (untrusted strings the kernel hex-encodes:
/// name, comm, exe, key, proctitle), "" when absent.
fn audit_field(msg: &str, k: &str) -> String {
    let pat = format!("{k}=");
    let mut from = 0;
    while let Some(i) = msg[from..].find(&pat) {
        let at = from + i;
        if at == 0 || msg.as_bytes()[at - 1] == b' ' {
            let v = &msg[at + pat.len()..];
            if let Some(rest) = v.strip_prefix('"') {
                return rest.split('"').next().unwrap_or("").to_string();
            }
            let w = v.split_whitespace().next().unwrap_or("");
            let w = w.trim_end_matches(['\'', ':']);
            if w.len() >= 2 && w.len() % 2 == 0 && w.bytes().all(|b| b.is_ascii_hexdigit())
                && matches!(k, "name" | "comm" | "exe" | "key" | "proctitle") {
                let bytes: Vec<u8> = (0..w.len()).step_by(2).filter_map(|j| u8::from_str_radix(&w[j..j + 2], 16).ok()).collect();
                return String::from_utf8_lossy(&bytes).replace('\0', " ");
            }
            return w.to_string();
        }
        from = at + pat.len();
    }
    String::new()
}

/// The syscalls a "-p wa" watch reports, by audit arch (x86_64, aarch64).
fn syscall_name(arch: &str, nr: &str) -> String {
    let n: u32 = nr.parse().unwrap_or(u32::MAX);
    let x86 = [(2, "open"), (257, "openat"), (85, "creat"), (82, "rename"), (264, "renameat"), (316, "renameat2"),
        (87, "unlink"), (263, "unlinkat"), (84, "rmdir"), (83, "mkdir"), (258, "mkdirat"), (86, "link"), (265, "linkat"),
        (88, "symlink"), (266, "symlinkat"), (90, "chmod"), (91, "fchmod"), (268, "fchmodat"), (452, "fchmodat2"),
        (92, "chown"), (93, "fchown"), (94, "lchown"), (260, "fchownat"), (188, "setxattr"), (189, "lsetxattr"),
        (190, "fsetxattr"), (197, "removexattr"), (199, "fremovexattr"), (76, "truncate"), (77, "ftruncate"),
        (132, "utime"), (235, "utimes"), (280, "utimensat"), (133, "mknod"), (259, "mknodat"),
        (227, "clock_settime"), (164, "settimeofday")];
    let arm = [(56, "openat"), (38, "renameat"), (276, "renameat2"), (35, "unlinkat"), (34, "mkdirat"), (37, "linkat"),
        (36, "symlinkat"), (52, "fchmod"), (53, "fchmodat"), (452, "fchmodat2"), (54, "fchownat"), (55, "fchown"),
        (5, "setxattr"), (6, "lsetxattr"), (7, "fsetxattr"), (14, "removexattr"), (16, "fremovexattr"),
        (45, "truncate"), (46, "ftruncate"), (88, "utimensat"), (33, "mknodat"),
        (112, "clock_settime"), (170, "settimeofday")];
    let table: &[(u32, &str)] = match arch { "c000003e" => &x86, "c00000b7" => &arm, _ => &[] };
    table.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string()).unwrap_or_else(|| format!("syscall {nr}"))
}

/// The only rules a CLEAR may close: condition alerts, never a security rule.
pub const DISK_RULES: [&str; 5] = ["disk-space", "disk-inodes", "disk-projected", "disk-steady-state", "disk-container"];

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
            acct_seen: HashMap::new(),
            disk_meas: HashMap::new(),
            clears: Vec::new(),
            last_disk: None,
            last_updates: None,
            last_aide: None,
            windows_chg: Vec::new(),
            audit_cur: None,
            audit_held: VecDeque::new(),
            win_held: VecDeque::new(),
            ssh_pending: HashMap::new(),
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
        let keep = self.cfg.suppress_hours * 3600;
        self.acct_seen.retain(|_, &mut t| t + keep > now);
        self.disk_meas.retain(|_, &mut t| t + 120 > now);
    }

    /// vh-disk (vh-diskcheck on the host, 0.5.0): "MEAS|OK|WARN|CRIT|CLEAR run=N target=T
    /// metric=M ...". WARN/CRIT raise the disk rules from any source (a forged one is only a
    /// false alarm); a CLEAR is accepted only from host_name, for a disk rule, with a MEAS of
    /// the same run and target seen within 60 s; anything else is ignored and journaled.
    /// vh-updates (vanityhost 12-updates, 0.5.1), only from host_name (the host runs it;
    /// a container's forged line is ignored): BEHIND -> container-updates-behind (DEFCON 3
    /// at threshold_days, 2 at escalate_days); FAILED -> container-update-failed (2 when a
    /// service is down after the upgrade, stage=verify; else 3); REBOOT-PENDING ->
    /// host-reboot-pending (3); APPLIED / OK / SKIPPED -> container-updates-ok (5).
    fn vh_updates(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if self.cfg.host_name.is_empty() || host != self.cfg.host_name {
            return;
        }
        self.last_updates = Some(now);
        let word = msg.split_whitespace().next().unwrap_or("");
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).filter(|v| !v.is_empty());
        let n = |k: &str| f(k).and_then(|v| v.parse::<u64>().ok());
        let role = f("role").unwrap_or("?");
        let text = sanitize(msg);
        match word {
            "BEHIND" => {
                let (Some(d), Some(t)) = (n("oldest_days"), n("threshold_days")) else { return };
                let e = n("escalate_days").unwrap_or(u64::MAX);
                if d >= t {
                    let level = if d >= e { 2 } else { 3 };
                    push(level, "container-updates-behind", role, format!("{role} on {host}: security updates pending {d} days: {text}"));
                }
            }
            "FAILED" => {
                let level = if f("stage") == Some("verify") { 2 } else { 3 };
                push(level, "container-update-failed", role, format!("security update of {role} on {host} failed: {text}"));
            }
            "REBOOT-PENDING" => push(3, "host-reboot-pending", "host", format!("{host} needs a reboot: {text}")),
            // 0.8.0 (role template Decision #7): a pinned non-apt artefact or nested image whose
            // pinned_date is older than [updates].pin_stale_days. "PIN-STALE role=R pin=NAME
            // version=V pinned=YYYY-MM-DD age_days=N threshold_days=T"; PIN-OK records it
            "PIN-STALE" => {
                let pin = f("pin").unwrap_or("?");
                let (Some(d), Some(t)) = (n("age_days"), n("threshold_days")) else { return };
                if d >= t && t > 0 {
                    push(3, "pin-stale", &format!("{role}/{pin}"), format!("{role} on {host}: the pin {pin} is {d} days old (over {t}): review and re-pin it: {text}"));
                }
            }
            "PIN-OK" => push(5, "pin-ok", &format!("{role}/{}", f("pin").unwrap_or("?")), text),
            "APPLIED" | "OK" | "SKIPPED" => push(5, "container-updates-ok", role, text),
            _ => {}
        }
    }

    fn is_from_host(&self, host: &str) -> bool {
        !self.cfg.host_name.is_empty() && host == self.cfg.host_name
    }

    /// vh-phase (14-integrity), only from host_name: "START|END phase=P action=A t=EPOCH".
    /// A START opens a change window, the END closes it; DEFCON 5 change-window events keep
    /// the record. A container's forged line is ignored (its records come from its own name).
    fn vh_phase(&mut self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !self.is_from_host(host) {
            return;
        }
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).unwrap_or("").to_string();
        let (phase, t) = (f("phase"), f("t").parse::<u64>().unwrap_or(0));
        if phase.is_empty() || t == 0 {
            return;
        }
        match msg.split_whitespace().next().unwrap_or("") {
            "START" => self.windows_chg.push((phase.clone(), t, None)),
            "END" => {
                if let Some(w) = self.windows_chg.iter_mut().rev().find(|w| w.0 == phase && w.2.is_none()) {
                    w.2 = Some(t);
                }
            }
            _ => return,
        }
        self.windows_chg.retain(|w| w.1 + 3 * 3600 > t);
        push(5, "change-window", &phase, sanitize(msg));
    }

    /// Was epoch time `t` inside a change window? From 5 s before a START to 10 s after its
    /// END (audit records are written as the syscall returns); a START without an END counts
    /// for 2 h.
    fn in_window(&self, t: u64) -> Option<String> {
        self.windows_chg.iter().find(|(_, s, e)| t + 5 >= *s && t <= e.map_or(s + 7200, |e| e + 10)).map(|w| w.0.clone())
    }

    /// audispd (14-integrity: audispd's syslog plugin on the host), only from host_name.
    /// SYSCALL with a "vh-<group>:<where>" key + its PATH lines -> after 15 s (the change
    /// windows are known by then) file-changed (DEFCON 2), or file-changed-planned (4) inside
    /// a vh-phase window. CONFIG_CHANGE res=0 (a rule change refused: the rules are locked)
    /// -> audit-locked-change (2); a watch removed (its directory deleted) -> audit-rule-removed
    /// (2, 4 in a window); the daemon's end -> auditd-stopped (3; 2 when it aborted).
    fn audit(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !self.is_from_host(host) {
            return;
        }
        let msg = msg.trim_start();
        let typ = msg.strip_prefix("type=").and_then(|r| r.split_whitespace().next()).unwrap_or("");
        let hdr = audit_field(msg, "msg");
        let inner = hdr.strip_prefix("audit(").unwrap_or("");
        let (t, serial) = inner.split_once(':').map(|(a, b)| (a, b.trim_end_matches(')').trim_end_matches(':'))).unwrap_or(("", ""));
        let t: u64 = t.split('.').next().unwrap_or("").parse().unwrap_or(now);
        let serial = serial.trim_end_matches(')').to_string();
        if self.audit_cur.as_ref().is_some_and(|c| c.serial != serial) {
            let c = self.audit_cur.take().unwrap();
            self.audit_held.push_back((now, c));
        }
        match typ {
            "SYSCALL" => {
                let key = audit_field(msg, "key");
                let Some((group, place)) = key.strip_prefix("vh-").and_then(|k| k.split_once(':')) else { return };
                self.audit_cur = Some(AuditEv {
                    serial, t, group: group.to_string(), place: place.to_string(),
                    op: syscall_name(&audit_field(msg, "arch"), &audit_field(msg, "syscall")),
                    ok: audit_field(msg, "success") != "no",
                    comm: audit_field(msg, "comm"), exe: audit_field(msg, "exe"),
                    uid: audit_field(msg, "uid"), auid: audit_field(msg, "auid"), paths: Vec::new(),
                });
            }
            "PATH" => {
                if let Some(c) = self.audit_cur.as_mut().filter(|c| c.serial == serial) {
                    let name = audit_field(msg, "name");
                    if audit_field(msg, "nametype") != "PARENT" && !name.is_empty() && !c.paths.contains(&name) && c.paths.len() < 8 {
                        c.paths.push(name);
                    }
                }
            }
            "PROCTITLE" => {
                if let Some(c) = self.audit_cur.take_if(|c| c.serial == serial) {
                    self.audit_held.push_back((now, c));
                }
            }
            "CONFIG_CHANGE" => {
                let (op, res) = (audit_field(msg, "op"), audit_field(msg, "res"));
                let text = sanitize(msg);
                if res == "0" {
                    push(2, "audit-locked-change", &op, format!("an audit rule or setting change was refused on {host} (op={op}; the rules are locked until reboot): {text}"));
                } else if op == "remove_rule" {
                    let level = if self.in_window(t).is_some() { 4 } else { 2 };
                    push(level, "audit-rule-removed", &audit_field(msg, "key"),
                        format!("an audit watch on {host} was removed (its directory was deleted or replaced: a container rebuilt?): {text}"));
                }
            }
            "DAEMON_END" | "DAEMON_ABORT" => {
                let level = if typ == "DAEMON_ABORT" { 2 } else { 3 };
                push(level, "auditd-stopped", "", format!("auditd on {host} stopped ({typ}): file watches are blind until it runs again: {}", sanitize(msg)));
            }
            _ => {}
        }
    }

    /// The held audit events whose 15 s are up (`now` = u64::MAX: all of them), scored.
    pub fn due(&mut self, now: u64, out: &mut Vec<Ev>) {
        self.due_win(now, out);
        self.due_ssh(now, out);
        if now == u64::MAX {
            if let Some(c) = self.audit_cur.take() {
                self.audit_held.push_back((0, c));
            }
        }
        while self.audit_held.front().is_some_and(|(at, _)| now == u64::MAX || at + 15 <= now) {
            let (_, e) = self.audit_held.pop_front().unwrap();
            let win = self.in_window(e.t);
            if e.group == "time" {
                // 0.7.0 (SR-08): the clock set (clock_settime/settimeofday: only root on the host
                // can; containers lack CAP_SYS_TIME). The time daemons stepping it: 4
                let daemon = ["/usr/lib/systemd/systemd-timesyncd", "/usr/sbin/chronyd", "/usr/sbin/ntpd"].contains(&e.exe.as_str());
                let (level, rule) = if win.is_some() || daemon { (4, "clock-set-expected") } else { (2, "clock-set") };
                out.push(Ev { level, rule, key: e.place.clone(), host: self.cfg.host_name.clone(),
                    text: format!("the clock on {} was set ({}) by comm={} exe={} auid={}: log times around now are suspect",
                        e.place, e.op, sanitize(&e.comm), sanitize(&e.exe), e.auid) });
                continue;
            }
            let (level, rule) = if win.is_some() { (4, "file-changed-planned") } else { (2, "file-changed") };
            let paths = if e.paths.is_empty() { "?".to_string() } else { e.paths.iter().map(|p| sanitize(p)).collect::<Vec<_>>().join(" ") };
            let who = if e.uid.parse::<u64>().is_ok_and(|u| u >= 100000) && e.place != "host" { " (a container user)" } else { "" };
            out.push(Ev {
                level, rule,
                key: format!("{}:{}", e.place, e.group),
                host: self.cfg.host_name.clone(),
                text: format!("{} files on {} changed: {} ({}{}) by comm={} exe={} uid={}{} auid={}{}",
                    e.group, e.place, paths, e.op, if e.ok { "" } else { ", refused" }, sanitize(&e.comm), sanitize(&e.exe),
                    e.uid, who, e.auid, win.map(|w| format!(" during {}", sanitize(&w))).unwrap_or_default()),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn hold(&mut self, now: u64, t: u64, out: (u8, &'static str), inn: (u8, &'static str), key: String, host: &str, text: String) {
        self.win_held.push_back((now, t, out, inn, key, host.to_string(), text));
    }

    /// The held window-scored events (vh-incus, systemd) whose 15 s are up.
    fn due_win(&mut self, now: u64, out: &mut Vec<Ev>) {
        while self.win_held.front().is_some_and(|w| now == u64::MAX || w.0 + 15 <= now) {
            let (_, t, o, i, key, host, text) = self.win_held.pop_front().unwrap();
            let win = self.in_window(t);
            let (level, rule) = if win.is_some() { i } else { o };
            let text = match win { Some(w) => format!("{text} (during {})", sanitize(&w)), None => text };
            out.push(Ev { level, rule, key, host, text });
        }
    }

    /// 0.8.8: flush held trusted `Failed publickey` entries that did not follow with `Accepted`
    /// within 10 s (or at replay EOF when `now == u64::MAX`).
    fn due_ssh(&mut self, now: u64, out: &mut Vec<Ev>) {
        let mut expired: Vec<(String, String, u16)> = self.ssh_pending.iter()
            .filter(|(_, (at, _))| now == u64::MAX || at.saturating_add(10) <= now)
            .map(|(k, _)| k.clone())
            .collect();
        expired.sort();
        for k in expired {
            if let Some((_, msg)) = self.ssh_pending.remove(&k) {
                let (host, ip, _) = k;
                out.push(Ev {
                    level: 4,
                    rule: "ssh-fail-trusted",
                    key: ip.clone(),
                    host,
                    text: format!("ssh auth failure from trusted {ip}: {}", sanitize(&msg)),
                });
            }
        }
    }

    /// vh-incus (SR-08, 0.7.0; vh-incus-events on the host: `incus monitor --type=lifecycle`),
    /// only from host_name: "EVENT action=A source=S user=U t=EPOCH". Instances created,
    /// deleted, renamed or reconfigured, profiles, networks, storage, the server config, a
    /// trusted certificate: incus-change (2; 4 in a change window). Instances started or
    /// stopped: incus-instance-state (3; 4). Anything else (snapshots, file pushes, logs): 5.
    fn vh_incus(&mut self, host: &str, msg: &str, now: u64) {
        if !self.is_from_host(host) {
            return;
        }
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).unwrap_or("").to_string();
        let (action, source, t) = (f("action"), f("source"), f("t").parse::<u64>().unwrap_or(now));
        if action.is_empty() {
            return;
        }
        let a = action.as_str();
        let change = ["instance-created", "instance-deleted", "instance-renamed", "instance-updated", "instance-restored",
            "certificate-created", "certificate-updated", "config-updated", "image-created"].contains(&a)
            || ["profile-", "network-", "storage-pool-", "storage-volume-", "project-", "network-acl-", "network-zone-"].iter().any(|p| a.starts_with(p))
            && !a.ends_with("-snapshot-created");
        let state = ["instance-started", "instance-stopped", "instance-restarted", "instance-shutdown", "instance-paused", "instance-resumed"].contains(&a);
        let (o, i) = if change { ((2, "incus-change"), (4, "incus-change-planned")) }
            else if state { ((3, "incus-instance-state"), (4, "incus-change-planned")) }
            else { ((5, "incus-event"), (5, "incus-event")) };
        let text = format!("Incus on {host}: {} {} (by {})", sanitize(&action), sanitize(&source), sanitize(&f("user")));
        self.hold(now, t, o, i, format!("{a}:{}", sanitize(&source)), host, text);
    }

    /// systemd (SR-08, 0.7.0): "Stopped <unit> ..." or "<unit>: Failed with result ...", from
    /// any host (50-forward.conf forwards only these two forms). A unit in UNITS_WATCHED:
    /// service-stopped / service-failed at its level (4 in a change window: a phase or update
    /// restarting it); any other unit: 5.
    fn systemd(&mut self, host: &str, ts: &str, msg: &str, now: u64) {
        let msg = msg.trim_start();
        let (unit, failed) = if let Some(r) = msg.strip_prefix("Stopped ") {
            (r.split_whitespace().next().unwrap_or(""), false)
        } else if let Some((u, _)) = msg.split_once(": Failed with result") {
            (u, true)
        } else {
            return;
        };
        let level = UNITS_WATCHED.iter().find(|(p, _)| unit.starts_with(p)).map_or(5, |(_, l)| *l);
        let rule = if failed { "service-failed" } else { "service-stopped" };
        let t = crate::util::parse_rfc3339(ts).unwrap_or(now);
        let text = format!("{} {} on {host}: {}", unit, if failed { "failed" } else { "stopped" }, sanitize(msg));
        let inn = if level == 5 { (5, rule) } else { (4, "service-stopped-planned") };
        self.hold(now, t, (level, rule), inn, format!("{host}:{unit}"), host, text);
    }

    /// vh-backup-pull (SR-11, 0.7.0; 11-backup's forced command vh-backup-serve on the host,
    /// after rrsync exits): "OK user=U from=IP rc=0" -> backup-pull (5: main resets
    /// backup-overdue); "FAILED ... rc=N" -> backup-pull-failed (3). Only from host_name (when set).
    fn vh_backup_pull(&self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !self.cfg.host_name.is_empty() && host != self.cfg.host_name {
            return;
        }
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).unwrap_or("").to_string();
        let (user, ip) = (f("user"), f("from"));
        match msg.split_whitespace().next().unwrap_or("") {
            "OK" => push(5, "backup-pull", &ip, format!("backup pull by {} from {ip} completed (rrsync exit 0)", sanitize(&user))),
            "FAILED" => push(3, "backup-pull-failed", &ip, format!("a backup pull by {} from {ip} failed (rrsync exit {}): the puller retries; see its own alert",
                sanitize(&user), sanitize(&f("rc")))),
            _ => {}
        }
    }

    /// vh-fix (0.7.0): a production fix set's rollback timer fired (`ROLLBACK <path> restored
    /// from <backup> (no --confirm)`, ~/cluster_docs/fixes/2026-12-04-*): the change was undone
    /// because nobody confirmed it -> fix-rollback (3). Only from host_name.
    fn vh_fix(&self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !self.is_from_host(host) {
            return;
        }
        let mut w = msg.split_whitespace();
        if w.next() == Some("ROLLBACK") {
            let path = sanitize(w.next().unwrap_or("?"));
            push(3, "fix-rollback", &path, format!("a fix set's rollback timer put {path} back (no --confirm in time): its change is undone"));
        }
    }

    /// vh-wg (SR-08, 0.7.0; vh-wgcheck on the host every minute), only from host_name:
    /// UNEXPECTED (a peer the config doesn't have) -> wg-peer-unexpected (2); CHANGED (a
    /// configured peer's allowed IPs differ) -> wg-peer-changed (2); MISSING -> wg-peer-missing
    /// (3); OK -> 5.
    fn vh_wg(&mut self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !self.is_from_host(host) {
            return;
        }
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).unwrap_or("").to_string();
        let text = sanitize(msg);
        match msg.split_whitespace().next().unwrap_or("") {
            "UNEXPECTED" => push(2, "wg-peer-unexpected", &f("peer"), format!("a WireGuard peer that isn't in the config is on {host}: {text}: someone with root added a way in")),
            "CHANGED" => push(2, "wg-peer-changed", &f("peer"), format!("a WireGuard peer's allowed IPs on {host} differ from the config: {text}")),
            "MISSING" => push(3, "wg-peer-missing", &f("peer"), format!("a configured WireGuard peer is missing on {host}: {text}")),
            "OK" => push(5, "wg-ok", "", text),
            _ => {}
        }
    }

    /// vh-aide (14-integrity), only from host_name: CHANGED -> aide-diff (2); BASELINE with
    /// accepted>0 from a phase -> aide-accepted (4); FAILED -> aide-failed (3); ACCEPTED, OK
    /// -> aide-ok (5). Any line resets aide-overdue.
    fn vh_aide(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !self.is_from_host(host) {
            return;
        }
        self.last_aide = Some(now);
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).unwrap_or("").to_string();
        let text = sanitize(msg);
        match msg.split_whitespace().next().unwrap_or("") {
            "CHANGED" => push(2, "aide-diff", &format!("{}:{}", f("where"), f("path")),
                format!("AIDE: a file changed that no package update explains, on {}: {text}", f("where"))),
            "BASELINE" if f("accepted").parse::<u64>().unwrap_or(0) > 0 =>
                push(4, "aide-accepted", &f("reason"), format!("AIDE re-baselined after a change on purpose: {text}")),
            "FAILED" => push(3, "aide-failed", &f("stage"), format!("the AIDE run on {host} failed: {text}")),
            "ACCEPTED" | "OK" | "BASELINE" => push(5, "aide-ok", &f("where"), text),
            _ => {}
        }
    }

    fn vh_disk(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let from_host = !self.cfg.host_name.is_empty() && host == self.cfg.host_name;
        if from_host {
            self.last_disk = Some(now);
        }
        let word = msg.split_whitespace().next().unwrap_or("");
        let f = |k: &str| msg.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}=") as &str)).filter(|v| !v.is_empty());
        let (Some(run), Some(target)) = (f("run"), f("target")) else { return };
        let metric = f("metric").unwrap_or("");
        let rule = match metric {
            "bytes" => "disk-space",
            "inodes" => "disk-inodes",
            "projected" => "disk-projected",
            "steady_state" => "disk-steady-state",
            "container_bytes" => "disk-container",
            _ => "",
        };
        let text = sanitize(msg);
        match word {
            "MEAS" | "OK" => {
                if from_host {
                    self.disk_meas.insert((run.to_string(), target.to_string()), now);
                }
            }
            "WARN" | "CRIT" if !rule.is_empty() => {
                let level = if word == "CRIT" { 2 } else { 3 };
                push(level, rule, target, format!("disk on {host}, {target}: {text}"));
            }
            "CLEAR" => {
                let fresh = self.disk_meas.get(&(run.to_string(), target.to_string())).is_some_and(|&t| t + 60 >= now);
                let why = if !from_host {
                    Some(format!("not from the host ({})", if self.cfg.host_name.is_empty() { "host_name unset" } else { &self.cfg.host_name }))
                } else if rule.is_empty() || !DISK_RULES.contains(&rule) {
                    Some(format!("metric {metric:?} is no disk rule"))
                } else if !fresh {
                    Some(format!("no MEAS for run {run} target {target} in the last 60 s"))
                } else {
                    None
                };
                match why {
                    Some(w) => eprintln!("defcon: ignored forged CLEAR from {}: {w}: {text}", sanitize(host)),
                    None => self.clears.push((rule, target.to_string(), text)),
                }
            }
            _ => {}
        }
    }

    fn expected(&self, host: &str, name: &str) -> Option<&ExpectedAccount> {
        self.cfg.expected_accounts.iter().find(|e| e.host == host && e.name == name)
    }

    /// useradd "new user: name=X, UID=N, GID=N, home=H, shell=S, from=F" (shadow 4.17).
    /// Keyed per host and account: a second new account is its own incident, not folded into
    /// (and hidden by) an earlier one that is still open.
    fn useradd(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if !msg.contains("new user") {
            return;
        }
        let name = shadow_kv(msg, "name").unwrap_or("?");
        let key = format!("{host}:{name}");
        let text = sanitize(msg);
        let Some(e) = self.expected(host, name).cloned() else {
            let elsewhere: Vec<&str> = self.cfg.expected_accounts.iter().filter(|e| e.name == name).map(|e| e.host.as_str()).collect();
            let note = if elsewhere.is_empty() { String::new() } else { format!(" (expected only on {}, not {host})", elsewhere.join(", ")) };
            push(2, "user-added", &key, format!("new account created on {host}{note}: {text}"));
            return;
        };
        let (uid, home, shell) = (shadow_kv(msg, "UID").and_then(|u| u.parse::<u32>().ok()), shadow_kv(msg, "home"), shadow_kv(msg, "shell"));
        let (Some(uid), Some(home), Some(shell)) = (uid, home, shell) else {
            push(2, "user-added", &key, format!("new account created on {host} (UID, home or shell missing or unreadable: not checked against expected_accounts): {text}"));
            return;
        };
        let mut bad = Vec::new();
        if uid < e.uid_min || uid > e.uid_max {
            bad.push(format!("UID={uid}, expected {}..{}", e.uid_min, e.uid_max));
        }
        if home != e.home {
            bad.push(format!("home={home}, expected {}", e.home));
        }
        if shell != e.shell {
            bad.push(format!("shell={shell}, expected {}", e.shell));
        }
        if !bad.is_empty() {
            push(2, "user-added", &key, format!("new account created on {host} (attribute mismatch: {}): {text}", bad.join("; ")));
            return;
        }
        let k = (host.to_string(), name.to_string());
        let repeat = self.acct_seen.get(&k).is_some_and(|&t| t + self.cfg.suppress_hours * 3600 > now);
        self.acct_seen.insert(k, now);
        if repeat {
            push(3, "user-added-expected", &key, format!("expected account {name} re-created on {host} within suppress_hours (UID={uid}, home={home}, shell={shell})"));
        } else {
            push(4, "user-added-expected", &key, format!("expected account created on {host}: {name} (UID={uid}, home={home}, shell={shell})"));
        }
    }

    /// sudo (0.6.0, docs/security-review.md §2a): "U : [N incorrect password attempts ;]
    /// [user NOT in sudoers ;] PWD=… ; USER=T ; COMMAND=C". A wrong password: sudo-fail 3.
    /// A refusal (not in sudoers, command not allowed): sudo-denied 2. A sudo that ran and
    /// doesn't match [[expected_sudo]] (root never counts): sudo-unexpected 2.
    fn sudo(&self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let text = sanitize(msg);
        let Some((user, rest)) = msg.split_once(" : ") else { return };
        let user = user.trim();
        let key = format!("{host}:{user}");
        if rest.contains("incorrect password attempt") {
            push(3, "sudo-fail", &key, format!("sudo password failure on {host}: {text}"));
            return;
        }
        if rest.contains("user NOT in sudoers") || rest.contains("command not allowed") || rest.contains("NOT allowed") {
            push(2, "sudo-denied", &key, format!("{user} tried sudo on {host} without the right to: {text}"));
            return;
        }
        let Some(cmd) = rest.split(" ; ").find_map(|f| f.trim().strip_prefix("COMMAND=")) else { return };
        if user == "root" {
            return;
        }
        let path = cmd.split_whitespace().next().unwrap_or("");
        let ok = self.cfg.expected_sudo.iter().any(|e| {
            e.host == host && e.user == user && (e.commands.is_empty() || e.commands.iter().any(|c| c == path))
        });
        if !ok {
            push(2, "sudo-unexpected", &key, format!("unexpected sudo on {host} by {user}: {text}"));
        }
    }

    /// vh-view (0.6.0, SR-01): "refused for U from IP: CMD (see …)". From a trusted address, a
    /// request in the viewers' grammar (viewer_request: one this host doesn't have): DEFCON 4.
    /// Anything else, or any untrusted source: DEFCON 2.
    fn vh_view(&self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let Some(rest) = msg.strip_prefix("refused for ") else { return };
        let Some((who, cmd)) = rest.split_once(": ") else { return };
        let cmd = cmd.rsplit_once(" (see docs/").map(|(c, _)| c).unwrap_or(cmd).trim();
        let ip = who.split(" from ").nth(1).unwrap_or("").trim();
        let user = who.split(" from ").next().unwrap_or("?");
        // 0.7.1 (SR-01): an allowlist, not a list of shell tools: only a request in the
        // viewers' own grammar is a mismatch; everything else (a shell, incus, systemctl, an
        // empty request, odd characters, a viewer with a flag it doesn't take) is probing
        let probing = !viewer_request(cmd);
        let trusted = self.trusted.contains(ip);
        let key = format!("{host}:{user}");
        let text = sanitize(msg);
        if probing || !trusted {
            push(2, "vh-view-refused", &key, format!("the viewer account on {host} was asked for something it refuses ({}): a stolen viewer key being tried? {text}",
                if trusted { "probing" } else { "untrusted source" }));
        } else {
            push(4, "vh-view-refused", &key, format!("viewer request refused on {host} (a client/version mismatch?): {text}"));
        }
    }

    /// su (0.6.0): "pam_unix(su[-l]:session): session opened for user U(uid=N) by B(uid=M)".
    /// Nothing in vanityhost uses su: to root DEFCON 2, to anyone else 3 (su-session).
    /// "FAILED SU (to U) B on T": DEFCON 3.
    fn su(host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let text = sanitize(msg);
        // 0.7.1 (SR-06): `su -` / `su -l` is PAM service su-l (util-linux)
        let opened = msg.strip_prefix("pam_unix(su:session): session opened for user ")
            .or_else(|| msg.strip_prefix("pam_unix(su-l:session): session opened for user "));
        if let Some(rest) = opened {
            let target = rest.split('(').next().unwrap_or("?");
            let root = target == "root" || rest.starts_with(&format!("{target}(uid=0)"));
            let key = format!("{host}:{target}");
            push(if root { 2 } else { 3 }, "su-session", &key, format!("su session on {host}: {text}"));
        } else if msg.starts_with("FAILED SU") || msg.starts_with("FAILED su") {
            push(3, "su-session", &format!("{host}:failed"), format!("failed su on {host}: {text}"));
        }
    }

    /// passwd / chpasswd (0.6.0): "password for 'U' changed by 'B'", "pam_unix(…:chauthtok):
    /// password changed for U". Every account vanityhost knows is key-only and locked: root or
    /// an expected account DEFCON 2, any other 3 (password-changed).
    fn password(&self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let user = if let Some(r) = msg.strip_prefix("password for '") {
            r.split('\'').next()
        } else {
            msg.split_once("password changed for ").map(|(_, u)| u.split_whitespace().next().unwrap_or("?"))
        };
        let Some(user) = user else { return };
        let key = format!("{host}:{user}");
        let text = sanitize(msg);
        if user == "root" || self.expected(host, user).is_some() {
            push(2, "password-changed", &key, format!("password set for {user} on {host} (root or a key-only account vanityhost made): {text}"));
        } else {
            push(3, "password-changed", &key, format!("password changed for {user} on {host}: {text}"));
        }
    }

    /// gpasswd, groupadd, groupmod, groupdel (0.6.0): group-modified. A membership in a
    /// privileged group (not in expected_groups), a privileged group renamed or deleted, its
    /// members, administrators or password set (gpasswd -M/-A/plain, 0.7.1), or a group given a
    /// privileged GID (privileged_gids, 0.7.1; 0 only before): DEFCON 2; everything else 4.
    fn group(&self, prog: &str, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let text = sanitize(msg);
        let privileged = |g: &str| self.cfg.privileged_groups.iter().any(|p| p == g);
        let pgid = |n: &str| n.trim().parse::<u32>().is_ok_and(|g| self.cfg.privileged_gids.contains(&g));
        let expected = |u: &str, g: &str| self.cfg.expected_groups.iter().any(|e| e.host == host && e.name == u && e.group == g);
        let (group, level): (String, u8) = match prog {
            "gpasswd" => {
                // shadow 4.17: "user U added by B to group G", "user U removed by B from group G",
                // "members of group G set by B to U1,U2", "administrators of group G set by B to
                // U", "password of group G changed by B", "password of group G removed by B"
                let after = |p: &str| msg.strip_prefix(p).and_then(|r| r.split(' ').next()).map(str::to_string);
                if msg.starts_with("user ") && msg.contains(" added by ") {
                    let g = msg.rsplit(" group ").next().unwrap_or("?").trim().to_string();
                    let u = after("user ").unwrap_or_default();
                    let l = if privileged(&g) && !expected(&u, &g) { 2 } else { 4 };
                    (g, l)
                } else if msg.starts_with("user ") && msg.contains(" removed by ") {
                    (msg.rsplit(" group ").next().unwrap_or("?").trim().to_string(), 4)
                } else if let Some(g) = after("members of group ") {
                    let list = msg.rsplit_once(" to ").map(|(_, l)| l).unwrap_or("");
                    let odd = list.split(',').map(str::trim).filter(|u| !u.is_empty()).any(|u| !expected(u, &g));
                    let l = if privileged(&g) && odd { 2 } else { 4 };
                    (g, l)
                } else if let Some(g) = after("administrators of group ").or_else(|| after("password of group ")) {
                    let l = if privileged(&g) && !msg.contains(" removed by ") { 2 } else { 4 };
                    (g, l)
                } else {
                    // any other gpasswd line: recorded, never silent
                    ("?".to_string(), 4)
                }
            }
            "groupadd" => {
                // three lines per group; score the last ("new group: name=G, GID=N")
                let Some(r) = msg.strip_prefix("new group: name=") else { return };
                let g = r.split(',').next().unwrap_or("?").to_string();
                let gid = r.split("GID=").nth(1).unwrap_or("");
                (g, if pgid(gid) { 2 } else { 4 })
            }
            "groupmod" => {
                // "group changed in /etc/group (group G/N, new name: H)" or "(group G/N, new gid:
                // M)": score /etc/group only
                let Some(r) = msg.strip_prefix("group changed in /etc/group (group ") else { return };
                let g = r.split(['/', ',', ')']).next().unwrap_or("?").to_string();
                let new = r.split("new name: ").nth(1).map(|x| x.trim_end_matches(')').to_string()).unwrap_or_default();
                let gid = r.split("new gid: ").nth(1).map(|x| x.trim_end_matches(')')).unwrap_or("");
                let l = if privileged(&g) || (!new.is_empty() && privileged(&new)) || pgid(gid) { 2 } else { 4 };
                (g, l)
            }
            "groupdel" => {
                // "group 'G' removed" (the last of three lines)
                let Some(r) = msg.strip_prefix("group '") else { return };
                let Some(g) = r.strip_suffix("' removed") else { return };
                (g.to_string(), if privileged(g) { 2 } else { 4 })
            }
            _ => return,
        };
        push(level, "group-modified", &format!("{host}:{group}"), format!("{prog} on {host}: {text}"));
    }

    /// A shell change (usermod -s, chsh -s), 0.7.1: an expected account to anything but its
    /// entry's shell, or any other account to anything but a non-login shell (exact paths,
    /// NOLOGIN_SHELLS): DEFCON 2 user-modified; else 4.
    fn shell_change(&self, host: &str, name: &str, new: &str, text: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let key = format!("{host}:{name}");
        let ok = match self.expected(host, name) {
            Some(e) => new == e.shell,
            None => NOLOGIN_SHELLS.contains(&new),
        };
        if ok {
            push(4, "user-modified", &key, format!("account {name} on {host}: shell set to {new}"));
        } else {
            push(2, "user-modified", &key, format!("account {name} on {host}: shell changed to {new} (a login shell, or not its expected one): {text}"));
        }
    }

    /// chsh (0.7.1, SR-07): "changed user 'X' shell to 'S'".
    fn chsh(&self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let q: Vec<&str> = msg.split('\'').collect();
        if msg.starts_with("changed user '") && q.len() >= 4 && q[2].contains(" shell to ") {
            self.shell_change(host, q[1], q[3], &sanitize(msg), push);
        } else {
            push(4, "user-modified", &format!("{host}:chsh"), format!("chsh on {host}: {}", sanitize(msg)));
        }
    }

    /// usermod (shadow 4.17): "change user 'X' shell|home|UID from 'A' to 'B'", "change user
    /// name 'A' to 'B'", "add 'X' to [shadow ]group 'G'". An expected account changed to a
    /// value its entry doesn't have, a rename of one, or any account added to a privileged
    /// group not in expected_groups: DEFCON 2 user-modified. A change matching the entry
    /// (08-defcon moving spool's home) or an expected membership: DEFCON 4.
    fn usermod(&mut self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let q: Vec<&str> = msg.split('\'').collect(); // text 'a' text 'b' ... -> odd indexes are the quoted values
        let text = sanitize(msg);
        if msg.starts_with("change user name ") {
            if q.len() >= 4 {
                let (old, new) = (q[1], q[3]);
                if self.expected(host, old).is_some() || self.expected(host, new).is_some() {
                    push(2, "user-modified", &format!("{host}:{old}"), format!("account renamed on {host} ({old} -> {new}, an expected account): {text}"));
                } else {
                    push(4, "user-modified", &format!("{host}:{old}"), format!("account renamed on {host} ({old} -> {new})"));
                }
            }
            return;
        }
        // "change user 'X' password" (usermod -p): 09/11 lock their accounts this way at
        // creation ('*'), and the line can't tell a lock from a password: DEFCON 3
        if msg.starts_with("change user ") && q.len() == 3 && q[2].trim() == "password" {
            let name = q[1];
            push(3, "password-changed", &format!("{host}:{name}"), format!("password field changed for {name} on {host} (usermod -p: a lock at install, else a password): {text}"));
            return;
        }
        // 0.7.1 (SR-06/07): usermod -L / -U. Unlocking a key-only account vanityhost made (or
        // root) opens it to a password: DEFCON 2; any other 3. A lock: 4
        if let Some(r) = msg.strip_prefix("unlock user '") {
            let name = r.split('\'').next().unwrap_or("?");
            let l = if name == "root" || self.expected(host, name).is_some() { 2 } else { 3 };
            push(l, "user-modified", &format!("{host}:{name}"), format!("account {name} unlocked on {host} (usermod -U): {text}"));
            return;
        }
        if let Some(r) = msg.strip_prefix("lock user '") {
            let name = r.split('\'').next().unwrap_or("?");
            push(4, "user-modified", &format!("{host}:{name}"), format!("account {name} locked on {host}"));
            return;
        }
        if msg.starts_with("change user ") && q.len() >= 6 {
            let name = q[1];
            let field = q[2].trim().trim_end_matches(" from").trim();
            let new = q[5];
            let key = format!("{host}:{name}");
            if field == "shell" {
                self.shell_change(host, name, new, &text, push);
                return;
            }
            // 0.7.1: the primary group onto a privileged GID (usermod -g 0|sudo|adm|shadow…),
            // any account: DEFCON 2
            if field == "GID" {
                let p = new.parse::<u32>().is_ok_and(|g| self.cfg.privileged_gids.contains(&g));
                push(if p { 2 } else { 4 }, "user-modified", &key, format!("account {name} on {host}: primary GID changed to {new}{}", if p { format!(" (a privileged group): {text}") } else { String::new() }));
                return;
            }
            let Some(e) = self.expected(host, name).cloned() else {
                // 0.6.0 (SR-07): any other account. A home under /root (or an expected
                // account's home, 0.7.1) or UID 0 turns a service account into a way in:
                // DEFCON 2; the rest DEFCON 4 (fields not listed: recorded, never silent)
                let risky = match field {
                    "home" => new == "/root" || new.starts_with("/root/")
                        || self.cfg.expected_accounts.iter().any(|a| a.host == host && a.name != name && a.home == new),
                    "UID" => new == "0",
                    _ => false,
                };
                if risky {
                    push(2, "user-modified", &key, format!("account {name} on {host}: {field} changed to {new}: {text}"));
                } else {
                    push(4, "user-modified", &key, format!("account {name} on {host}: {field} changed to {new}"));
                }
                return;
            };
            let ok = match field {
                "home" => new == e.home,
                "UID" => new.parse::<u32>().is_ok_and(|u| u >= e.uid_min && u <= e.uid_max),
                _ => true, // expiry, inactivity, comment: recorded at 4
            };
            if ok {
                push(4, "user-modified", &key, format!("expected account {name} on {host}: {field} set to {new}"));
            } else {
                push(2, "user-modified", &key, format!("expected account {name} on {host}: {field} changed to {new}, not its expected value: {text}"));
            }
            return;
        }
        // each membership is logged twice ("to group", then "to shadow group"): count the first
        if msg.starts_with("add '") && q.len() >= 4 && msg.contains("' to group '") {
            let (name, group) = (q[1], q[3]);
            if !self.cfg.privileged_groups.iter().any(|g| g == group) {
                return;
            }
            let key = format!("{host}:{name}");
            if self.cfg.expected_groups.iter().any(|g| g.host == host && g.name == name && g.group == group) {
                push(4, "user-modified", &key, format!("{name} added to {group} on {host}, as expected"));
            } else {
                push(2, "user-modified", &key, format!("{name} added to the privileged group {group} on {host}: {text}"));
            }
        }
    }

    /// userdel (shadow 4.17) "delete user 'X'": an expected account is DEFCON 2 (vanityhost
    /// never deletes its own), any other DEFCON 3.
    fn userdel(&mut self, host: &str, msg: &str, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let Some(rest) = msg.strip_prefix("delete user '") else { return };
        let name = rest.split('\'').next().unwrap_or("?");
        let key = format!("{host}:{name}");
        if self.expected(host, name).is_some() {
            push(2, "user-deleted", &key, format!("expected account {name} deleted on {host}: vanityhost never deletes its own accounts: {}", sanitize(msg)));
        } else {
            push(3, "user-deleted", &key, format!("account {name} deleted on {host}: {}", sanitize(msg)));
        }
    }

    pub fn process(&mut self, raw: &str, now: u64, out: &mut Vec<Ev>) {
        let Some(l) = split(raw) else { return };
        if own(&l, &self.cfg.self_name) {
            return;
        }
        // 0.8.1: a trusted program name from a sender it isn't bound to (a container logging
        // as named, opencanary, kernel, vh-updates, ...) raises nothing under that program's
        // rules; the ignore list doesn't apply (logmon names every line by its sender's
        // address). 0.8.2: it is log-forgery (DEFCON 2), like honey's quarantined lines
        if let Some(allowed) = self.bound(l.prog) {
            if !allowed.iter().any(|a| a == l.host) {
                out.push(Ev { level: 2, rule: "log-forgery", key: format!("{}:{}", l.host, l.prog), host: l.host.to_string(),
                    text: format!("{} logged as '{}', but {} may log as '{}': a forged log line, the sender is compromised or probing (sample: {})",
                                  l.host, l.prog, if allowed.is_empty() { "nothing here".to_string() } else { format!("only {}", allowed.join(", ")) },
                                  l.prog, sanitize(&l.msg.chars().take(160).collect::<String>())) });
                return;
            }
        }
        let host = l.host.to_string();
        let mut ev = |level: u8, rule: &'static str, key: &str, text: String| {
            out.push(Ev { level, rule, key: key.to_string(), host: host.clone(), text });
        };
        let mut evs = Vec::new();
        {
            let mut push = |level, rule, key: &str, text| evs.push((level, rule, key.to_string(), text));
            match l.prog {
                "kernel" => self.kernel(l.host, l.msg, now, &mut push),
                // OpenSSH 10 (Debian 13) logs sessions and authentication as sshd-session (and
                // sshd-auth), only the listener as sshd: every name is the same sshd here
                "sshd" | "sshd-session" | "sshd-auth" => self.sshd(l.host, l.msg, now, &mut push),
                "sudo" => self.sudo(l.host, l.msg, &mut push),
                "su" => Self::su(l.host, l.msg, &mut push),
                "vh-view" => self.vh_view(l.host, l.msg, &mut push),
                "passwd" | "chpasswd" => self.password(l.host, l.msg, &mut push),
                "gpasswd" | "groupadd" | "groupmod" | "groupdel" => self.group(l.prog, l.host, l.msg, &mut push),
                "useradd" | "adduser" => self.useradd(l.host, l.msg, now, &mut push),
                "usermod" => self.usermod(l.host, l.msg, &mut push),
                "chsh" => self.chsh(l.host, l.msg, &mut push),
                "vh-disk" => self.vh_disk(l.host, l.msg, now, &mut push),
                "vh-updates" => self.vh_updates(l.host, l.msg, now, &mut push),
                "audispd" => self.audit(l.host, l.msg, now, &mut push),
                "vh-phase" => self.vh_phase(l.host, l.msg, &mut push),
                "vh-aide" => self.vh_aide(l.host, l.msg, now, &mut push),
                "vh-incus" => self.vh_incus(l.host, l.msg, now),
                "vh-wg" => self.vh_wg(l.host, l.msg, &mut push),
                "vh-backup-pull" => self.vh_backup_pull(l.host, l.msg, &mut push),
                "vh-fix" => self.vh_fix(l.host, l.msg, &mut push),
                "systemd" => self.systemd(l.host, l.ts, l.msg, now),
                "userdel" | "deluser" => self.userdel(l.host, l.msg, &mut push),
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
                "ircbot" => self.ircbot(l.host, l.msg, now, &mut push),
                "ircbot-fetch" => self.ircbot_fetch(l.host, l.msg, now, &mut push),
                // 0.8.7: roles/tarpit (bound to tarpit via SERVICE_PROGRAMS / [program_sources])
                "tarssh" => push(5, "tarpit-activity", l.host, sanitize(l.msg)),
                "heartbeat" => {} // liveness: main tracks it (host-silence)
                // 0.8.2: logmon's quarantine (10-receive.conf): a line from the honeypot under
                // any program but opencanary, "[program] message". A container forging a log line
                "honey-untrusted" => {
                    let claimed = l.msg.strip_prefix('[').and_then(|r| r.split_once(']')).map(|(p, _)| p).unwrap_or("?");
                    push(2, "log-forgery", &format!("{}:{}", l.host, sanitize(claimed)),
                         format!("{} sent a line as '{}' and logmon quarantined it (untrusted.log): the honeypot is forging log lines (sample: {})",
                                 l.host, sanitize(claimed), sanitize(&l.msg.chars().take(160).collect::<String>())));
                }
                p => {
                    // 0.6.0 (SR-15): the rename guard. A daemon renamed by an upgrade (sshd ->
                    // sshd-session) or a new service logging is seen, not silently dropped
                    let scoped = format!("{}:{p}", l.host);
                    if !self.cfg.ignore_programs.iter().any(|x| x == p || *x == scoped) {
                        push(3, "unknown-log-program", &format!("{}:{p}", l.host),
                             format!("unrecognised program '{p}' logging from {} (sample: {}): a daemon renamed after an upgrade, or a new service? Handle it in defcon or add it to [defcon].ignore_programs",
                                     l.host, sanitize(&l.msg.chars().take(160).collect::<String>())));
                    }
                }
            }
        }
        for (level, rule, key, text) in evs {
            ev(level, rule, &key, text);
        }
    }

    /// The senders allowed to log as PROG (0.8.1): `[program_sources]` (rendered: opencanary ->
    /// honey + canary, named -> ns, caddy-access -> www, znc -> znc, the host's programs ->
    /// "@host"), else HOST_PROGRAMS -> host_name, SERVICE_PROGRAMS -> their default names. "@host" means host_name. None: not bound (every sender
    /// is the subject of its own line, e.g. sshd, sudo, systemd), or nothing to bind it to.
    pub fn bound(&self, prog: &str) -> Option<Vec<String>> {
        let names: Vec<String> = match self.cfg.program_sources.get(prog) {
            // listed with no sender: no container runs it here (the role is off), nobody may
            Some(v) if v.is_empty() => return Some(Vec::new()),
            Some(v) => v.clone(),
            None if HOST_PROGRAMS.contains(&prog) => vec!["@host".into()],
            None if SERVICE_PROGRAMS.iter().any(|(p, _)| *p == prog) =>
                SERVICE_PROGRAMS.iter().find(|(p, _)| *p == prog).map(|(_, h)| h.iter().map(|x| x.to_string()).collect()).unwrap_or_default(),
            None => return None,
        };
        let r: Vec<String> = names.into_iter()
            .filter_map(|n| if n == "@host" { (!self.cfg.host_name.is_empty()).then(|| self.cfg.host_name.clone()) } else { Some(n) })
            .collect();
        (!r.is_empty()).then_some(r)
    }

    /// ircbot primary container (docs/design/ircbot.md): its sender is bound by
    /// `[program_sources]` (0.8.3; the manifest's logging.programs containers): a forged line is
    /// log-forgery before it gets here.
    fn ircbot(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let word = msg.split_whitespace().next().unwrap_or("");
        match word {
            "ZNC-DISCONNECT" | "ZNC-CONNECT-FAIL" => {
                if self.crosses("ircbot-reconnect-storm", host, now, 600, 5) {
                    push(3, "ircbot-reconnect-storm", host, format!("ircbot reconnect storm on {host}: {}", sanitize(msg)));
                }
            }
            "OP-DENIED" => {
                let nick = kv(msg, "nick").unwrap_or("-");
                push(3, "ircbot-op-denied", nick, format!("ircbot operator command denied on {host}: {}", sanitize(msg)));
            }
            "STATS" => push(5, "ircbot-activity", host, sanitize(msg)),
            _ => {}
        }
    }

    /// ircbot-fetch container (docs/design/ircbot.md): bound like ircbot (0.8.3).
    fn ircbot_fetch(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        let word = msg.split_whitespace().next().unwrap_or("");
        match word {
            "FETCH-REFUSED" => {
                let reason = kv(msg, "reason").unwrap_or("unknown");
                push(4, "ircbot-fetch-refused", reason, format!("ircbot-fetch refused URL ({reason}): {}", sanitize(msg)));
                if self.crosses("ircbot-fetch-refused-burst", host, now, 600, 5) {
                    push(3, "ircbot-fetch-refused-burst", host, format!("ircbot-fetch burst of refused URLs (>=5 in 10m): {}", sanitize(msg)));
                }
            }
            "FETCH-OK" => push(5, "ircbot-activity", host, sanitize(msg)),
            _ => {}
        }
    }

    fn kernel(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        // 0.8.0: the firewall's lines (FWD-DROP, BOT-OUT, CANARY-OUT, HONEY-OUT, TELESCOPE, ...)
        // come only from the host's kernel. A container that logs as "kernel" would raise them
        // under any SRC it writes: ignored (logmon names the line by its sender's address)
        if !self.cfg.host_name.is_empty() && host != self.cfg.host_name {
            eprintln!("defcon: ignored forged kernel line from {}: {}", sanitize(host), sanitize(msg));
            return;
        }
        let src = kv(msg, "SRC").unwrap_or("").to_string();
        let dst = kv(msg, "DST").unwrap_or("");
        let spt = kv(msg, "SPT").unwrap_or("-");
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
        } else if msg.starts_with("BOT-OUT:") {
            // 0.8.0 (the ircbot design, Decision #4): a bot container sent a packet its egress
            // rules drop (a private or internal address, or anything but its allow list): its
            // URL fetcher bypassed or the bot compromised
            push(2, "bot-egress", &src, format!("bot container {src} tried to reach {dst} {proto}/{dpt}: dropped — possible SSRF bypass or a compromised bot"));
        } else if msg.starts_with("HONEY-OUT:") {
            let port: u16 = dpt.parse().unwrap_or(0);
            if !self.cfg.honey_out_ignore_ports.contains(&port) {
                push(2, "honeypot-egress", dst, format!("honeypot container tried to connect OUT to {dst} {proto}/{dpt} — possible honeypot compromise"));
            }
        } else if msg.starts_with("HONEY-IN:") {
            // 0.6.0 (SR-14): the honeypot sent the host itself something other than its DHCP
            // (a port scan of the host, DNS, SSH): DEFCON 2, link broadcast/multicast aside
            if is_unicast(dst, kv(msg, "MAC").unwrap_or("")) {
                push(2, "honeypot-to-host", &src, format!("the honeypot {src} sent the HOST {dst} {proto}/{dpt}: a compromised honeypot probing its way out — investigate now"));
            }
        } else if let Some(i) = msg.find(": segfault at ").or_else(|| msg.find(": general protection")).or_else(|| msg.find(" trap invalid opcode")) {
            // 0.7.0 (SR-08): a process crashed (the host's kernel log: host and containers share
            // the kernel). Once is a bug (3); 3 crashes of the same program in 10 min look like
            // an exploit being tuned (2)
            let head = msg[..i].trim_start_matches("traps: ");
            let comm = head.split('[').next().unwrap_or("?").to_string();
            push(3, "process-crashed", &comm, format!("{comm} crashed: {}", sanitize(msg)));
            if self.crosses("crash-burst", &comm, now, 600, 3) {
                push(2, "crash-burst", &comm, format!("{comm} crashed 3 times in 10 min: an exploit being tried? {}", sanitize(msg)));
            }
        } else if msg.starts_with("FWD-DROP:") {
            let unicast = is_unicast(dst, kv(msg, "MAC").unwrap_or(""));
            // 0.6.0 (SR-18): an IPv6 link-local source can only be on a local link, and only
            // the bridges' FWD-DROP rules log one: a container (the bridges have no IPv6)
            let v6_link_local = src.to_ascii_lowercase().starts_with("fe80:");
            // 0.7.1 (SR-34): any IPv6 source that came in on a container bridge or one of its
            // veth ports is a container too (root in a container can add a ULA/global address)
            let inn = kv(msg, "IN").unwrap_or("");
            let v6_bridge = src.contains(':') && (inn.starts_with("veth") || self.cfg.bridges.iter().any(|b| b == inn));
            let is_container = (self.containers.contains(&src) || v6_link_local || v6_bridge) && unicast;
            let is_internal = self.internal.contains(&src);
            if is_container || is_internal {
                // 0.8.6 (addendum 10): for TCP, page internal-blocked only on new connections
                // (SYN without ACK, SYN+ECN, malformed SYN+FIN/SYN+RST, or NULL-scan/missing
                // flags). Benign non-SYN late packets (ACK/FIN/PSH/RST, e.g. after an Incus
                // snapshot freeze) score DEFCON 5 `internal-stale`, escalating to DEFCON 3
                // `internal-stale-burst` on high volume (ACK/FIN stealth scan guard).
                // UDP, ICMP, and other non-TCP protocols stay unchanged (DEFCON 2 / 3).
                if proto == "TCP" && classify_tcp_flags(msg) == TcpClass::Stale {
                    let who = if is_container { "container" } else { "internal host" };
                    push(5, "internal-stale", &src, format!("{who} {src} stale non-SYN TCP packet to {dst} TCP/{dpt} (SPT={spt})"));
                    let thr = self.cfg.thresholds.internal_stale_per_ip_5m;
                    if thr > 0 && self.crosses("internal-stale-burst", &src, now, 300, thr) {
                        push(3, "internal-stale-burst", &src, format!("{who} {src} sent {thr}+ non-SYN TCP drops in 5 min (latest to {dst} TCP/{dpt}, SPT={spt}): ACK/FIN scan or stuck sessions?"));
                    }
                } else if is_container {
                    push(2, "internal-blocked", &src, format!("container {src} blocked going to {dst} {proto}/{dpt} (SPT={spt}): lateral movement? investigate now"));
                } else {
                    push(3, "internal-blocked", &src, format!("internal host {src} blocked going to {dst} {proto}/{dpt} (SPT={spt}, lateral movement?)"));
                }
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

    fn sshd(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        // the pull user's SSH session ended: recorded only. Since 0.7.0 (SR-11) a pull counts
        // (backup-pull, which resets backup-overdue) only on vh-backup-pull's OK line: rrsync's
        // own exit status, not a clean disconnect after a failed transfer
        let pu = &self.cfg.backup_pull_user;
        if !pu.is_empty() {
            if let Some(rest) = msg.strip_prefix("Disconnected from user ") {
                if rest.split(' ').next() == Some(pu.as_str()) {
                    let ip = first_ipv4(rest).unwrap_or("").to_string();
                    push(5, "backup-session", &ip, format!("backup pull session by {pu} from {ip} ended"));
                    return;
                }
            }
        }
        if let Some(c) = self.re_accept.captures(msg) {
            let (method, user, ip) = (&c[1], &c[2], &c[3]);
            if let Some((pip, port)) = ip_port(msg) {
                self.ssh_pending.remove(&(host.to_string(), pip, port));
            }
            if self.trusted.contains(ip) {
                push(5, "ssh-login", ip, format!("{user} logged in from {ip} ({method})"));
            } else {
                push(1, "ssh-login-untrusted", ip, format!("SUCCESSFUL SSH login as {} from UNTRUSTED {ip} ({method})", sanitize(user)));
            }
            return;
        }
        // 0.8.8: a trusted client offering a refused publickey before its accepted key on the same
        // (host, ip, port) connection is not a failed login. Hold trusted `Failed publickey` for
        // valid users until either `Accepted` cancels it, the connection closes/exhausts auth, or
        // 10 s elapse in due_ssh(). Untrusted IPs NEVER wait: they alert DEFCON 2 immediately.
        if msg.starts_with("Failed publickey ") && !msg.contains("invalid user") {
            let ip = first_ipv4(msg).unwrap_or("").to_string();
            if self.trusted.contains(&ip) {
                if let Some((pip, port)) = ip_port(msg) {
                    let key = (host.to_string(), pip, port);
                    if !self.ssh_pending.contains_key(&key) {
                        if self.ssh_pending.len() >= 1024 {
                            if let Some(oldest_k) = self.ssh_pending.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone()) {
                                if let Some((_, omsg)) = self.ssh_pending.remove(&oldest_k) {
                                    push(4, "ssh-fail-trusted", &oldest_k.1, format!("ssh auth failure from trusted {}: {}", oldest_k.1, sanitize(&omsg)));
                                }
                            }
                        }
                        self.ssh_pending.insert(key, (now, msg.to_string()));
                    }
                    return;
                }
            } else {
                push(2, "ssh-fail-untrusted", &ip, format!("ssh auth attempt from {ip} reached sshd (firewall should block this): {}", sanitize(msg)));
                return;
            }
        }
        let failed = msg.starts_with("Invalid user")
            || msg.starts_with("Failed ")
            || msg.contains("authenticating user")
            || msg.contains("maximum authentication attempts")
            || msg.contains("not allowed because");   // "User root from … not allowed because not listed in AllowUsers"
        if failed {
            let ip = first_ipv4(msg).unwrap_or("").to_string();
            if self.trusted.contains(&ip) {
                if let Some((pip, port)) = ip_port(msg) {
                    self.ssh_pending.remove(&(host.to_string(), pip, port));
                }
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
        } else if let Some(rest) = msg.strip_prefix("XFER-FAIL ") {
            push(3, "dns-xfer-fail", "", format!("zone transfer/NOTIFY failure: {}", sanitize(rest)));
        } else if msg.starts_with("UNREACHABLE") {
            push(4, "dns-secondary-unreachable", server, format!("{server} did not answer an SOA query for {zone}"));
        }
    }

    fn caddy(&mut self, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if msg.starts_with("CADDY-RATE-LIMIT ") {
            push(3, "web-log-throttled", "www", format!("web access-log rate-limiter active on www: {}", sanitize(msg)));
            return;
        }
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

    /// OpenCanary events. Host `canary_name` (0.8.2; "canary" before) is the internal canary (nothing legitimate talks to
    /// it: any hit is DEFCON 1); any other host is the public honeypot.
    fn canary(&mut self, host: &str, msg: &str, now: u64, push: &mut impl FnMut(u8, &'static str, &str, String)) {
        if host != self.cfg.canary_name && msg.starts_with("HONEY-RATE-LIMIT ") {
            push(3, "honey-log-throttled", host, format!("honeypot log rate-limiter active on {host}: {}", sanitize(msg)));
            return;
        }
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
        if host == self.cfg.canary_name {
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

/// Extract `(ipv4, port)` from Debian 13 OpenSSH lines such as:
///   `... from 10.20.0.2 port 44914 ...`
///   `Connection closed by authenticating user admin 10.20.0.2 port 44918 [preauth]`
fn ip_port(msg: &str) -> Option<(String, u16)> {
    let words: Vec<&str> = msg.split_whitespace().collect();
    for w in words.windows(3) {
        if w[1] == "port" {
            let ip = w[0].trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                if let Ok(port) = w[2].trim_end_matches(|c: char| !c.is_ascii_digit()).parse::<u16>() {
                    return Some((ip.to_string(), port));
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpClass {
    /// New connection attempt (SYN without ACK, incl. SYN+ECN), malformed SYN (SYN+FIN or
    /// SYN+RST even if ACK is set), or TCP NULL-scan / missing flags (fail closed).
    NewOrSuspicious,
    /// Benign non-SYN late packet (ACK/FIN/PSH/RST without SYN, or clean ACK+SYN).
    Stale,
}

/// Classify a Linux netfilter `PROTO=TCP` log line by its standalone uppercase TCP flag tokens.
fn classify_tcp_flags(msg: &str) -> TcpClass {
    let Some(after_proto) = msg.split("PROTO=TCP").nth(1) else {
        return TcpClass::NewOrSuspicious;
    };
    let (mut syn, mut ack, mut fin, mut rst, mut psh, mut urg) =
        (false, false, false, false, false, false);
    for tok in after_proto.split_whitespace() {
        match tok {
            "SYN" => syn = true,
            "ACK" => ack = true,
            "FIN" => fin = true,
            "RST" => rst = true,
            "PSH" => psh = true,
            "URG" => urg = true,
            _ => {}
        }
    }
    // Fail closed on TCP NULL scans or truncated/flagless kernel lines.
    if !(syn || ack || fin || rst || psh || urg) {
        return TcpClass::NewOrSuspicious;
    }
    // Malformed SYN combinations (SYN+FIN, SYN+RST, even with ACK) stay DEFCON 2.
    if syn && (fin || rst) {
        return TcpClass::NewOrSuspicious;
    }
    // SYN without ACK (including SYN+ECN: CWR/ECE) is a new connection attempt -> DEFCON 2.
    if syn && !ack {
        return TcpClass::NewOrSuspicious;
    }
    TcpClass::Stale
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
            "2026-12-03T03:00:01+00:00 irc vh-backup-pull: OK user=vhbackup from=10.20.0.5 rc=0",
            "2026-12-03T03:05:01+00:00 irc vh-backup-pull: FAILED user=vhbackup from=10.20.0.5 rc=23",
        ]);
        assert_eq!((e[0].rule, e[0].level, e[0].key.as_str()), ("backup-export-failed", 2, "irc"));
        assert!(e[0].text.contains("incus exec www tar exited 2"));
        assert_eq!((e[1].rule, e[1].level), ("backup-export-ok", 5));
        // SR-11: the disconnect is a session (recorded), the pull is rrsync's exit status
        assert_eq!((e[2].rule, e[2].level, e[2].key.as_str()), ("backup-session", 5, "10.20.0.5"));
        assert_eq!((e[3].rule, e[3].level, e[3].key.as_str()), ("backup-pull", 5, "10.20.0.5"));
        assert_eq!((e[4].rule, e[4].level), ("backup-pull-failed", 3));
        assert_eq!(e.len(), 5, "another user's disconnect is not a pull: {e:?}");
        // no pull user configured: no pull events at all
        let e = run_cfg(cfg_lab(), &["2026-12-03T03:00:01+00:00 irc sshd: Disconnected from user vhbackup 10.20.0.5 port 40000"]);
        assert!(e.is_empty());
    }
    #[test]
    fn fix_rollback() {
        // verbatim (lab, 2026-12-04: the fix set's arm_rollback fired), and the same from a container
        let e = run_cfg(Config { host_name: "irc".into(), ..cfg_lab() }, &[
            "2026-12-04T17:02:11+00:00 irc vh-fix: ROLLBACK /tmp/rb restored from /tmp/rb.bak (no --confirm)",
            "2026-12-04T17:02:11+00:00 www vh-fix: ROLLBACK /etc/nftables.conf restored from /x (no --confirm)",
            "2026-12-04T17:02:12+00:00 irc vh-fix: something else",
        ]);
        assert_eq!(e.len(), 2, "the host's ROLLBACK line, and the forgery as one: {e:?}");
        assert_eq!((e[0].rule, e[0].level, e[0].key.as_str()), ("fix-rollback", 3, "/tmp/rb"));
        assert_eq!((e[1].rule, e[1].level, e[1].key.as_str()), ("log-forgery", 2, "www:vh-fix"));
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
        assert!(own(&split(l).unwrap(), "logmon"));
        assert!(!own(&split("2026-12-03T20:00:00+00:00 logmon heartbeat: alive").unwrap(), "logmon"));
        // 0.7.1 (SR-33): only logmon's own defcon; "defcon" from another host is input, and
        // there the rename guard reports it
        assert!(!own(&split("2026-12-03T20:00:00+00:00 www defcon: counted").unwrap(), "logmon"));
        let e = run(&["2026-12-03T20:00:00+00:00 www defcon: defcon: counted DEFCON 2 x"]);
        assert!(e.iter().any(|e| e.rule == "unknown-log-program" && e.host == "www"), "{e:?}");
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
            ("backup-session", 5, "10.20.0.5"),
            ("ssh-login-untrusted", 1, "203.0.113.55"),
        ]);
    }
    fn cfg_accounts() -> Config {
        let a = |h: &str, n: &str, lo, hi, home: &str, sh: &str| ExpectedAccount {
            host: h.into(), name: n.into(), uid_min: lo, uid_max: hi, home: home.into(), shell: sh.into(),
        };
        Config {
            expected_accounts: vec![
                a("irc", "viewer", 1000, 60000, "/home/viewer", "/bin/sh"),
                a("irc", "vhbackup", 100, 999, "/var/lib/vhbackup", "/bin/sh"),
                a("logmon", "spool", 100, 999, "/var/spool/logmon/defcon", "/bin/sh"),
                a("znc", "znc", 100, 999, "/var/lib/znc", "/usr/sbin/nologin"),
            ],
            expected_groups: vec![crate::config::ExpectedGroup { host: "irc".into(), name: "admin".into(), group: "sudo".into() }],
            ..cfg_lab()
        }
    }
    fn evs(cfg: &Config, lines: &[(u64, &str)]) -> Vec<(&'static str, u8, String)> {
        let mut r = Rules::new(cfg);
        let mut out = Vec::new();
        for (t, l) in lines {
            r.process(l, *t, &mut out);
        }
        out.into_iter().map(|e| (e.rule, e.level, e.key)).collect()
    }
    // verbatim Debian 13 (shadow 4.17) lines, as logmon writes them
    const ZNC_ADD: &str = "2026-12-01T22:03:26+00:00 znc useradd:  new user: name=znc, UID=989, GID=989, home=/var/lib/znc, shell=/usr/sbin/nologin, from=none";

    #[test]
    fn expected_accounts_useradd() {
        let c = cfg_accounts();
        let e = evs(&c, &[
            (1000, ZNC_ADD),
            (1000, "2026-12-01T22:03:26+00:00 znc useradd:  new group: name=znc, GID=989"),
            (1000, "2026-12-03T03:16:40+00:00 irc useradd:  new user: name=viewer, UID=1001, GID=1001, home=/home/viewer, shell=/bin/sh, from=/dev/pts/0"),
        ]);
        assert_eq!(e, vec![("user-added-expected", 4, "znc:znc".into()), ("user-added-expected", 4, "irc:viewer".into())]);
        // re-created within suppress_hours (6): DEFCON 3; after it: DEFCON 4 again
        let e = evs(&c, &[(1000, ZNC_ADD), (1000 + 3600, ZNC_ADD), (1000 + 3600 + 7 * 3600, ZNC_ADD)]);
        assert_eq!(e.iter().map(|x| x.1).collect::<Vec<_>>(), vec![4, 3, 4]);
        let two = |l: &str| evs(&c, &[(1000, l)]);
        // wrong host, wrong shell, UID, home; a truncated line; nothing configured
        assert_eq!(two("2026-12-03T03:16:40+00:00 www useradd:  new user: name=viewer, UID=1001, GID=1001, home=/home/viewer, shell=/bin/sh, from=none"),
                   vec![("user-added", 2, "www:viewer".into())]);
        for l in [
            "2026-12-01T22:03:26+00:00 znc useradd:  new user: name=znc, UID=989, GID=989, home=/var/lib/znc, shell=/bin/bash, from=none",
            "2026-12-01T22:03:26+00:00 znc useradd:  new user: name=znc, UID=1000, GID=989, home=/var/lib/znc, shell=/usr/sbin/nologin, from=none",
            "2026-12-01T22:03:26+00:00 znc useradd:  new user: name=znc, UID=989, GID=989, home=/root, shell=/usr/sbin/nologin, from=none",
            "2026-12-03T03:16:40+00:00 irc useradd:  new user: name=viewer, UID=0, GID=0, home=/home/viewer, shell=/bin/sh, from=none",
            "2026-12-03T03:16:40+00:00 irc useradd:  new user: name=viewer",
            "2026-12-03T03:16:40+00:00 irc useradd:  new user: name=evil, UID=1002, GID=1002, home=/home/evil, shell=/bin/bash, from=none",
        ] {
            assert_eq!(two(l).iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), vec![("user-added", 2)], "{l}");
        }
        assert_eq!(evs(&cfg_lab(), &[(1000, ZNC_ADD)]), vec![("user-added", 2, "znc:znc".into())], "no built-in expected accounts");
    }

    #[test]
    fn expected_accounts_usermod_userdel() {
        let c = cfg_accounts();
        let one = |l: &str| evs(&c, &[(1000, l)]);
        // tampering with an expected account, a privileged group: DEFCON 2
        for (l, key) in [
            ("2026-12-04T01:50:00+00:00 znc usermod:  change user 'znc' shell from '/usr/sbin/nologin' to '/bin/bash'", "znc:znc"),
            ("2026-12-04T01:50:00+00:00 znc usermod:  change user 'znc' home from '/var/lib/znc' to '/root'", "znc:znc"),
            ("2026-12-04T01:50:00+00:00 znc usermod:  change user 'znc' UID from '989' to '0'", "znc:znc"),
            ("2026-12-04T01:50:00+00:00 irc usermod:  change user name 'viewer' to 'vhy'", "irc:viewer"),
            ("2026-12-04T01:50:00+00:00 irc usermod:  add 'viewer' to group 'sudo'", "irc:viewer"),
            ("2026-12-04T01:50:00+00:00 www usermod:  add 'nobody' to group 'adm'", "www:nobody"),
            // 0.6.0 (SR-07): a login shell for any account
            ("2026-12-04T01:50:00+00:00 www usermod:  change user 'nobody' shell from '/usr/sbin/nologin' to '/bin/bash'", "www:nobody"),
        ] {
            assert_eq!(one(l), vec![("user-modified", 2, key.to_string())], "{l}");
        }
        // as expected: DEFCON 4; noise: nothing
        assert_eq!(one("2026-12-04T01:50:00+00:00 logmon usermod:  change user 'spool' home from '/var/spool/logmon' to '/var/spool/logmon/defcon'"),
                   vec![("user-modified", 4, "logmon:spool".into())]);
        assert_eq!(one("2026-12-04T01:50:00+00:00 irc usermod:  add 'admin' to group 'sudo'"), vec![("user-modified", 4, "irc:admin".into())]);
        for l in [
            "2026-12-04T01:50:00+00:00 irc usermod:  add 'viewer' to shadow group 'sudo'",
            "2026-12-04T01:50:00+00:00 www usermod:  add 'nobody' to group 'users'",
            "2026-12-04T01:50:00+00:00 www userdel:  delete 'vhy' from group 'adm'",
        ] {
            assert!(one(l).is_empty(), "{l}: {:?}", one(l));
        }
        // 0.6.0: usermod -p (09/11 lock new accounts with '*'; the line can't tell a lock from a password)
        assert_eq!(one("2026-12-03T03:16:40+00:00 irc usermod:  change user 'viewer' password"), vec![("password-changed", 3, "irc:viewer".into())]);
        assert_eq!(one("2026-12-03T03:16:40+00:00 www usermod:  change user 'caddy' password"), vec![("password-changed", 3, "www:caddy".into())]);
        assert_eq!(one("2026-12-04T01:50:00+00:00 irc userdel:  delete user 'viewer'"), vec![("user-deleted", 2, "irc:viewer".into())]);
        assert_eq!(one("2026-12-04T01:50:00+00:00 www userdel:  delete user 'vh-rt-123'"), vec![("user-deleted", 3, "www:vh-rt-123".into())]);
    }

    #[test]
    fn sr06_groups_passwords_su_sudo() {
        // verbatim Debian 13 lines from the lab (docs/security-review.md §1.1, §2a)
        let cfg = Config {
            expected_sudo: vec![
                crate::config::ExpectedSudo { host: "irc".into(), user: "admin".into(), commands: vec![] },
                crate::config::ExpectedSudo { host: "irc".into(), user: "viewer".into(), commands: vec!["/usr/local/bin/weblog".into()] },
            ],
            ..cfg_accounts()
        };
        let t = |s: &str| format!("2026-12-04T12:17:41+00:00 {s}");
        let lines: Vec<String> = [
            "www gpasswd:  user vcw added by root to group adm",                 // privileged: 2
            "www gpasswd:  user vcw added by root to group audio",               // 4
            "irc gpasswd:  user admin added by root to group sudo",              // expected: 4
            "irc gpasswd:  user vcu removed by root from group sudo",            // 4
            "www groupadd:  group added to /etc/group: name=vcg, GID=1001",       // not scored
            "www groupadd:  new group: name=vcg, GID=1001",                       // 4
            "www groupmod:  group changed in /etc/group (group vcg/1001, new name: sudo)", // to a privileged name: 2
            "www groupmod:  group changed in /etc/gshadow (group vcg, new name: sudo)",    // not scored
            "www groupdel:  group 'vch' removed from /etc/group",                 // not scored
            "www groupdel:  group 'vch' removed",                                 // 4
            "irc passwd:  password for 'vcu' changed by 'root'",                  // 3
            "irc chpasswd:  pam_unix(chpasswd:chauthtok): password changed for viewer", // expected: 2
            "irc chpasswd:  pam_unix(chpasswd:chauthtok): password changed for root",   // 2
            "irc su:  pam_unix(su:session): session opened for user vcu(uid=1002) by admin(uid=0)", // 3
            "irc su:  pam_unix(su:session): session opened for user root(uid=0) by vcu(uid=1002)",  // 2
            "irc su:  (to vcu) root on none",                                    // not scored
            "irc sudo:  vcu : user NOT in sudoers ; PWD=/x ; USER=root ; COMMAND=/usr/bin/true",   // denied 2
            "irc sudo:  vcu : 1 incorrect password attempt ; PWD=/x ; USER=root ; COMMAND=/usr/bin/true", // fail 3
            "irc sudo:  pam_unix(sudo:auth): authentication failure; logname=admin uid=1002 euid=0 tty= ruser=vcu rhost=  user=vcu", // not scored
            "irc sudo:    admin : PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/incus list", // expected
            "irc sudo:  viewer : PWD=/home/viewer ; USER=root ; COMMAND=/usr/local/bin/weblog -n 50", // expected
            "irc sudo:  viewer : PWD=/home/viewer ; USER=root ; COMMAND=/usr/bin/bash", // unexpected 2
            "irc sudo:  root : PWD=/ ; USER=nobody ; COMMAND=/usr/bin/env VC=x true",    // root: never
            "www sudo:  admin : PWD=/ ; USER=root ; COMMAND=/usr/bin/id",                // in a container: 2
            "irc sudo:  pam_unix(sudo:session): session opened for user root(uid=0) by admin(uid=1000)", // not scored
        ].iter().map(|x| t(x)).collect();
        let got = evs(&cfg, &lines.iter().map(|l| (1000, l.as_str())).collect::<Vec<_>>());
        let got: Vec<(&str, u8, &str)> = got.iter().map(|(r, l, k)| (*r, *l, k.as_str())).collect();
        assert_eq!(got, vec![
            ("group-modified", 2, "www:adm"), ("group-modified", 4, "www:audio"), ("group-modified", 4, "irc:sudo"),
            ("group-modified", 4, "irc:sudo"), ("group-modified", 4, "www:vcg"), ("group-modified", 2, "www:vcg"),
            ("group-modified", 4, "www:vch"),
            ("password-changed", 3, "irc:vcu"), ("password-changed", 2, "irc:viewer"), ("password-changed", 2, "irc:root"),
            ("su-session", 3, "irc:vcu"), ("su-session", 2, "irc:root"),
            ("sudo-denied", 2, "irc:vcu"), ("sudo-fail", 3, "irc:vcu"),
            ("sudo-unexpected", 2, "irc:viewer"), ("sudo-unexpected", 2, "www:admin"),
        ]);
    }

    #[test]
    fn v071_accounts_groups_su_verbatim() {
        // verbatim Debian 13 lines (shadow 4.17, util-linux), collected in the lab 2026-12-10
        // from real commands; host renamed to irc
        let cfg = cfg_accounts();
        let t = |m: &str| format!("2026-12-10T02:40:32+00:00 irc {m}");
        let cases: &[(&str, &str, u8)] = &[
            ("gpasswd:  members of group sudo set by root to evil,nobody", "group-modified", 2),   // gpasswd -M
            ("gpasswd:  members of group sudo set by root to admin", "group-modified", 4),         // expected member only
            ("gpasswd:  members of group users set by root to evil", "group-modified", 4),         // not privileged
            ("gpasswd:  administrators of group sudo set by root to evil", "group-modified", 2),   // gpasswd -A
            ("gpasswd:  password of group sudo changed by root", "group-modified", 2),             // gpasswd G
            ("gpasswd:  password of group sudo removed by root", "group-modified", 4),             // gpasswd -r
            ("usermod:  change user 'evil' GID from '1000' to '0'", "user-modified", 2),           // usermod -g 0
            ("usermod:  change user 'evil' GID from '0' to '27'", "user-modified", 2),             // usermod -g sudo
            ("usermod:  change user 'evil' GID from '27' to '1000'", "user-modified", 4),
            ("usermod:  unlock user 'viewer' password", "user-modified", 2),                       // usermod -U, expected account
            ("usermod:  unlock user 'evil' password", "user-modified", 3),
            ("usermod:  lock user 'evil' password", "user-modified", 4),
            ("usermod:  change user 'evil' expiration from 'never' to '2030-01-01'", "user-modified", 4), // recorded, not silent
            ("chsh:  changed user 'svc' shell to '/bin/bash'", "user-modified", 2),                // chsh, a login shell
            ("chsh:  changed user 'svc' shell to '/usr/sbin/nologin'", "user-modified", 4),
            ("chsh:  changed user 'znc' shell to '/bin/sh'", "user-modified", 2),                  // expected account, not its shell
            ("usermod:  change user 'svc' shell from '/bin/bash' to '/tmp/nologin'", "user-modified", 2), // exact paths only
            ("usermod:  change user 'svc' shell from '/bin/bash' to '/usr/bin/false'", "user-modified", 4),
            ("usermod:  change user 'svc' home from '/home/svc' to '/home/viewer'", "user-modified", 2), // an expected account's home
            ("groupadd:  new group: name=evil2, GID=27", "group-modified", 2),                     // groupadd -o -g 27
            ("groupadd:  new group: name=testg, GID=1002", "group-modified", 4),
            ("groupmod:  group changed in /etc/group (group evil2/27, new gid: 42)", "group-modified", 2), // onto shadow
            ("su:  pam_unix(su-l:session): session opened for user root(uid=0) by (uid=0)", "su-session", 2), // su -
            ("su:  pam_unix(su-l:session): session opened for user nobody(uid=65534) by (uid=0)", "su-session", 3),
            ("su:  pam_unix(su:session): session opened for user evil(uid=1000) by (uid=0)", "su-session", 3),
            ("su:  FAILED SU (to root) nobody on pts/2", "su-session", 3),
        ];
        for (line, rule, level) in cases {
            let got = evs(&cfg, &[(1000, t(line).as_str())]);
            assert_eq!(got.len(), 1, "{line}: {got:?}");
            assert_eq!((got[0].0, got[0].1), (*rule, *level), "{line}");
        }
        // lines that carry no decision stay quiet (groupmod's /etc/passwd twin, su's "(to X)")
        for line in ["groupmod:  group changed in /etc/passwd (group evil2/27, new gid: 42)", "su:  (to root) root on none"] {
            assert!(evs(&cfg, &[(1000, t(line).as_str())]).is_empty(), "{line}");
        }
    }

    #[test]
    fn v071_host_scoped_ignores_and_v6_bridges() {
        // SR-33: "CRON" ignored from every host. 0.8.2: honey's quarantined lines are log-forgery
        // (an old "honey:honey-untrusted" ignore entry no longer hides them), and honey-untrusted
        // is bound to honey: from www it is a forgery of the quarantine itself
        let cfg = Config { ignore_programs: vec!["honey:honey-untrusted".into(), "CRON".into()], ..cfg_lab() };
        let got = evs(&cfg, &[
            (1000, "2026-12-10T00:00:00+00:00 honey honey-untrusted: [sshd] x"),
            (1000, "2026-12-10T00:00:00+00:00 www honey-untrusted: [sshd] x"),
            (1000, "2026-12-10T00:00:00+00:00 www CRON: pam_unix(cron:session): session opened"),
        ]);
        assert_eq!(got, vec![("log-forgery", 2, "honey:sshd".to_string()), ("log-forgery", 2, "www:honey-untrusted".to_string())]);
        // SR-34: a ULA source on a container bridge or a veth port is a container (2); the same
        // address in on the uplink is not
        let cfg = Config { containers: vec!["10.110.10.0/24".into()], ..cfg_lab() };
        let k = |inn: &str| format!("2026-12-10T00:00:00+00:00 irc kernel: FWD-DROP: IN={inn} OUT=enp0s3 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:86:dd SRC=fd00:0:0:0:0:0:0:2 DST=2001:db8::1 LEN=80 PROTO=TCP SPT=40000 DPT=443");
        let lv = |inn: &str| evs(&cfg, &[(1000, k(inn).as_str())]).first().map(|e| (e.0, e.1));
        assert_eq!(lv("incusbr0"), Some(("internal-blocked", 2)));
        assert_eq!(lv("veth1a2b3c"), Some(("internal-blocked", 2)));
        assert_eq!(lv("enp0s3"), Some(("fwd-drop", 5)));
        // verbatim (lab 2026-12-10): the canary with a ULA it gave itself, a static neighbour
        // for www's MAC, TCP to www across the bridge (bridge isolate: IN= is the veth port)
        let l = "2026-12-10T02:45:24+00:00 irc kernel: FWD-DROP: IN=veth268b5c7f OUT=vethcd9abe98 MAC=10:66:6a:84:ef:42:10:66:6a:28:cd:37:86:dd SRC=fd00:0766:0000:0000:0000:0000:0000:0030 DST=fd00:0766:0000:0000:0000:0000:0000:0019 LEN=80 TC=0 HOPLIMIT=64 FLOWLBL=611463 PROTO=TCP SPT=41234 DPT=22 WINDOW=64800 RES=0x00 SYN URGP=0";
        assert_eq!(evs(&cfg, &[(1000, l)]).first().map(|e| (e.0, e.1)), Some(("internal-blocked", 2)));
    }

    #[test]
    fn sr01_vh_view_refused() {
        // a trusted documentation address (RFC 5737), no real one
        let cfg = Config { trusted: vec!["192.0.2.0/24".into()], ..cfg_lab() };
        let t = |s: &str| format!("2026-12-04T12:17:41+00:00 irc vh-view:  {s} (see docs/runbook.md#vh-view-refused)");
        let lines: Vec<String> = [
            // trusted, in the viewers' grammar (a viewer this host doesn't have): 4
            "refused for viewer from 192.0.2.10: honeylog",
            "refused for viewer from 192.0.2.10: weblog -w -n 50",
            "refused for viewer from 192.0.2.10: attackcheck 7",
            "refused for viewer from 192.0.2.10: dnscheck",
            "refused for viewer from 192.0.2.10: defconlog -n 3",
            // 0.7.1 (SR-01): trusted but outside the grammar: 2 (the old denylist let these be 4)
            "refused for viewer from 192.0.2.10: incus list",
            "refused for viewer from 192.0.2.10: systemctl status",
            "refused for viewer from 192.0.2.10: ps",
            "refused for viewer from 192.0.2.10: passwd",
            "refused for viewer from 192.0.2.10: weblog -x",
            "refused for viewer from 192.0.2.10: scopelog -w",
            "refused for viewer from 192.0.2.10: attackcheck 1 2",
            "refused for viewer from 192.0.2.10: dnscheck now",
            "refused for viewer from 192.0.2.10: weblog -n 1234567",
            "refused for viewer from 192.0.2.10: id",
            "refused for viewer from 192.0.2.10: ",                      // empty: an interactive login
            "refused for viewer from 192.0.2.10: cat /etc/shadow",       // characters
            "refused for viewer from 198.51.100.218: weblog",           // untrusted, even in the grammar: 2
        ].iter().map(|x| t(x)).collect();
        let got = evs(&cfg, &lines.iter().map(|l| (1000, l.as_str())).collect::<Vec<_>>());
        let lv: Vec<u8> = got.iter().map(|(r, l, _)| { assert_eq!(*r, "vh-view-refused"); *l }).collect();
        assert_eq!(lv, vec![4, 4, 4, 4, 4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]);
    }

    #[test]
    fn sr14_honey_in() {
        let k = |m: &str| format!("2026-12-04T12:17:41+00:00 irc kernel: HONEY-IN: IN=honeynet OUT= {m}");
        let lines = [
            k("MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.110.20.220 DST=10.110.20.218 LEN=60 PROTO=TCP SPT=40000 DPT=22"),
            k("MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.110.20.220 DST=10.110.20.218 LEN=60 PROTO=UDP SPT=40000 DPT=53"),
            k("MAC=ff:ff:ff:ff:ff:ff:10:66:6a:00:00:02:08:00 SRC=10.110.20.220 DST=10.110.20.255 LEN=60 PROTO=UDP SPT=137 DPT=137"),
        ];
        let got = evs(&cfg_lab(), &lines.iter().map(|l| (1000, l.as_str())).collect::<Vec<_>>());
        let got: Vec<(&str, u8, &str)> = got.iter().map(|(r, l, k)| (*r, *l, k.as_str())).collect();
        assert_eq!(got, vec![("honeypot-to-host", 2, "10.110.20.220"), ("honeypot-to-host", 2, "10.110.20.220")]);
    }

    #[test]
    fn sr18_ipv6_link_local_from_a_container() {
        let l = "2026-12-04T13:27:33+00:00 irc kernel:  FWD-DROP: IN=veth268b5c7f OUT=vethcd9abe98 MAC=10:66:6a:84:ef:42:10:66:6a:28:cd:37:86:dd SRC=fe80:0000:0000:0000:1266:6aff:fe28:cd37 DST=fe80:0000:0000:0000:1266:6aff:fe84:ef42 LEN=80 TC=0 HOPLIMIT=64 FLOWLBL=441574 PROTO=TCP SPT=40000 DPT=514 WINDOW=64800 RES=0x00 SYN URGP=0";
        let m = "2026-12-04T13:27:33+00:00 irc kernel:  FWD-DROP: IN=veth268b5c7f OUT=vethcd9abe98 MAC=33:33:00:00:00:01:10:66:6a:28:cd:37:86:dd SRC=fe80:0000:0000:0000:1266:6aff:fe28:cd37 DST=ff02:0000:0000:0000:0000:0000:0000:0001 LEN=80 PROTO=ICMPv6 TYPE=128 CODE=0";
        let got = evs(&cfg_lab(), &[(1000, l), (1000, m)]);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!((got[0].0, got[0].1), ("internal-blocked", 2));
        assert_eq!((got[1].0, got[1].1), ("fwd-drop", 5));
    }

    #[test]
    fn sr15_handled_programs_match_the_arms() {
        let src = include_str!("rules.rs");
        let a = src.find("match l.prog {").unwrap();
        let b = a + src[a..].find("p => {").unwrap();
        let mut arms: Vec<&str> = Vec::new();
        for line in src[a..b].lines() {
            let t = line.trim_start();
            if t.starts_with('"') {
                let head = t.split("=>").next().unwrap();
                arms.extend(head.split('|').map(|x| x.trim().trim_matches('"')).filter(|x| !x.is_empty()));
            }
        }
        let mut h: Vec<&str> = HANDLED_PROGRAMS.to_vec();
        arms.sort(); h.sort();
        assert_eq!(arms, h);
    }

    #[test]
    fn sr15_unknown_program() {
        let cfg = Config { ignore_programs: vec!["runuser".into()], ..cfg_lab() };
        let got = evs(&cfg, &[
            (1000, "2026-12-04T12:00:00+00:00 www sshd-newname:  Accepted publickey for admin from 192.0.2.9 port 1 ssh2"),
            (1000, "2026-12-04T12:00:00+00:00 www runuser:  pam_unix(runuser:session): session opened for user znc(uid=989) by (uid=0)"),
            (1000, "2026-12-04T12:00:00+00:00 www heartbeat:  alive"),
        ]);
        let got: Vec<(&str, u8, &str)> = got.iter().map(|(r, l, k)| (*r, *l, k.as_str())).collect();
        assert_eq!(got, vec![("unknown-log-program", 3, "www:sshd-newname")]);
    }

    #[test]
    fn sr07_usermod_other_accounts() {
        let t = |s: &str| format!("2026-12-04T12:17:41+00:00 {s}");
        let lines: Vec<String> = [
            "www usermod:  change user 'nobody' shell from '/usr/sbin/nologin' to '/bin/bash'", // 2
            "www usermod:  change user 'nobody' shell from '/bin/bash' to '/usr/sbin/nologin'", // 4
            "www usermod:  change user 'caddy' home from '/var/lib/caddy' to '/root'",          // 2
            "www usermod:  change user 'caddy' UID from '997' to '0'",                         // 2
            "www usermod:  change user 'caddy' UID from '997' to '998'",                       // 4
            "www usermod:  change user name 'caddy' to 'cady'",                                // 4
        ].iter().map(|x| t(x)).collect();
        let got = evs(&cfg_accounts(), &lines.iter().map(|l| (1000, l.as_str())).collect::<Vec<_>>());
        let got: Vec<(&str, u8, &str)> = got.iter().map(|(r, l, k)| (*r, *l, k.as_str())).collect();
        assert_eq!(got, vec![
            ("user-modified", 2, "www:nobody"), ("user-modified", 4, "www:nobody"), ("user-modified", 2, "www:caddy"),
            ("user-modified", 2, "www:caddy"), ("user-modified", 4, "www:caddy"), ("user-modified", 4, "www:caddy"),
        ]);
    }

    #[test]
    fn v080_pin_stale_and_bot_egress() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let l = |s: &str| format!("2026-12-10T03:40:00+00:00 {s}");
        for s in [
            // vh-ct-update's pin lines (templates/host/usr/local/sbin/vh-ct-update)
            "irc vh-updates:  PIN-STALE role=ircbot pin=ircbot version=0.1.0 pinned=2026-01-01 age_days=343 threshold_days=180",
            "irc vh-updates:  PIN-OK role=ircbot pin=ircbot-fetch version=0.1.0 pinned=2026-12-01 age_days=9 threshold_days=180",
            // a PIN-STALE under the threshold (a clock or config mismatch) and one with the check off: nothing
            "irc vh-updates:  PIN-STALE role=x pin=y version=1 pinned=2026-12-01 age_days=9 threshold_days=180",
            "irc vh-updates:  PIN-STALE role=x pin=z version=1 pinned=2020-01-01 age_days=2000 threshold_days=0",
            // from a container: not the host's update report, ignored
            "www vh-updates:  PIN-STALE role=www pin=caddy version=2 pinned=2020-01-01 age_days=2000 threshold_days=180",
            // the bot's dropped egress (the ircbot design's nftables rule)
            "irc kernel: BOT-OUT: IN=incusbr0 OUT=enp0s3 MAC=00:16:3e:00:00:01:00:16:3e:00:00:02:08:00 SRC=10.10.10.240 DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40000 DPT=80",
            // the same line forged by containers (`logger -t kernel`): ignored, whatever SRC
            // or prefix it claims (addendum 2 B2: a role's alert never under a trusted name)
            "ircbot kernel: BOT-OUT: IN=incusbr0 OUT=enp0s3 SRC=10.10.10.240 DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40000 DPT=80",
            "www kernel: CANARY-OUT: IN=incusbr0 OUT=enp0s3 SRC=10.10.10.230 DST=203.0.113.9 LEN=60 PROTO=TCP SPT=40000 DPT=443",
            "www kernel: FWD-DROP: IN=incusbr0 OUT=enp0s3 SRC=10.10.10.221 DST=10.10.10.224 LEN=60 PROTO=TCP SPT=40000 DPT=22",
        ] {
            r.process(&l(s), 1000, &mut out);
        }
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(got, vec![
            ("pin-stale", 3, "ircbot/ircbot"), ("pin-ok", 5, "ircbot/ircbot-fetch"),
            ("log-forgery", 2, "www:vh-updates"), ("bot-egress", 2, "10.10.10.240"),
            // 0.8.1/0.8.2: forged kernel lines are log-forgery, never their firewall rules
            ("log-forgery", 2, "ircbot:kernel"), ("log-forgery", 2, "www:kernel"), ("log-forgery", 2, "www:kernel"),
        ]);
        assert!(out[0].text.contains("343 days old"), "{}", out[0].text);
        assert!(out[3].text.contains("169.254.169.254 TCP/80"), "{}", out[2].text);
    }

    #[test]
    fn v082_renamed_canary_and_honey_quarantine() {
        // a canary named "finch" (tools/new-config): its hits are canary-hit, not honeypot rules
        let hit = r#"2026-12-10T10:00:00+00:00 finch opencanary: {"dst_port":80,"logtype":3001,"src_host":"10.10.10.219","logdata":{"USERNAME":"a"}}"#;
        let cfg = Config { canary_name: "finch".into(), host_name: "irc".into(),
                           program_sources: [("opencanary".to_string(), vec!["honey".to_string(), "finch".to_string()])].into_iter().collect(), ..cfg_lab() };
        let e = run_cfg(cfg, &[hit]);
        assert_eq!((e[0].rule, e[0].level, e.len()), ("canary-hit", 1, 1), "{e:?}");
        // the old literal: the same line under the default name scores as a honeypot touch
        let e = run_cfg(Config { host_name: "irc".into(),
                                 program_sources: [("opencanary".to_string(), vec!["finch".to_string()])].into_iter().collect(), ..cfg_lab() }, &[hit]);
        assert!(e.iter().all(|x| x.rule != "canary-hit"), "{e:?}");
        // honey's quarantine: log-forgery 2, keyed by the claimed program, the text kept
        let e = run_cfg(cfg_lab(), &["2026-12-10T10:00:00+00:00 honey honey-untrusted: [sshd] Accepted password for root"]);
        assert_eq!((e[0].rule, e[0].level, e[0].key.as_str(), e.len()), ("log-forgery", 2, "honey:sshd", 1));
        assert!(e[0].text.contains("as 'sshd'") && e[0].text.contains("quarantined"), "{}", e[0].text);
    }

    #[test]
    fn v081_render_binds_the_same_host_programs() {
        // vanityhost's lib/render.py renders [program_sources]: its host list is this one
        let src = include_str!("../../../lib/render.py");
        let a = src.find("DEFCON_HOST_PROGRAMS = [").unwrap();
        let b = a + src[a..].find(']').unwrap();
        let mut r: Vec<&str> = src[a..b].split('"').skip(1).step_by(2).collect();
        let mut h = HOST_PROGRAMS.to_vec();
        r.sort(); h.sort();
        assert_eq!(r, h);
        // the built-in services by name; a role's programs from its manifest (0.8.3+)
        let ircbot = include_str!("../../../roles/ircbot/manifest.toml");
        let tarpit = include_str!("../../../roles/tarpit/manifest.toml");
        for (p, _) in SERVICE_PROGRAMS {
            assert!(
                src.contains(&format!("(\"{p}\", ct("))
                    || ircbot.contains(&format!("name            = \"{p}\"\nfacility"))
                    || tarpit.contains(&format!("name            = \"{p}\"\nfacility")),
                "render binds {p}"
            );
        }
        assert!(src.contains("pr[\"containers\"]"), "render binds manifest programs to their containers");
    }

    #[test]
    fn v081_trusted_program_names_bound_to_their_senders() {
        // 0.8.1: opencanary only from honey/canary, named only from ns (and caddy-access, znc);
        // the same lines from www or ircbot raise nothing under those rules, only log-forgery (0.8.2)
        let canary = r#"{"dst_port":21,"logtype":2000,"src_host":"10.10.10.219","logdata":{}}"#;
        let axfr = "client @0x7f 10.10.10.219#4000 (example.com): zone transfer 'example.com/AXFR/IN' denied";
        let caddy = r#"{"request":{"client_ip":"5.5.5.5","method":"GET","uri":"/.env","headers":{"User-Agent":["x"]}},"status":404}"#;
        let znc = "[irc] Login failed for user admin from 192.0.2.7";
        for cfg in [Config { host_name: "irc".into(), ..cfg_lab() },
                    Config { host_name: "irc".into(), program_sources: [
                        ("opencanary".to_string(), vec!["hp".to_string(), "canary".to_string()]),
                        ("named".to_string(), vec!["dns".to_string()])].into_iter().collect(), ..cfg_lab() }] {
            let (hp, ns) = if cfg.program_sources.is_empty() { ("honey", "ns") } else { ("hp", "dns") };
            let line = |h: &str, p: &str, m: &str| format!("2026-12-10T10:00:00+00:00 {h} {p}: {m}");
            let real = run_cfg(cfg.clone(), &[&line(hp, "opencanary", canary), &line("canary", "opencanary", canary),
                                              &line(ns, "named", axfr), &line("www", "caddy-access", caddy), &line("znc", "znc", znc)]);
            let rules: Vec<&str> = real.iter().map(|e| e.rule).collect();
            assert!(rules.iter().filter(|r| **r == "honey-internal").count() == 1, "{rules:?}");
            assert!(rules.contains(&"canary-hit") || rules.iter().any(|r| r.starts_with("canary")), "{rules:?}");
            assert!(rules.contains(&"dns-axfr-denied"), "{rules:?}");
            assert!(rules.contains(&"znc-auth-fail"), "{rules:?}");
            assert!(!rules.contains(&"log-forgery"), "{rules:?}");
            for forger in ["www", "ircbot"] {
                let p_named = if forger == "www" { "named" } else { "opencanary" };
                let e = run_cfg(cfg.clone(), &[&line(forger, "opencanary", canary), &line(forger, "named", axfr),
                                               &line("ircbot", "caddy-access", caddy), &line(forger, "znc", znc)]);
                let got: Vec<(&str, u8)> = e.iter().map(|x| (x.rule, x.level)).collect();
                assert_eq!(got, vec![("log-forgery", 2); 4], "forged by {forger}: {e:?}");
                assert!(e.iter().any(|x| x.key == format!("{forger}:{p_named}")), "{e:?}");
                assert!(e[0].text.contains("only ") && e[0].text.contains("a forged log line"), "{}", e[0].text);
            }
        }
        // the ignore list doesn't hide a forgery: "named" ignored everywhere still binds
        let cfg = Config { host_name: "irc".into(), ignore_programs: vec!["named".into(), "www:named".into()], ..cfg_lab() };
        let e = run_cfg(cfg, &["2026-12-10T10:00:00+00:00 www named: x"]);
        assert_eq!(e.len(), 1);
        // a role that is off: listed with no sender, nobody may log as it
        let cfg = Config { host_name: "irc".into(), program_sources: [("znc".to_string(), vec![])].into_iter().collect(), ..cfg_lab() };
        let e = run_cfg(cfg, &["2026-12-10T10:00:00+00:00 znc znc: [irc] Login failed for user a"]);
        assert_eq!((e[0].rule, e.len()), ("log-forgery", 1));
        assert!(e[0].text.contains("nothing here may log"), "{}", e[0].text);
        // a host program from a container, host_name set; unbound with host_name unset (pre-0.5)
        let e = run_cfg(Config { host_name: "irc".into(), ..cfg_lab() }, &["2026-12-10T10:00:00+00:00 www dnscheck: PRIMARY-DOWN zone=example.com"]);
        assert_eq!((e[0].rule, e.len()), ("log-forgery", 1));
        let e = run_cfg(cfg_lab(), &["2026-12-10T10:00:00+00:00 www dnscheck: PRIMARY-DOWN zone=example.com"]);
        assert_eq!((e[0].rule, e.len()), ("dns-primary-down", 1));
    }

    #[test]
    fn ircbot_rules_and_forgery_rejection() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let l = |t: u64, s: &str| format!("2026-12-10T12:00:{t:02}+00:00 {s}");
        // Forged lines from another container: log-forgery (DEFCON 2) only, none of the ircbot rules
        for s in [
            "vcforger ircbot: OP-DENIED cmd=mute nick=mallory account=- chan=#ops",
            "vcforger ircbot: STATS period=1h titles_ok=1 youtube_ok=0 fetch_refused=0 seen=0 memos_delivered=0 memos_pending=0 reconnects=0",
            "vcforger ircbot-fetch: FETCH-REFUSED id=1 reason=private_ip host=10.10.10.230 ip=10.10.10.230",
        ] {
            r.process(&l(1, s), 1001, &mut out);
        }
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(got, vec![("log-forgery", 2, "vcforger:ircbot"), ("log-forgery", 2, "vcforger:ircbot"),
                             ("log-forgery", 2, "vcforger:ircbot-fetch")], "forged ircbot lines: {out:?}");
        out.clear();

        // Genuine events + burst thresholds
        r.process(&l(2, "ircbot ircbot: OP-DENIED cmd=mute nick=mallory account=- chan=#ops"), 1002, &mut out);
        r.process(&l(3, "ircbot ircbot: STATS period=1h titles_ok=7 youtube_ok=3 fetch_refused=1 seen=4 memos_delivered=1 memos_pending=2 reconnects=0"), 1003, &mut out);
        for i in 1..=5u64 {
            r.process(&l(10 + i, &format!("ircbot-fetch ircbot-fetch: FETCH-REFUSED id={i} reason=private_ip host=10.10.10.230 ip=10.10.10.230")), 1010 + i, &mut out);
            r.process(&l(20 + i, &format!("ircbot ircbot: ZNC-DISCONNECT reason=eof attempt={i} backoff_s=5")), 1020 + i, &mut out);
        }
        let rules: Vec<(&str, u8)> = out.iter().map(|e| (e.rule, e.level)).collect();
        assert!(rules.contains(&("ircbot-op-denied", 3)));
        assert!(rules.contains(&("ircbot-activity", 5)));
        assert!(rules.contains(&("ircbot-fetch-refused", 4)));
        assert!(rules.contains(&("ircbot-fetch-refused-burst", 3)));
        assert!(rules.contains(&("ircbot-reconnect-storm", 3)));
    }

    #[test]
    fn vh_updates_levels_and_source() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let l = |s: &str| format!("2026-12-04T03:40:00+00:00 {s}");
        // the lines vh-ct-update writes (templates/host/usr/local/sbin/vh-ct-update)
        for s in [
            "irc vh-updates:  APPLIED role=www pending=0 oldest_days=0 upgraded=2 restarted=1",
            "irc vh-updates:  OK role=ns pending=0 oldest_days=0",
            "irc vh-updates:  FAILED role=znc stage=upgrade reason=unattended-upgrade-exit-1 upgraded=0 pending=1",
            "irc vh-updates:  FAILED role=www stage=verify reason=caddy.service upgraded=1 pending=0",
            "irc vh-updates:  BEHIND role=ns pending=2 oldest_days=8 threshold_days=7 escalate_days=14",
            "irc vh-updates:  BEHIND role=znc pending=1 oldest_days=15 threshold_days=7 escalate_days=14",
            "irc vh-updates:  BEHIND role=honey pending=3 oldest_days=36 threshold_days=35 escalate_days=60",
            "irc vh-updates:  SKIPPED role=canary pending=1 oldest_days=12 reason=manual-refresh",
            "irc vh-updates:  OK role=host reboot_required=yes days=3",
            "irc vh-updates:  REBOOT-PENDING role=host days=15 threshold_days=14",
        ] {
            r.process(&l(s), 1000, &mut out);
        }
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(got, vec![
            ("container-updates-ok", 5, "www"), ("container-updates-ok", 5, "ns"),
            ("container-update-failed", 3, "znc"), ("container-update-failed", 2, "www"),
            ("container-updates-behind", 3, "ns"), ("container-updates-behind", 2, "znc"),
            ("container-updates-behind", 3, "honey"), ("container-updates-ok", 5, "canary"),
            ("container-updates-ok", 5, "host"), ("host-reboot-pending", 3, "host"),
        ]);
        assert_eq!(r.last_updates, Some(1000));
        // from a container: ignored, and not the host reporting
        out.clear();
        r.process(&l("www vh-updates:  FAILED role=www stage=verify reason=x"), 1100, &mut out);
        r.process(&l("www vh-updates:  OK role=www pending=0 oldest_days=0"), 1100, &mut out);
        let got: Vec<(&str, &str)> = out.iter().map(|e| (e.rule, e.key.as_str())).collect();
        assert_eq!(got, vec![("log-forgery", "www:vh-updates"); 2], "a container's vh-updates lines: log-forgery only");
        assert_eq!(r.last_updates, Some(1000));
    }

    #[test]
    fn vh_disk_alerts_and_the_clear_guard() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let l = |s: &str| format!("2026-12-04T03:00:00+00:00 {s}");
        for s in [
            "irc vh-disk:  MEAS run=100 target=/ bytes_pct=82 inodes_pct=8 free_mb=6800",
            "irc vh-disk:  WARN run=100 target=/ metric=bytes pct=82 threshold=80 free_mb=6800",
            "irc vh-disk:  CRIT run=100 target=/ metric=inodes pct=92 threshold=90",
            "irc vh-disk:  CRIT run=100 target=/ metric=projected days_to_full=4 threshold_days=7",
            "irc vh-disk:  WARN run=100 target=/ metric=steady_state pct=84 threshold=80",
            "irc vh-disk:  CRIT run=100 target=logmon metric=container_bytes mb=9000 limit_mb=8192",
        ] {
            r.process(&l(s), 1000, &mut out);
        }
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(got, vec![("disk-space", 3, "/"), ("disk-inodes", 2, "/"), ("disk-projected", 2, "/"),
                             ("disk-steady-state", 3, "/"), ("disk-container", 2, "logmon")]);
        assert_eq!(r.last_disk, Some(1000));
        // forged from a container, with its own MEAS: ignored
        r.process(&l("www vh-disk:  MEAS run=101 target=/ bytes_pct=10"), 1001, &mut out);
        r.process(&l("www vh-disk:  CLEAR run=101 target=/ metric=bytes pct=10"), 1001, &mut out);
        // from the host, no MEAS of that run; a MEAS too old; a non-disk metric
        r.process(&l("irc vh-disk:  CLEAR run=999 target=/ metric=bytes pct=10"), 1002, &mut out);
        r.process(&l("irc vh-disk:  CLEAR run=100 target=/ metric=bytes pct=10"), 1000 + 61, &mut out);
        r.process(&l("irc vh-disk:  MEAS run=102 target=/ bytes_pct=10"), 1100, &mut out);
        r.process(&l("irc vh-disk:  CLEAR run=102 target=/ metric=canary pct=10"), 1100, &mut out);
        assert!(r.clears.is_empty(), "every forged or stray CLEAR ignored: {:?}", r.clears);
        assert_eq!(r.last_disk, Some(1100), "a container's vh-disk lines don't count as the host reporting");
        // the real thing: the host's MEAS then CLEAR of the same run
        r.process(&l("irc vh-disk:  CLEAR run=102 target=/ metric=bytes pct=10"), 1110, &mut out);
        assert_eq!(r.clears.iter().map(|c| (c.0, c.1.as_str())).collect::<Vec<_>>(), vec![("disk-space", "/")]);
        // no host_name configured: nothing clears
        let mut r = Rules::new(&cfg_lab());
        r.process(&l("irc vh-disk:  MEAS run=1 target=/ bytes_pct=10"), 1, &mut out);
        r.process(&l("irc vh-disk:  CLEAR run=1 target=/ metric=bytes pct=10"), 1, &mut out);
        assert!(r.clears.is_empty());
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

    // 14-integrity (0.7.0): verbatim audispd lines from the lab (sed -i in www, 2026-12-04)
    const SED_EVENT: [&str; 5] = [
        r#"irc audispd:  type=SYSCALL msg=audit(1796416554.873:364): arch=c000003e syscall=257 success=yes exit=4 a0=ffffffffffffff9c a1=55791da08170 a2=c2 a3=180 items=2 ppid=172780 pid=172783 auid=4294967295 uid=1000000 gid=1000000 euid=1000000 suid=1000000 fsuid=1000000 egid=1000000 sgid=1000000 fsgid=1000000 tty=(none) ses=4294967295 comm="sed" exe="/usr/bin/sed" subj=incus-www_</var/lib/incus>//&:incus-www_<var-lib-incus>:unconfined key="vh-sudo:www" ARCH=x86_64 SYSCALL=openat AUID="unset" UID="unknown(1000000)" GID="unknown(1000000)" EUID="unknown(1000000)" SUID="unknown(1000000)" FSUID="unknown(1000000)" EGID="unknown(1000000)" SGID="unknown(1000000)" FSGID="unknown(1000000)""#,
        r#"irc audispd:  type=CWD msg=audit(1796416554.873:364): cwd="/root""#,
        r#"irc audispd:  type=PATH msg=audit(1796416554.873:364): item=0 name="/etc/sudoers.d/" inode=398759 dev=08:01 mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0 OUID="root" OGID="root""#,
        r#"irc audispd:  type=PATH msg=audit(1796416554.873:364): item=1 name="/etc/sudoers.d/sedRXFaBP" inode=434430 dev=08:01 mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=CREATE cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0 OUID="root" OGID="root""#,
        r#"irc audispd:  type=PROCTITLE msg=audit(1796416554.873:364): proctitle=736564002D6900732F2320782F2320792F002F6574632F7375646F6572732E642F7A7A2D70726F6F66"#,
    ];

    fn feed(r: &mut Rules, lines: &[&str], now: u64, out: &mut Vec<Ev>) {
        for s in lines {
            r.process(&format!("2026-12-04T20:35:54+00:00 {s}"), now, out);
        }
    }

    #[test]
    fn audit_watch_event_pages_after_the_hold() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        feed(&mut r, &SED_EVENT, 1000, &mut out);
        r.due(1010, &mut out);
        assert!(out.is_empty(), "held 15 s: {out:?}");
        r.due(1015, &mut out);
        assert_eq!(out.len(), 1, "{out:?}");
        let e = &out[0];
        assert_eq!((e.level, e.rule, e.key.as_str()), (2, "file-changed", "www:sudo"));
        assert!(e.text.contains("/etc/sudoers.d/sedRXFaBP") && e.text.contains("(openat)") && e.text.contains("comm=sed")
            && e.text.contains("a container user") && !e.text.contains("/etc/sudoers.d/ "), "{}", e.text);
    }

    #[test]
    fn audit_event_in_a_phase_window_is_planned_even_if_the_start_is_read_later() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        feed(&mut r, &SED_EVENT, 1000, &mut out);
        // the window's lines are in vh-phase.log, read a poll after audispd.log
        feed(&mut r, &["irc vh-phase:  START phase=07-roles action=apply pid=9 t=1796416550"], 1002, &mut out);
        feed(&mut r, &["irc vh-phase:  END phase=07-roles action=apply pid=9 rc=0 t=1796416560"], 1003, &mut out);
        r.due(1020, &mut out);
        let got: Vec<(u8, &str)> = out.iter().map(|e| (e.level, e.rule)).collect();
        assert_eq!(got, vec![(5, "change-window"), (5, "change-window"), (4, "file-changed-planned")]);
        assert!(out[2].text.contains("during 07-roles"));
        // after the window (+10 s) the same write pages again
        let late: Vec<String> = SED_EVENT.iter().map(|l| l.replace("1796416554.873:364", "1796416700.000:365")).collect();
        out.clear();
        feed(&mut r, &late.iter().map(|s| s.as_str()).collect::<Vec<_>>(), 1100, &mut out);
        r.due(u64::MAX, &mut out);
        assert_eq!(out.iter().map(|e| (e.level, e.rule)).collect::<Vec<_>>(), vec![(2, "file-changed")]);
    }

    #[test]
    fn audit_lines_only_from_the_host() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let forged: Vec<String> = SED_EVENT.iter().map(|l| l.replacen("irc ", "www ", 1)).collect();
        feed(&mut r, &forged.iter().map(|s| s.as_str()).collect::<Vec<_>>(), 1000, &mut out);
        feed(&mut r, &["www vh-phase:  START phase=x action=apply t=1796416550"], 1000, &mut out);
        r.due(u64::MAX, &mut out);
        // 0.8.1: each forged line is the rename guard's, nothing else
        assert!(out.iter().all(|e| e.rule == "log-forgery" && e.level == 2), "{out:?}");
        assert_eq!(out.len(), 6, "{out:?}");
    }

    #[test]
    fn audit_config_change_and_daemon() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        feed(&mut r, &[
            // the kernel's record for a refused rule change while locked (audit_enabled=2)
            r#"irc audispd:  type=CONFIG_CHANGE msg=audit(1796420000.100:500): auid=1000 ses=5 subj=unconfined op=remove_rule audit_enabled=2 res=0 AUID="admin""#,
            r#"irc audispd:  type=CONFIG_CHANGE msg=audit(1796420000.200:501): auid=4294967295 ses=4294967295 subj=unconfined op=remove_rule key="vh-keys:www" list=4 res=1 AUID="unset""#,
            r#"irc audispd:  type=CONFIG_CHANGE msg=audit(1796420000.300:502): auid=4294967295 ses=4294967295 subj=unconfined op=add_rule key="vh-keys:www" list=4 res=1 AUID="unset""#,
            r#"irc audispd:  type=DAEMON_END msg=audit(1796420001.000:503): op=terminate auid=0 uid=0 ses=4294967295 subj=unconfined pid=1 res=success AUID="root" UID="root""#,
        ], 1000, &mut out);
        let got: Vec<(u8, &str, &str)> = out.iter().map(|e| (e.level, e.rule, e.key.as_str())).collect();
        assert_eq!(got, vec![(2, "audit-locked-change", "remove_rule"), (2, "audit-rule-removed", "vh-keys:www"), (3, "auditd-stopped", "")]);
    }

    #[test]
    fn audit_field_decodes_hex_names() {
        // a file name with a space: the kernel writes it hex-encoded
        let m = "type=PATH msg=audit(1.2:3): item=1 name=2F6574632F612062 nametype=CREATE";
        assert_eq!(audit_field(m, "name"), "/etc/a b");
        assert_eq!(audit_field(m, "nametype"), "CREATE");
        assert_eq!(audit_field("a uid=5 auid=7", "uid"), "5");
        assert_eq!(audit_field("a auid=7 uid=5", "uid"), "5");
    }

    #[test]
    fn vh_aide_lines() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        feed(&mut r, &[
            "irc vh-aide:  CHANGED where=www path=/usr/bin/zz-new change=added reason=not-dpkg",
            "irc vh-aide:  ACCEPTED where=www path=/usr/bin/true change=changed reason=dpkg-verified",
            "irc vh-aide:  OK entries=4210 accepted=1 paged=1",
            "irc vh-aide:  BASELINE reason=phase:07-roles accepted=3",
            "irc vh-aide:  BASELINE reason=phase:07-roles accepted=0",
            "irc vh-aide:  FAILED stage=check reason=no-database",
            "www vh-aide:  CHANGED where=www path=/x change=added reason=not-dpkg",
        ], 1000, &mut out);
        let got: Vec<(u8, &str)> = out.iter().map(|e| (e.level, e.rule)).collect();
        assert_eq!(got, vec![(2, "aide-diff"), (5, "aide-ok"), (5, "aide-ok"), (4, "aide-accepted"), (5, "aide-ok"), (3, "aide-failed"), (2, "log-forgery")]);
        assert_eq!(r.last_aide, Some(1000));
    }


    // SR-08 (0.7.0)
    #[test]
    fn sr08_segfault_and_burst() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let seg = "irc kernel:  python3[95623]: segfault at 0 ip 00007f3c8a1b2c3d sp 00007ffd1e2f3a48 error 4 in libc.so.6[173c3d,7f3c8a065000+165000] likely on CPU 1 (core 1, socket 0)";
        for t in [1000, 1100, 1200] {
            feed(&mut r, &[seg], t, &mut out);
        }
        let got: Vec<(u8, &str, &str)> = out.iter().map(|e| (e.level, e.rule, e.key.as_str())).collect();
        assert_eq!(got, vec![(3, "process-crashed", "python3"), (3, "process-crashed", "python3"), (3, "process-crashed", "python3"), (2, "crash-burst", "python3")]);
    }

    #[test]
    fn sr08_systemd_units_and_windows() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        let at = |ts: &str, s: &str| format!("{ts} {s}");
        for l in [
            at("2026-12-04T21:00:00+00:00", "www systemd:  Stopped heartbeat.timer - vanityhost heartbeat."),
            at("2026-12-04T21:00:01+00:00", "znc systemd:  znc.service: Failed with result 'exit-code'."),
            at("2026-12-04T21:00:02+00:00", "www systemd:  Stopped user@0.service - User Manager for UID 0."),
            at("2026-12-04T21:00:03+00:00", "www systemd:  Started heartbeat.service - vanityhost heartbeat."),
        ] {
            r.process(&l, 1000, &mut out);
        }
        r.due(1015, &mut out);
        let got: Vec<(u8, &str, &str)> = out.iter().map(|e| (e.level, e.rule, e.key.as_str())).collect();
        assert_eq!(got, vec![(2, "service-stopped", "www:heartbeat.timer"), (3, "service-failed", "znc:znc.service"), (5, "service-stopped", "www:user@0.service")]);
        // inside a phase window (by the line's own time): planned
        out.clear();
        let t0 = crate::util::parse_rfc3339("2026-12-04T21:10:00+00:00").unwrap();
        feed(&mut r, &[&format!("irc vh-phase:  START phase=12-updates action=apply t={t0}")], 2000, &mut out);
        r.process(&at("2026-12-04T21:10:05+00:00", "www systemd:  Stopped caddy.service - Caddy."), 2000, &mut out);
        r.due(u64::MAX, &mut out);
        assert_eq!(out.last().map(|e| (e.level, e.rule)), Some((4, "service-stopped-planned")));
    }

    #[test]
    fn sr08_incus_events() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        feed(&mut r, &[
            "irc vh-incus:  EVENT action=instance-updated source=/1.0/instances/www user=root/unix t=1796420000",
            "irc vh-incus:  EVENT action=instance-stopped source=/1.0/instances/znc user=root/unix t=1796420001",
            "irc vh-incus:  EVENT action=instance-snapshot-created source=/1.0/instances/www/snapshots/s1 user=root/unix t=1796420002",
            "irc vh-incus:  EVENT action=certificate-created source=/1.0/certificates/abc user=root/unix t=1796420003",
            "irc vh-incus:  EVENT action=network-updated source=/1.0/networks/backnet user=root/unix t=1796420004",
            "www vh-incus:  EVENT action=instance-deleted source=/1.0/instances/ns user=root/unix t=1796420005",
        ], 1000, &mut out);
        r.due(u64::MAX, &mut out);
        let got: Vec<(u8, &str)> = out.iter().map(|e| (e.level, e.rule)).collect();
        assert_eq!(got, vec![(2, "log-forgery"), (2, "incus-change"), (3, "incus-instance-state"), (5, "incus-event"), (2, "incus-change"), (2, "incus-change")]);
    }

    #[test]
    fn sr08_wireguard_and_clock() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        feed(&mut r, &[
            "irc vh-wg:  UNEXPECTED peer=AAAA= allowed=10.255.255.250/32 endpoint=(none)",
            "irc vh-wg:  CHANGED peer=BBBB= allowed=0.0.0.0/0 want=10.110.0.2/32",
            "irc vh-wg:  MISSING peer=CCCC=",
            "irc vh-wg:  OK peers=2",
            "www vh-wg:  UNEXPECTED peer=DDDD= allowed=x endpoint=y",
            r#"irc audispd:  type=SYSCALL msg=audit(1796420100.000:900): arch=c000003e syscall=227 success=yes exit=0 a0=0 a1=7ffd items=0 ppid=1 pid=2 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm="date" exe="/usr/bin/date" subj=unconfined key="vh-time:host""#,
            r#"irc audispd:  type=PROCTITLE msg=audit(1796420100.000:900): proctitle=64617465"#,
            r#"irc audispd:  type=SYSCALL msg=audit(1796420200.000:901): arch=c000003e syscall=227 success=yes exit=0 a0=0 a1=7ffd items=0 ppid=1 pid=2 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="systemd-timesyn" exe="/usr/lib/systemd/systemd-timesyncd" subj=unconfined key="vh-time:host""#,
            r#"irc audispd:  type=PROCTITLE msg=audit(1796420200.000:901): proctitle=2F7573722F6C6962"#,
        ], 1000, &mut out);
        r.due(u64::MAX, &mut out);
        let got: Vec<(u8, &str)> = out.iter().map(|e| (e.level, e.rule)).collect();
        assert_eq!(got, vec![(2, "wg-peer-unexpected"), (2, "wg-peer-changed"), (3, "wg-peer-missing"), (5, "wg-ok"),
            (2, "log-forgery"), (2, "clock-set"), (4, "clock-set-expected")]);
        assert!(out[5].text.contains("clock_settime") || out[4].text.contains("syscall 227"), "{}", out[4].text);
    }

    #[test]
    fn v086_internal_blocked_syn_only_and_stale_burst() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };

        // 1. Confirmed production incident (2026-12-10 14:47 UTC): logmon Incus snapshot freeze
        //    produced 5 TCP ACK+PSH (no SYN) packets from SPT=22 to crash ephemeral ports.
        let prod_stale = [
            (1000, "2026-12-10T14:47:01+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=96 TOS=0x10 PREC=0x00 TTL=63 ID=1001 DF PROTO=TCP SPT=22 DPT=40130 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
            (1001, "2026-12-10T14:47:02+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=96 TOS=0x10 PREC=0x00 TTL=63 ID=1002 DF PROTO=TCP SPT=22 DPT=47412 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
            (1002, "2026-12-10T14:47:03+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=96 TOS=0x10 PREC=0x00 TTL=63 ID=1003 DF PROTO=TCP SPT=22 DPT=51276 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
            (1003, "2026-12-10T14:47:04+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=96 TOS=0x10 PREC=0x00 TTL=63 ID=1004 DF PROTO=TCP SPT=22 DPT=51276 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
            (1004, "2026-12-10T14:47:05+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=96 TOS=0x10 PREC=0x00 TTL=63 ID=1005 DF PROTO=TCP SPT=22 DPT=57864 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
        ];
        let got = evs(&cfg, &prod_stale);
        assert_eq!(got.len(), 5, "{got:?}");
        assert!(got.iter().all(|(r, l, k)| *r == "internal-stale" && *l == 5 && k == "10.10.10.224"), "expected 5x DEFCON 5 internal-stale: {got:?}");

        // 2. Other benign non-SYN flags (ACK, FIN, RST, ACK FIN, ACK RST, clean ACK SYN) -> DEFCON 5 internal-stale
        for flags in ["ACK", "FIN", "RST", "ACK FIN", "ACK RST", "ACK SYN"] {
            let line = format!(
                "2026-12-10T14:48:00+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=52 PROTO=TCP SPT=22 DPT=40130 WINDOW=501 RES=0x00 {flags} URGP=0"
            );
            let e = evs(&cfg, &[(2000, line.as_str())]);
            assert_eq!(e, vec![("internal-stale", 5, "10.10.10.224".to_string())], "flags '{flags}' should be internal-stale");
        }

        // 3. New connections & suspicious TCP flags -> DEFCON 2 internal-blocked
        for flags in ["SYN", "CWR ECE SYN", "ECE SYN", "SYN FIN", "SYN RST", "ACK SYN FIN", "ACK SYN RST", ""] {
            let line = format!(
                "2026-12-10T14:49:00+00:00 irc kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=10.20.0.2 LEN=60 PROTO=TCP SPT=54321 DPT=22 WINDOW=64240 RES=0x00 {flags} URGP=0"
            );
            let e = evs(&cfg, &[(3000, line.as_str())]);
            assert_eq!(e, vec![("internal-blocked", 2, "10.10.10.219".to_string())], "flags '{flags}' MUST stay DEFCON 2 internal-blocked");
        }

        // 4. UDP and ICMP container drops -> unchanged DEFCON 2 internal-blocked
        let non_tcp = [
            (3100, "2026-12-10T14:49:10+00:00 irc kernel: FWD-DROP: IN=veth1 OUT=veth2 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=10.10.10.221 LEN=60 PROTO=UDP SPT=40000 DPT=53"),
            (3101, "2026-12-10T14:49:11+00:00 irc kernel: FWD-DROP: IN=veth1 OUT=veth2 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=10.10.10.221 LEN=84 PROTO=ICMP TYPE=8 CODE=0"),
        ];
        let e = evs(&cfg, &non_tcp);
        assert_eq!(
            e,
            vec![
                ("internal-blocked", 2, "10.10.10.219".to_string()),
                ("internal-blocked", 2, "10.10.10.219".to_string()),
            ],
            "UDP and ICMP must remain DEFCON 2 internal-blocked"
        );

        // 5. WireGuard internal source: SYN -> DEFCON 3 internal-blocked; ACK PSH -> DEFCON 5 internal-stale
        let wg_lines = [
            (3200, "2026-12-10T14:49:20+00:00 irc kernel: FWD-DROP: IN=wg0 OUT=incusbr0 SRC=10.20.0.2 DST=10.10.10.221 LEN=60 PROTO=TCP SPT=50000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),
            (3201, "2026-12-10T14:49:21+00:00 irc kernel: FWD-DROP: IN=wg0 OUT=incusbr0 SRC=10.20.0.2 DST=10.10.10.221 LEN=60 PROTO=TCP SPT=50000 DPT=22 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
        ];
        let e = evs(&cfg, &wg_lines);
        assert_eq!(
            e,
            vec![
                ("internal-blocked", 3, "10.20.0.2".to_string()),
                ("internal-stale", 5, "10.20.0.2".to_string()),
            ]
        );

        // 6. Burst of 100 non-SYN TCP drops from one container within 5 min -> DEFCON 3 internal-stale-burst
        let burst_line = "2026-12-10T14:50:00+00:00 irc kernel: FWD-DROP: IN=veth1 OUT=veth2 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.219 DST=10.10.10.221 LEN=52 PROTO=TCP SPT=40000 DPT=22 WINDOW=501 RES=0x00 ACK URGP=0";
        let burst_in: Vec<(u64, &str)> = (0..100).map(|i| (4000 + i, burst_line)).collect();
        let got = evs(&cfg, &burst_in);
        assert!(
            got.iter().any(|(r, l, k)| *r == "internal-stale-burst" && *l == 3 && k == "10.10.10.219"),
            "100 non-SYN drops in 5m must raise DEFCON 3 internal-stale-burst"
        );
        assert!(
            !got.iter().any(|(r, _, _)| *r == "internal-blocked"),
            "pure ACK burst must not raise DEFCON 2 internal-blocked"
        );

        // 7. Forged kernel FWD-DROP lines from a container -> log-forgery (DEFCON 2) ONLY
        let forged = [
            (5000, "2026-12-10T14:51:00+00:00 www kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=96 PROTO=TCP SPT=22 DPT=40130 WINDOW=501 RES=0x00 ACK PSH URGP=0"),
            (5001, "2026-12-10T14:51:01+00:00 www kernel: FWD-DROP: IN=incusbr0 OUT=wg0 MAC=10:66:6a:00:00:01:10:66:6a:00:00:02:08:00 SRC=10.10.10.224 DST=10.20.0.2 LEN=60 PROTO=TCP SPT=54321 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),
        ];
        let got = evs(&cfg, &forged);
        assert_eq!(
            got,
            vec![
                ("log-forgery", 2, "www:kernel".to_string()),
                ("log-forgery", 2, "www:kernel".to_string()),
            ],
            "forged kernel lines must raise log-forgery only: {got:?}"
        );
    }

    #[test]
    fn v087_tarssh_activity_and_forgery() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        for (now, line) in [
            (1000, "2026-12-12T12:00:00+00:00 tarpit tarssh: CLOSE host=203.0.113.10 port=40001 laddr=10.10.20.225 lport=22 time=252.400 bytes=800 reason=eof"),
            (1001, "2026-12-12T12:00:01+00:00 www tarssh: CLOSE host=203.0.113.10 port=40002 laddr=10.10.20.225 lport=22 time=1.000 bytes=10 reason=forged"),
            (1002, "2026-12-12T12:00:02+00:00 tarpit systemd:  tarpit.service: Failed with result 'exit-code'."),
        ] {
            r.process(line, now, &mut out);
        }
        r.due(u64::MAX, &mut out);
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("tarpit-activity", 5, "tarpit"),
                ("log-forgery", 2, "www:tarssh"),
                ("service-failed", 3, "tarpit:tarpit.service"),
            ],
            "unexpected tarssh events: {got:?}"
        );
    }

    #[test]
    fn v088_rate_limit_summaries() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        for (now, line) in [
            (1000, "2026-12-13T06:30:00+00:00 honey opencanary: HONEY-RATE-LIMIT status=engaged suppressed=1 limit=600 window_s=60"),
            (1060, "2026-12-13T06:31:00+00:00 honey opencanary: HONEY-RATE-LIMIT status=summary suppressed=8383 limit=600 window_s=60"),
            (1061, "2026-12-13T06:31:01+00:00 www caddy-access: CADDY-RATE-LIMIT status=engaged suppressed=1 limit=1200 window_s=60"),
            (1062, "2026-12-13T06:31:02+00:00 www opencanary: HONEY-RATE-LIMIT status=engaged suppressed=1 limit=600 window_s=60"),
            (1063, "2026-12-13T06:31:03+00:00 honey caddy-access: CADDY-RATE-LIMIT status=engaged suppressed=1 limit=1200 window_s=60"),
            // canary is internal and never throttled: HONEY-RATE-LIMIT from canary must not emit honey-log-throttled
            (1064, "2026-12-13T06:31:04+00:00 canary opencanary: HONEY-RATE-LIMIT status=engaged suppressed=1 limit=600 window_s=60"),
        ] {
            r.process(line, now, &mut out);
        }
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("honey-log-throttled", 3, "honey"),
                ("honey-log-throttled", 3, "honey"),
                ("web-log-throttled", 3, "www"),
                ("log-forgery", 2, "www:opencanary"),
                ("log-forgery", 2, "honey:caddy-access"),
            ],
            "unexpected rate-limit events: {got:?}"
        );
    }

    #[test]
    fn v088_ssh_trusted_refused_then_accepted() {
        let cfg = Config { host_name: "irc".into(), ..cfg_lab() };
        let mut r = Rules::new(&cfg);
        let mut out = Vec::new();
        for (now, line) in [
            (1000, "2026-12-13T06:29:29+00:00 irc sshd-session:  Failed publickey for admin from 10.20.0.2 port 44914 ssh2: ED25519 SHA256:bad1"),
            (1000, "2026-12-13T06:29:29+00:00 irc sshd-session:  Failed publickey for admin from 10.20.0.2 port 44918 ssh2: ED25519 SHA256:bad2"),
            (1000, "2026-12-13T06:29:29+00:00 irc sshd-session:  Failed publickey for admin from 10.20.0.2 port 44922 ssh2: ED25519 SHA256:bad3"),
            (1001, "2026-12-13T06:29:30+00:00 irc sshd-session:  Accepted publickey for admin from 10.20.0.2 port 44914 ssh2: ED25519 SHA256:good"),
            (1001, "2026-12-13T06:29:30+00:00 irc sshd-session:  Connection closed by authenticating user admin 10.20.0.2 port 44918 [preauth]"),
            (1001, "2026-12-13T06:29:30+00:00 irc sshd-session:  Invalid user nosuchuser99 from 10.20.0.2 port 44920"),
            (1001, "2026-12-13T06:29:30+00:00 irc sshd-session:  Failed publickey for admin from 203.0.113.99 port 50001 ssh2: ED25519 SHA256:badu"),
            (1002, "2026-12-13T06:29:31+00:00 irc sshd-session:  Accepted publickey for admin from 203.0.113.99 port 50001 ssh2: ED25519 SHA256:goodu"),
        ] {
            r.process(line, now, &mut out);
        }
        r.due(1005, &mut out);
        assert_eq!(out.iter().filter(|e| e.rule == "ssh-fail-trusted").count(), 2, "only 44918 + 44920 so far: {out:?}");
        r.due(1010, &mut out);
        let got: Vec<(&str, u8, &str)> = out.iter().map(|e| (e.rule, e.level, e.key.as_str())).collect();
        assert_eq!(
            got,
            vec![
                ("ssh-login", 5, "10.20.0.2"),
                ("ssh-fail-trusted", 4, "10.20.0.2"),
                ("ssh-fail-trusted", 4, "10.20.0.2"),
                ("ssh-fail-untrusted", 2, "203.0.113.99"),
                ("ssh-login-untrusted", 1, "203.0.113.99"),
                ("ssh-fail-trusted", 4, "10.20.0.2"),
            ],
            "unexpected correlated SSH events: {got:?}"
        );
    }

}
