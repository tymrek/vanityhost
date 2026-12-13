use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    /// Directory written by rsyslog: <dir>/<host>/<program>.log
    pub log_dir: String,
    /// Hourly/daily summaries for the nightly Ollama digest (pulled by crash via rrsync).
    pub out_dir: String,
    /// Small state files (current level).
    pub state_dir: String,
    pub secrets: String,
    /// Sources treated as "us" (home IP, WireGuard net, backnet). No built-in list since
    /// 0.4.1: only what defcon.toml says is trusted.
    pub trusted: Vec<String>,
    /// Internal ranges (backnet, honeynet, WireGuard): a canary hit from one is DEFCON 1.
    pub internal: Vec<String>,
    /// Container ranges (backnet, honeynet): a unicast FWD-DROP from one is DEFCON 2.
    pub containers: Vec<String>,
    pub silence_minutes: u64,
    pub batch_minutes: u64,
    pub suppress_hours: u64,
    pub d2_repeat_minutes: u64,
    pub d2_escalate_minutes: u64,
    pub d1_repeat_minutes: u64,
    pub ack_poll_seconds: u64,
    pub keep_days: u64,
    /// Substrings (lowercase) in a request URI that mark it as a probe.
    pub attack_paths: Vec<String>,
    /// User-Agent substrings (lowercase) for well-behaved crawlers.
    pub crawlers: Vec<String>,
    /// Destination ports the honeypot may legitimately reach (DNS, NTP).
    pub honey_out_ignore_ports: Vec<u16>,
    pub thresholds: Thresholds,
    /// Hosts that must be heard from (any line, heartbeats included), with the
    /// allowed silence in minutes. A host quiet for longer pages DEFCON 2.
    pub expect_hosts: BTreeMap<String, u64>,
    /// The backup pull user on the host (vanityhost 11-backup): its completed SSH sessions
    /// are the pulls; none for backup_overdue_hours is backup-overdue (DEFCON 3, at twice
    /// that DEFCON 2). "" = no backup, no rule.
    pub backup_pull_user: String,
    pub backup_overdue_hours: f64,
    /// Accounts vanityhost itself creates (0.5.0; rendered from the host config, never
    /// hand-kept). A useradd matching host, name, UID range, home and shell is DEFCON 4
    /// user-added-expected; anything else stays DEFCON 2 user-added. Empty by default.
    pub expected_accounts: Vec<ExpectedAccount>,
    /// Privileged-group memberships the phases add (usermod -aG): not user-modified.
    pub expected_groups: Vec<ExpectedGroup>,
    /// Groups whose new members page DEFCON 2 user-modified (unless in expected_groups).
    pub privileged_groups: Vec<String>,
    /// The sudo use vanityhost itself expects (0.6.0; rendered from the host config): any
    /// other sudo that ran is DEFCON 2 sudo-unexpected. root is never unexpected. Empty by
    /// default: then every non-root sudo is unexpected.
    pub expected_sudo: Vec<ExpectedSudo>,
    /// 0.6.0 (SR-15): programs that log but carry no security signal. Any program neither
    /// handled by a rule (rules::HANDLED_PROGRAMS) nor listed here is unknown-log-program.
    /// Entries are a program name (ignored from every host) or "host:program" (0.7.1, SR-33:
    /// only from that host, e.g. "honey:honey-untrusted").
    pub ignore_programs: Vec<String>,
    /// logmon's own log-source name (0.7.1, SR-33): defcon's own lines are dropped only from
    /// this host; a "defcon" line from any other host is input like any other.
    pub self_name: String,
    /// GIDs whose use pages like GID 0 (0.7.1, SR-06/07): a group created or moved onto one,
    /// an account's primary group set to one. Debian's static root 0, adm 4, disk 6, kmem 15,
    /// sudo 27, shadow 42, staff 50; add dynamic ones (incus-admin) per host.
    pub privileged_gids: Vec<u32>,
    /// The container bridges (0.7.1, SR-34): an IPv6 FWD-DROP that came in on one of them (or
    /// on a veth port of one) is a container, whatever its address (the bridges have no IPv6).
    pub bridges: Vec<String>,
    /// The host's own log-source name (srchost.json, [host].hostname): the only source a disk
    /// CLEAR is accepted from (0.5.0). "" = no CLEAR is ever accepted.
    pub host_name: String,
    /// disk-check-overdue: no vh-disk line from host_name for this long is DEFCON 3, three
    /// times as long DEFCON 2. 0 = disk checks not installed, no rule.
    pub disk_overdue_minutes: u64,
    /// updates-check-overdue: no vh-updates line from host_name for this long is DEFCON 3,
    /// twice as long DEFCON 2 (0.5.1). 0 = container updates not installed, no rule.
    pub updates_overdue_hours: u64,
    /// aide-overdue (0.7.0): no vh-aide line from host_name for this long is DEFCON 3,
    /// twice as long DEFCON 2 (0 = off: 14-integrity not installed)
    pub aide_overdue_hours: u64,
    /// 0.8.1 (source binding): program name -> the senders (logmon's source names) allowed to
    /// log under it; "@host" = host_name. A line from any other sender raises nothing under
    /// that program's rules (unknown-log-program instead). Rendered by vanityhost; a program
    /// not listed is bound only if it is one of rules::HOST_PROGRAMS (to host_name).
    pub program_sources: BTreeMap<String, Vec<String>>,
    /// 0.8.2: the internal canary's log-source name (its OpenCanary lines are canary-hit, DEFCON
    /// 1, never honeypot rules). Rendered from the config; "canary" by default.
    pub canary_name: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct ExpectedAccount {
    pub host: String,
    pub name: String,
    pub uid_min: u32,
    pub uid_max: u32,
    pub home: String,
    pub shell: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct ExpectedGroup {
    pub host: String,
    pub name: String,
    pub group: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct ExpectedSudo {
    pub host: String,
    pub user: String,
    /// The command paths (COMMAND's first word) this user may run; empty = any.
    #[serde(default)]
    pub commands: Vec<String>,
}

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct Thresholds {
    pub scanner_per_ip_10m: usize,
    pub telescope_global_1m: usize,
    pub web_4xx_per_ip_5m: usize,
    pub web_probe_per_ip_10m: usize,
    pub web_5xx_global_5m: usize,
    pub honey_logins_per_ip_10m: usize,
    /// Dropped port-53 packets to ns per minute (firewall now only admits Hurricane Electric).
    pub dns_drops_per_min: usize,
    /// REFUSED / rate-limited answers from BIND per minute (backup signal if traffic gets through).
    pub dns_refused_per_min: usize,
    /// Non-SYN TCP FWD-DROP packets from one internal/container source in 5 min -> DEFCON 3
    /// `internal-stale-burst` (ACK/FIN/RST stealth scan guard; normal snapshot freezes produce ~5-30).
    pub internal_stale_per_ip_5m: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            scanner_per_ip_10m: 200,
            // nft logs the telescope at 20/s = 1200/min; ~1000 means the limiter is saturated.
            telescope_global_1m: 1000,
            web_4xx_per_ip_5m: 60,
            web_probe_per_ip_10m: 15,
            web_5xx_global_5m: 20,
            honey_logins_per_ip_10m: 25,
            dns_drops_per_min: 300,
            dns_refused_per_min: 200,
            internal_stale_per_ip_5m: 100,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        Config {
            log_dir: "/var/log/remote".into(),
            out_dir: "/var/spool/logmon/defcon".into(),
            state_dir: "/var/lib/defcon".into(),
            secrets: "/etc/defcon/secrets.toml".into(),
            trusted: Vec::new(),
            internal: Vec::new(),
            containers: Vec::new(),
            silence_minutes: 15,
            batch_minutes: 15,
            suppress_hours: 6,
            d2_repeat_minutes: 30,
            d2_escalate_minutes: 60,
            d1_repeat_minutes: 5,
            ack_poll_seconds: 30,
            keep_days: 30,
            backup_pull_user: String::new(),
            backup_overdue_hours: 36.0,
            expected_accounts: Vec::new(),
            expected_groups: Vec::new(),
            expected_sudo: Vec::new(),
            ignore_programs: Vec::new(),
            self_name: "logmon".into(),
            privileged_gids: vec![0, 4, 6, 15, 27, 42, 50],
            bridges: s(&["incusbr0", "honeynet"]),
            host_name: String::new(),
            program_sources: BTreeMap::new(),
            canary_name: "canary".into(),
            disk_overdue_minutes: 0,
            updates_overdue_hours: 0,
            aide_overdue_hours: 0,
            privileged_groups: s(&["sudo", "root", "shadow", "adm", "incus", "incus-admin", "lxd", "docker", "disk", "wheel"]),
            attack_paths: s(&[
                "wp-login", "wp-admin", "xmlrpc.php", "/.env", "/.git", "phpmyadmin", "/cgi-bin",
                "../", "%2e%2e", "/etc/passwd", "/vendor/phpunit", "/boaform", "/actuator",
                "/.aws", "/config.json", "/server-status", "/shell", "eval-stdin", "/hnap1",
                "/owa/", "/autodiscover", "/.ds_store", "/solr/", "/console", "/manager/html",
                "jndi:", "${", "<script", "union select", "/.svn", "/backup", ".sql",
            ]),
            crawlers: s(&[
                "googlebot", "bingbot", "duckduckbot", "applebot", "yandexbot", "baiduspider",
                "facebookexternalhit", "linkedinbot", "twitterbot", "discordbot", "slurp",
            ]),
            honey_out_ignore_ports: vec![53, 123],
            thresholds: Thresholds::default(),
            expect_hosts: ["irc", "www", "ns", "znc", "honey"].iter().map(|h| (h.to_string(), 15)).collect(),
        }
    }
}

#[derive(Deserialize, Clone)]
pub struct Secrets {
    pub discord_token: String,
    pub discord_channel: String,
    pub discord_user: String,
    pub ntfy_url: String,
}

pub fn load<T: for<'de> Deserialize<'de>>(path: &str) -> Result<T, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    toml::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

#[derive(Clone)]
pub struct Net {
    addr: u32,
    mask: u32,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let (a, bits) = match s.split_once('/') {
            Some((a, b)) => (a, b.parse::<u32>().ok()?),
            None => (s, 32),
        };
        let ip: Ipv4Addr = a.trim().parse().ok()?;
        if bits > 32 {
            return None;
        }
        let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
        Some(Net { addr: u32::from(ip) & mask, mask })
    }
}

#[derive(Clone)]
pub struct NetList(pub Vec<Net>);

impl NetList {
    pub fn contains(&self, ip: &str) -> bool {
        match ip.parse::<Ipv4Addr>() {
            Ok(ip) => {
                let v = u32::from(ip);
                self.0.iter().any(|n| v & n.mask == n.addr)
            }
            Err(_) => false,
        }
    }
}
