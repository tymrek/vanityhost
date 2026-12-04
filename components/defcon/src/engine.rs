//! Incident lifecycle: aggregation, batching, paging, repeats, escalation, ✅ acknowledgment.

use crate::config::Config;
use crate::notify::{Mention, Notifier};
use crate::rules::Ev;
use crate::util::{date_string, sanitize};
use serde_json::json;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;

type Key = (&'static str, String);

/// Every alert names its runbook entry: the rule name is the anchor (vanityhost's
/// docs/runbook.md has a section per rule).
pub fn runbook(rule: &str) -> String {
    format!("docs/runbook.md#{rule}")
}

struct Agg {
    level: u8,
    count: u64,
    host: String,
    sample: String,
}

/// A repeat that pages nobody (an open incident, or a suppressed key) is still counted, and
/// the count is written to the journal so a detection is never silent: the first repeat at
/// once, then at most one line a minute per key with the running total (a flood of repeats
/// from one scanner must not flood the journal or logmon's snapshots).
const COUNTED_EVERY: u64 = 60;

struct Counted {
    total: u64,
    logged: u64,
    last_log: u64,
    level: u8,
    state: String,
}

struct Incident {
    level: u8,
    first: u64,
    last: u64,
    count: u64,
    host: String,
    text: String,
    msgs: Vec<String>,
    last_sent: u64,
    last_poll: u64,
    escalated: bool,
}

pub struct Engine {
    cfg: Config,
    n: Notifier,
    hour: u64,
    hourly: HashMap<Key, Agg>,
    batch: Vec<(Ev, u64)>,
    batch_since: u64,
    last_d3: u64,
    incidents: HashMap<Key, Incident>,
    suppressed: HashMap<Key, (u8, u64)>,
    counted: HashMap<Key, Counted>,
    level: u8,
    #[cfg(test)]
    noted: Vec<String>,
}

impl Engine {
    pub fn new(cfg: &Config, n: Notifier, now: u64) -> Self {
        let _ = fs::create_dir_all(&cfg.out_dir);
        let _ = fs::create_dir_all(&cfg.state_dir);
        Engine {
            cfg: cfg.clone(),
            n,
            hour: now / 3600,
            hourly: HashMap::new(),
            batch: Vec::new(),
            batch_since: now,
            last_d3: 0,
            incidents: HashMap::new(),
            suppressed: HashMap::new(),
            counted: HashMap::new(),
            level: 0,
            #[cfg(test)]
            noted: Vec::new(),
        }
    }

    pub fn handle(&mut self, ev: Ev, now: u64) {
        let key: Key = (ev.rule, ev.key.clone());
        let a = self.hourly.entry(key.clone()).or_insert(Agg { level: ev.level, count: 0, host: ev.host.clone(), sample: ev.text.clone() });
        a.count += 1;
        a.level = a.level.min(ev.level);
        if ev.level >= 4 {
            return;
        }
        if ev.level == 3 {
            self.last_d3 = now;
        }
        if let Some(&(lvl, until)) = self.suppressed.get(&key) {
            if until > now && ev.level >= lvl {
                // already acknowledged/reported and not getting worse: counted, not paged
                let c = self.counted.entry(key.clone()).or_insert(Counted { total: 0, logged: 0, last_log: 0, level: ev.level, state: String::new() });
                c.total += 1;
                c.level = ev.level;
                c.state = format!("suppressed until <t:{until}>");
                self.note_counted(&key, now);
                return;
            }
        }
        if ev.level == 3 {
            if let Some(b) = self.batch.iter_mut().find(|(b, _)| b.rule == ev.rule && b.key == ev.key) {
                b.1 += 1;
            } else {
                if self.batch.is_empty() {
                    self.batch_since = now;
                }
                self.batch.push((ev, 1));
            }
            return;
        }
        // DEFCON 2 / 1
        let worse;
        {
            let inc = self.incidents.entry(key.clone()).or_insert_with(|| Incident {
                level: ev.level,
                first: now,
                last: now,
                count: 0,
                host: ev.host.clone(),
                text: ev.text.clone(),
                msgs: Vec::new(),
                last_sent: 0,
                last_poll: now,
                escalated: false,
            });
            inc.count += 1;
            inc.last = now;
            worse = ev.level < inc.level || inc.last_sent == 0;
            if ev.level < inc.level {
                inc.level = ev.level;
                inc.text = ev.text.clone();
            }
        }
        if worse {
            self.page(&key, now, false);
        } else {
            let inc = &self.incidents[&key];
            let (total, level) = (inc.count, inc.level);
            let c = self.counted.entry(key.clone()).or_insert(Counted { total: 0, logged: 0, last_log: 0, level, state: String::new() });
            c.total = total;
            c.level = level;
            c.state = "incident open, unacknowledged".into();
            self.note_counted(&key, now);
        }
    }

    /// Journal a counted repeat, rate-limited per key (see COUNTED_EVERY).
    fn note_counted(&mut self, key: &Key, now: u64) {
        let Some(c) = self.counted.get_mut(key) else { return };
        if c.total == c.logged || (c.last_log != 0 && now < c.last_log + COUNTED_EVERY) {
            return;
        }
        c.logged = c.total;
        c.last_log = now;
        let line = format!(
            "defcon: counted DEFCON {} {} key {} (x{}, {}): see docs/runbook.md#counted",
            c.level,
            key.0,
            if key.1.is_empty() { "-".to_string() } else { sanitize(&key.1) },
            c.total,
            c.state
        );
        eprintln!("{line}");
        #[cfg(test)]
        self.noted.push(line);
    }

    fn page(&mut self, key: &Key, now: u64, repeat: bool) {
        let tag = self.n.user_tag();
        let Some(inc) = self.incidents.get_mut(key) else { return };
        let (icon, mention, prio, tags) = match inc.level {
            1 => ("🚨", Mention::Everyone, 5u8, "rotating_light"),
            _ if inc.escalated => ("⚠️", Mention::User, 5u8, "warning"),
            _ => ("⚠️", Mention::User, 4u8, "warning"),
        };
        let who = if inc.level == 1 { "@everyone".to_string() } else { tag };
        let again = if repeat { " (still unacknowledged)" } else { "" };
        let esc = if inc.escalated && inc.level == 2 { " — ESCALATED, open over 1 h" } else { "" };
        let msg = format!(
            "{who} {icon} **DEFCON {}**{again}{esc}\n{}\nrule `{}` · host `{}` · key `{}` · seen {}× since <t:{}:R>\nRunbook: {}\nReact ✅ to acknowledge.",
            inc.level,
            inc.text,
            key.0,
            sanitize(&inc.host),
            if key.1.is_empty() { "-" } else { &key.1 },
            inc.count,
            inc.first,
            runbook(key.0)
        );
        if let Some(id) = self.n.discord(&msg, mention, true) {
            inc.msgs.push(id);
            if inc.msgs.len() > 5 {
                inc.msgs.remove(0);
            }
        }
        let title = format!("DEFCON {} {}", inc.level, key.0);
        self.n.ntfy(&title, &format!("{} [{}x on {}] {} — ack with a check mark in Discord", inc.text, inc.count, inc.host, runbook(key.0)), prio, tags);
        inc.last_sent = now;
    }

    pub fn tick(&mut self, now: u64) {
        // Hourly summaries for the digest.
        if now / 3600 != self.hour {
            self.flush_hourly();
            self.hour = now / 3600;
        }
        // DEFCON 3 batch.
        if !self.batch.is_empty() && now >= self.batch_since + self.cfg.batch_minutes * 60 {
            let mut msg = format!("🟡 **DEFCON 3** — {} notable event(s) since <t:{}:t>\n", self.batch.len(), self.batch_since);
            for (ev, c) in &self.batch {
                let line = format!("• `{}` {} (×{c}, {}) · {}\n", ev.rule, ev.text, sanitize(&ev.host), runbook(ev.rule));
                if msg.len() + line.len() > 1900 {
                    msg.push_str("• …more in the digest\n");
                    break;
                }
                msg.push_str(&line);
            }
            self.n.discord(&msg, Mention::None, false);
            let until = now + self.cfg.suppress_hours * 3600;
            for (ev, n) in self.batch.drain(..) {
                let k = (ev.rule, ev.key);
                let c = self.counted.entry(k.clone()).or_insert(Counted { total: 0, logged: 0, last_log: 0, level: 3, state: String::new() });
                c.total += n;
                c.logged = c.total; // reported in the summary just sent
                self.suppressed.insert(k, (3, until));
            }
        }
        // Open incidents: ack polling, repeats, escalation.
        let keys: Vec<Key> = self.incidents.keys().cloned().collect();
        for key in keys {
            let poll_due = {
                let inc = &self.incidents[&key];
                now >= inc.last_poll + self.cfg.ack_poll_seconds
            };
            if poll_due {
                let acked = {
                    let inc = &self.incidents[&key];
                    inc.msgs.iter().rev().take(3).any(|m| self.n.acked(m))
                };
                if let Some(inc) = self.incidents.get_mut(&key) {
                    inc.last_poll = now;
                }
                if acked {
                    let inc = self.incidents.remove(&key).unwrap();
                    eprintln!("defcon: acknowledged {} {} (level {})", key.0, key.1, inc.level);
                    self.suppressed.insert(key.clone(), (inc.level, now + self.cfg.suppress_hours * 3600));
                    if let Some(c) = self.counted.get_mut(&key) {
                        c.total = c.total.max(inc.count);
                    }
                    self.n.discord(&format!("✅ acknowledged: `{}` {}", key.0, inc.text), Mention::None, false);
                    continue;
                }
            }
            let (due, escalate) = {
                let inc = &self.incidents[&key];
                let every = if inc.level == 1 { self.cfg.d1_repeat_minutes } else { self.cfg.d2_repeat_minutes } * 60;
                let escalate = inc.level == 2 && !inc.escalated && now >= inc.first + self.cfg.d2_escalate_minutes * 60;
                (now >= inc.last_sent + every, escalate)
            };
            if escalate {
                self.incidents.get_mut(&key).unwrap().escalated = true;
            }
            if due || escalate {
                self.page(&key, now, true);
            }
        }
        self.suppressed.retain(|_, &mut (_, until)| until > now);
        // a total that grew within the minute is written once the minute is up
        let due: Vec<Key> = self.counted.iter().filter(|(_, c)| c.total > c.logged && now >= c.last_log + COUNTED_EVERY).map(|(k, _)| k.clone()).collect();
        for k in due {
            self.note_counted(&k, now);
        }
        let (inc, sup) = (&self.incidents, &self.suppressed);
        self.counted.retain(|k, c| (inc.contains_key(k) || sup.contains_key(k)) || c.total > c.logged);
        self.write_level(now);
    }

    /// A verified disk CLEAR (rules.rs checked its source and its MEAS): close only this
    /// (rule, key), wherever it is, then recompute the level from what is still open. Never
    /// sets 5 by itself, never touches another rule: a disk clean-up can't lower a level a
    /// security incident holds. Non-disk rules are refused here too.
    pub fn clear(&mut self, rule: &'static str, key: &str, text: &str, now: u64) {
        if !crate::rules::DISK_RULES.contains(&rule) {
            eprintln!("defcon: refused to clear {rule}: only disk rules clear by themselves");
            return;
        }
        let k: Key = (rule, key.to_string());
        let had = self.incidents.remove(&k).is_some() | self.suppressed.remove(&k).is_some();
        let before = self.batch.len();
        self.batch.retain(|(e, _)| !(e.rule == rule && e.key == key));
        let had = had | (self.batch.len() != before);
        self.counted.remove(&k);
        if !had {
            return; // nothing open: a CLEAR after a restart, or a second one
        }
        eprintln!("defcon: cleared {rule} {key}: {}", sanitize(text));
        self.n.discord(&format!("🟢 recovered: `{rule}` {}", sanitize(text)), Mention::None, false);
        self.write_level(now);
    }

    fn write_level(&mut self, now: u64) {
        let mut lvl = self.incidents.values().map(|i| i.level).min().unwrap_or(5);
        if lvl > 3 && (!self.batch.is_empty() || now < self.last_d3 + 3600) {
            lvl = 3;
        }
        if lvl != self.level {
            self.level = lvl;
            let _ = fs::write(format!("{}/level", self.cfg.state_dir), format!("{lvl}\n"));
            eprintln!("defcon: now DEFCON {lvl}");
        }
    }

    pub fn flush_hourly(&mut self) {
        if self.hourly.is_empty() {
            return;
        }
        let ts = self.hour * 3600;
        let path = format!("{}/defcon-{}.jsonl", self.cfg.out_dir, date_string(ts));
        let mut rows: Vec<_> = self.hourly.drain().collect();
        rows.sort_by(|a, b| a.1.level.cmp(&b.1.level).then(b.1.count.cmp(&a.1.count)));
        match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(mut f) => {
                for ((rule, key), a) in rows {
                    let row = json!({
                        "hour": ts, "rule": rule, "key": key, "level": a.level,
                        "count": a.count, "host": a.host, "sample": a.sample,
                    });
                    let _ = writeln!(f, "{row}");
                }
            }
            Err(e) => eprintln!("defcon: cannot write {path}: {e}"),
        }
        self.expire_old(ts);
    }

    fn expire_old(&self, now: u64) {
        let Ok(rd) = fs::read_dir(&self.cfg.out_dir) else { return };
        let cutoff = date_string(now.saturating_sub(self.cfg.keep_days * 86_400));
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(d) = name.strip_prefix("defcon-").and_then(|s| s.strip_suffix(".jsonl")) {
                if d < cutoff.as_str() {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secrets;

    fn engine() -> Engine {
        let s = Secrets { discord_token: String::new(), discord_channel: String::new(), discord_user: String::new(), ntfy_url: String::new() };
        let dir = std::env::temp_dir().join(format!("defcon-test-{}", std::process::id()));
        let cfg = Config { out_dir: dir.join("out").display().to_string(), state_dir: dir.join("state").display().to_string(), ..Config::default() };
        Engine::new(&cfg, Notifier::new(s, true), 1_000_000)
    }
    fn ev(level: u8, rule: &'static str, key: &str) -> Ev {
        Ev { level, rule, key: key.into(), host: "honey".into(), text: "t".into() }
    }

    #[test]
    fn open_incident_repeat_is_counted_and_rate_limited() {
        let mut e = engine();
        e.handle(ev(2, "honeypot-egress", "1.1.1.1"), 1_000_000); // pages
        assert!(e.noted.is_empty());
        for i in 0..1000 {
            e.handle(ev(2, "honeypot-egress", "1.1.1.1"), 1_000_001 + i / 100); // a flood within 10 s
        }
        assert_eq!(e.noted.len(), 1, "a flood writes one line, not {}", e.noted.len());
        assert!(e.noted[0].contains("counted DEFCON 2 honeypot-egress key 1.1.1.1 (x2, incident open"), "{}", e.noted[0]);
        e.tick(1_000_030);
        assert_eq!(e.noted.len(), 1, "no second line within the minute");
        e.tick(1_000_061);
        assert_eq!(e.noted.len(), 2);
        assert!(e.noted[1].contains("(x1001, incident open"), "the minute's line carries the running total: {}", e.noted[1]);
        e.tick(1_000_200);
        assert_eq!(e.noted.len(), 2, "nothing new, nothing written");
        e.handle(ev(2, "honeypot-egress", "1.1.1.1"), 1_000_300);
        assert!(e.noted[2].contains("(x1002,"), "{}", e.noted[2]);
    }

    #[test]
    fn suppressed_repeat_is_counted() {
        let mut e = engine();
        e.suppressed.insert(("internal-blocked", "10.0.0.5".into()), (2, 1_000_000 + 6 * 3600));
        e.handle(ev(2, "internal-blocked", "10.0.0.5"), 1_000_000);
        e.handle(ev(2, "internal-blocked", "10.0.0.5"), 1_000_001);
        assert_eq!(e.noted.len(), 1);
        assert!(e.noted[0].contains("counted DEFCON 2 internal-blocked key 10.0.0.5 (x1, suppressed until <t:"), "{}", e.noted[0]);
        e.tick(1_000_070);
        assert!(e.noted[1].contains("(x2, suppressed"), "{}", e.noted[1]);
        assert!(e.incidents.is_empty(), "a suppressed repeat opens no incident (suppression unchanged)");
    }

    #[test]
    fn disk_clear_closes_only_its_incident_and_recomputes_the_level() {
        let mut e = engine();
        let t = 1_000_000;
        e.handle(ev(2, "disk-space", "/mnt/x"), t);
        e.handle(ev(2, "user-added", "www:evil"), t);
        e.tick(t);
        assert_eq!(e.level, 2);
        e.clear("disk-space", "/mnt/x", "CLEAR run=1 target=/mnt/x metric=bytes pct=10", t + 1);
        assert!(!e.incidents.contains_key(&("disk-space", "/mnt/x".to_string())));
        assert!(e.incidents.contains_key(&("user-added", "www:evil".to_string())), "the security incident stays open");
        assert_eq!(e.level, 2, "a disk clean-up never lowers a level a security incident holds");
        // a non-disk rule is refused, even if asked
        e.clear("user-added", "www:evil", "x", t + 2);
        assert!(e.incidents.contains_key(&("user-added", "www:evil".to_string())));
        // alone, after a DEFCON 3 phase: the level is recomputed (3 for the hour after a DEFCON 3)
        let mut e = engine();
        e.handle(ev(3, "disk-space", "/"), t);
        e.handle(ev(2, "disk-space", "/"), t + 10);
        e.tick(t + 10);
        assert_eq!(e.level, 2);
        e.clear("disk-space", "/", "CLEAR", t + 20);
        assert_eq!(e.level, 3, "recomputed, not set to 5: the DEFCON 3 hour still holds");
        assert!(e.batch.is_empty(), "its pending DEFCON 3 entry went with it");
        e.tick(t + 20 + 3600);
        assert_eq!(e.level, 5);
        // the same alert right after a clear pages again (no suppression left)
        e.handle(ev(2, "disk-space", "/"), t + 4000);
        assert_eq!(e.incidents[&("disk-space", "/".to_string())].last_sent, t + 4000);
    }

    #[test]
    fn routine_events_are_not_counted() {
        let mut e = engine();
        for _ in 0..5 {
            e.handle(ev(4, "scanner", "45.1.2.3"), 1_000_000);
            e.handle(ev(3, "sudo-fail", ""), 1_000_000);
        }
        assert!(e.noted.is_empty(), "DEFCON 4 and a pending DEFCON 3 batch write no counted line");
    }

    #[test]
    fn runbook_anchor() {
        assert_eq!(super::runbook("canary-hit"), "docs/runbook.md#canary-hit");
        assert_eq!(super::runbook("host-silence"), "docs/runbook.md#host-silence");
    }
}
