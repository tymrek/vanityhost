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
    level: u8,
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
            level: 0,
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
                return; // already acknowledged/reported and not getting worse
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
        }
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
            for (ev, _) in self.batch.drain(..) {
                self.suppressed.insert((ev.rule, ev.key), (3, until));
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
    #[test]
    fn runbook_anchor() {
        assert_eq!(super::runbook("canary-hit"), "docs/runbook.md#canary-hit");
        assert_eq!(super::runbook("host-silence"), "docs/runbook.md#host-silence");
    }
}
