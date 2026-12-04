mod config;
mod engine;
mod notify;
mod rules;
mod tail;
mod util;

use config::{Config, Secrets};
use rules::{Ev, Rules};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::BufRead;
use std::time::Duration;

const USAGE: &str = "\
defcon — log monitor with DEFCON-level alerting

USAGE:
  defcon [--config FILE] [--dry-run] [--test LEVEL]
  defcon [--config FILE] --replay LOGFILE

  --config FILE   settings (default /etc/defcon/defcon.toml; built-in defaults if absent)
  --dry-run       print alerts to stdout instead of sending them
  --test LEVEL    inject a fake DEFCON LEVEL (1-3) event at startup, then run normally
  --replay FILE   run the rules over an existing log (rsyslog Line format) and report; sends nothing
";

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut cfg_path, mut dry, mut test, mut replay) = ("/etc/defcon/defcon.toml".to_string(), false, None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => cfg_path = args.next().unwrap_or_else(|| die("--config needs a path")),
            "--dry-run" => dry = true,
            "--test" => test = args.next().and_then(|v| v.parse::<u8>().ok()).filter(|l| (1..=3).contains(l)),
            "--replay" => replay = args.next(),
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            other => die(&format!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    let cfg: Config = if std::path::Path::new(&cfg_path).exists() {
        config::load(&cfg_path).unwrap_or_else(|e| die(&e))
    } else {
        Config::default()
    };

    if let Some(file) = replay {
        return run_replay(&cfg, &file);
    }

    let secrets: Secrets = config::load(&cfg.secrets).unwrap_or_else(|e| die(&e));
    let n = notify::Notifier::new(secrets, dry);
    let mut rules = Rules::new(&cfg);
    let mut tailer = tail::Tailer::new(&cfg.log_dir);
    let start = util::now();
    let mut engine = engine::Engine::new(&cfg, n, start);
    eprintln!("defcon: watching {}/*/*.log{}", cfg.log_dir, if dry { " (dry run)" } else { "" });

    if let Some(level) = test {
        engine.handle(
            Ev { level, rule: "test", key: "".into(), host: "logmon".into(), text: format!("test alert at DEFCON {level} — react ✅ to clear") },
            start,
        );
    }

    let (mut lines, mut evs) = (Vec::new(), Vec::new());
    let (mut last_line, mut silent, mut last_tick, mut last_prune) = (start, false, 0, start);
    // Per-host dead-man: every expected host starts with a full grace period.
    let mut seen: HashMap<String, u64> = cfg.expect_hosts.keys().map(|h| (h.clone(), start)).collect();
    let mut quiet: HashSet<String> = HashSet::new();
    let mut last_host_check = start;
    // backup-overdue: the last completed pull (a "backup-pull" event); defcon's start counts as one
    let (mut last_pull, mut pull_alerted) = (start, 0u8);
    loop {
        let now = util::now();
        lines.clear();
        tailer.poll(&mut lines);
        lines.retain(|l| !rules::split(l).is_some_and(|p| rules::own(&p)));
        if !lines.is_empty() {
            last_line = now;
            if silent {
                silent = false;
                eprintln!("defcon: logs flowing again");
            }
        }
        for l in &lines {
            if let Some(parts) = rules::split(l) {
                match seen.get_mut(parts.host) {
                    Some(t) => *t = now,
                    None => {
                        seen.insert(parts.host.to_string(), now);
                    }
                }
            }
            rules.process(l, now, &mut evs);
        }
        if let Some(e) = evs.iter().find(|e| e.rule == "backup-pull") {
            // DEFCON 5 events print nothing; one line per pull (once a day) shows the rule works
            eprintln!("defcon: backup pull seen: {}", e.text);
            if pull_alerted != 0 {
                eprintln!("defcon: backup pulls again");
            }
            (last_pull, pull_alerted) = (now, 0);
        }
        if now >= last_host_check + 30 {
            last_host_check = now;
            if let Some(ev) = backup_overdue(&cfg, now, last_pull, &mut pull_alerted) {
                evs.push(ev);
            }
            for (host, mins) in &cfg.expect_hosts {
                let last = seen.get(host).copied().unwrap_or(start);
                if now > last + mins * 60 {
                    if quiet.insert(host.clone()) {
                        evs.push(Ev {
                            level: 2,
                            rule: "host-silence",
                            key: host.clone(),
                            host: host.clone(),
                            text: format!(
                                "no log lines or heartbeats from {host} for {} min: container down, rsyslog stopped, or someone went dark",
                                (now - last) / 60
                            ),
                        });
                    }
                } else if quiet.remove(host) {
                    eprintln!("defcon: {host} is logging again");
                }
            }
        }
        if !silent && now > last_line + cfg.silence_minutes * 60 {
            silent = true;
            evs.push(Ev {
                level: 2,
                rule: "log-silence",
                key: "".into(),
                host: "logmon".into(),
                text: format!("no log lines received for {} min — rsyslog, the network or an attacker has stopped logging", cfg.silence_minutes),
            });
        }
        for ev in evs.drain(..) {
            engine.handle(ev, now);
        }
        if now != last_tick {
            engine.tick(now);
            last_tick = now;
        }
        if now > last_prune + 60 {
            rules.prune(now);
            last_prune = now;
        }
        if lines.is_empty() {
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// backup-overdue: DEFCON 3 once no pull completed for backup_overdue_hours, DEFCON 2 once
/// at twice that; each at most once until the next pull.
fn backup_overdue(cfg: &Config, now: u64, last_pull: u64, alerted: &mut u8) -> Option<Ev> {
    if cfg.backup_pull_user.is_empty() || cfg.backup_overdue_hours <= 0.0 {
        return None;
    }
    let limit = (cfg.backup_overdue_hours * 3600.0) as u64;
    let age = now.saturating_sub(last_pull);
    let level = if age > 2 * limit { 2 } else if age > limit { 3 } else { return None };
    if *alerted != 0 && *alerted <= level {
        return None;
    }
    *alerted = level;
    Some(Ev {
        level,
        rule: "backup-overdue",
        key: cfg.backup_pull_user.clone(),
        host: "logmon".into(),
        text: format!(
            "no backup pull by {} for {:.1} h (limit {} h): the puller is off, can't reach the host, or pulls fail",
            cfg.backup_pull_user,
            age as f64 / 3600.0,
            cfg.backup_overdue_hours
        ),
    })
}

fn run_replay(cfg: &Config, file: &str) {
    let f = std::fs::File::open(file).unwrap_or_else(|e| die(&format!("{file}: {e}")));
    let mut rules = Rules::new(cfg);
    let mut evs = Vec::new();
    let mut counts: BTreeMap<(u8, &'static str), u64> = BTreeMap::new();
    let mut shown = 0;
    for line in std::io::BufReader::new(f).lines().map_while(Result::ok) {
        let ts = rules::split(&line).and_then(|l| util::parse_rfc3339(l.ts)).unwrap_or(0);
        rules.process(&line, ts, &mut evs);
        for ev in evs.drain(..) {
            *counts.entry((ev.level, ev.rule)).or_default() += 1;
            if ev.level <= 3 && shown < 200 {
                shown += 1;
                println!("DEFCON {} {:<20} {:<16} {}", ev.level, ev.rule, ev.key, ev.text);
            }
        }
    }
    println!("\nlevel  rule                 count");
    for ((lvl, rule), c) in counts {
        println!("{lvl:>5}  {rule:<20} {c}");
    }
}

fn die(msg: &str) -> ! {
    eprintln!("defcon: {msg}");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backup_overdue_levels() {
        let cfg = Config { backup_pull_user: "vhbackup".into(), backup_overdue_hours: 1.0, ..Config::default() };
        let mut a = 0u8;
        assert!(backup_overdue(&cfg, 3600, 0, &mut a).is_none(), "at the limit: not yet");
        let e = backup_overdue(&cfg, 3601, 0, &mut a).unwrap();
        assert_eq!((e.rule, e.level, e.key.as_str()), ("backup-overdue", 3, "vhbackup"));
        assert!(backup_overdue(&cfg, 5000, 0, &mut a).is_none(), "DEFCON 3 once");
        assert_eq!(backup_overdue(&cfg, 7201, 0, &mut a).unwrap().level, 2);
        assert!(backup_overdue(&cfg, 9000, 0, &mut a).is_none(), "DEFCON 2 once");
        let off = Config::default();
        assert!(backup_overdue(&off, 1_000_000, 0, &mut 0).is_none(), "no pull user: no rule");
    }
}
