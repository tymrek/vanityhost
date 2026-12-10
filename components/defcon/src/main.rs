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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Set by SIGTERM/SIGINT (systemd's stop): the loop saves the tail positions and exits, so a
/// line handled in the last second isn't scored again after the restart (0.5.0).
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_sig: i32) {
    STOP.store(true, Ordering::SeqCst);
}

fn catch_stop_signals() {
    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    // SIGINT 2, SIGTERM 15 (Linux); the handler only sets an atomic flag
    unsafe {
        signal(2, on_stop);
        signal(15, on_stop);
    }
}

const USAGE: &str = "\
defcon — log monitor with DEFCON-level alerting

USAGE:
  defcon [--config FILE] [--dry-run] [--test LEVEL]
  defcon [--config FILE] --replay LOGFILE

  --config FILE   settings (default /etc/defcon/defcon.toml; built-in defaults if absent)
  --dry-run       print alerts to stdout instead of sending them
  --test LEVEL    inject a fake DEFCON LEVEL (1-3) event at startup, then run normally
  --replay FILE   run the rules over an existing log (rsyslog Line format) and report; sends nothing
  --programs      print the programs a rule handles and the configured ignore_programs, then exit
";

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut cfg_path, mut dry, mut test, mut replay) = ("/etc/defcon/defcon.toml".to_string(), false, None, None);
    let mut programs = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => cfg_path = args.next().unwrap_or_else(|| die("--config needs a path")),
            "--dry-run" => dry = true,
            "--test" => test = args.next().and_then(|v| v.parse::<u8>().ok()).filter(|l| (1..=3).contains(l)),
            "--replay" => replay = args.next(),
            "--programs" => programs = true,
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

    if programs {
        // SR-15: what defcon knows, for vanityhost's self-test (tests/passive/50-defcon.sh)
        for p in rules::HANDLED_PROGRAMS {
            println!("handled {p}");
        }
        for p in &cfg.ignore_programs {
            println!("ignored {p}");
        }
        // 0.8.1: the senders each trusted program name is bound to ("-": nobody may)
        let r = Rules::new(&cfg);
        for p in rules::HANDLED_PROGRAMS {
            if let Some(v) = r.bound(p) {
                println!("bound {p} {}", if v.is_empty() { "-".to_string() } else { v.join(" ") });
            }
        }
        return;
    }
    if let Some(file) = replay {
        return run_replay(&cfg, &file);
    }

    let secrets: Secrets = config::load(&cfg.secrets).unwrap_or_else(|e| die(&e));
    let n = notify::Notifier::new(secrets, dry);
    let mut rules = Rules::new(&cfg);
    // positions persist in state_dir: a restart resumes where it stopped (0.5.0)
    let mut tailer = tail::Tailer::new(&cfg.log_dir).with_offsets(&format!("{}/offsets.json", cfg.state_dir));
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
    // disk-check-overdue: the last vh-disk line from the host; defcon's start counts as one
    let mut disk_alerted = 0u8;
    let mut updates_alerted = 0u8;
    let mut aide_alerted = 0u8;
    catch_stop_signals();
    loop {
        if STOP.load(Ordering::SeqCst) {
            tailer.save(true);
            eprintln!("defcon: stopping: positions saved");
            return;
        }
        let now = util::now();
        lines.clear();
        tailer.poll(&mut lines);
        lines.retain(|l| !rules::split(l).is_some_and(|p| rules::own(&p, &cfg.self_name)));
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
        rules.due(now, &mut evs);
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
            if let Some(ev) = disk_overdue(&cfg, now, rules.last_disk.unwrap_or(start).max(start), &mut disk_alerted) {
                evs.push(ev);
            }
            if let Some(ev) = updates_overdue(&cfg, now, rules.last_updates.unwrap_or(start).max(start), &mut updates_alerted) {
                evs.push(ev);
            }
            if let Some(ev) = aide_overdue(&cfg, now, rules.last_aide.unwrap_or(start).max(start), &mut aide_alerted) {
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
        // a DEFCON 1-3 event or a clear: save at once (not after the 1 s throttle), so not even a
        // crash repeats it; only DEFCON 4-5 lines of the last second may be counted twice
        let notable = evs.iter().any(|e| e.level <= 3) || !rules.clears.is_empty();
        for ev in evs.drain(..) {
            engine.handle(ev, now);
        }
        for (rule, key, text) in rules.clears.drain(..) {
            engine.clear(rule, &key, &text, now);
        }
        // only after the lines read are handled: a restart re-reads, never skips
        tailer.save(notable);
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

/// disk-check-overdue: DEFCON 3 once no vh-disk line came from the host for
/// disk_overdue_minutes, DEFCON 2 at three times that; each once until lines come again.
fn disk_overdue(cfg: &Config, now: u64, last: u64, alerted: &mut u8) -> Option<Ev> {
    if cfg.disk_overdue_minutes == 0 {
        return None;
    }
    let limit = cfg.disk_overdue_minutes * 60;
    let age = now.saturating_sub(last);
    let level = if age > 3 * limit { 2 } else if age > limit { 3 } else {
        if *alerted != 0 {
            eprintln!("defcon: disk checks reporting again");
        }
        *alerted = 0;
        return None;
    };
    if *alerted != 0 && *alerted <= level {
        return None;
    }
    *alerted = level;
    Some(Ev {
        level,
        rule: "disk-check-overdue",
        key: String::new(),
        host: cfg.host_name.clone(),
        text: format!("no vh-disk line from {} for {} min: vh-diskcheck.timer stopped, or the host's forwarding broke", cfg.host_name, age / 60),
    })
}

/// updates-check-overdue (0.5.1): DEFCON 3 once no vh-updates line came from the host for
/// updates_overdue_hours, DEFCON 2 at twice that; each once until lines come again.
fn updates_overdue(cfg: &Config, now: u64, last: u64, alerted: &mut u8) -> Option<Ev> {
    if cfg.updates_overdue_hours == 0 {
        return None;
    }
    let limit = cfg.updates_overdue_hours * 3600;
    let age = now.saturating_sub(last);
    let level = if age > 2 * limit { 2 } else if age > limit { 3 } else {
        if *alerted != 0 {
            eprintln!("defcon: container updates reporting again");
        }
        *alerted = 0;
        return None;
    };
    if *alerted != 0 && *alerted <= level {
        return None;
    }
    *alerted = level;
    Some(Ev {
        level,
        rule: "updates-check-overdue",
        key: String::new(),
        host: cfg.host_name.clone(),
        text: format!("no vh-updates line from {} for {} h: vh-ct-update.timer stopped, or the host's forwarding broke", cfg.host_name, age / 3600),
    })
}

/// aide-overdue (0.7.0): DEFCON 3 once no vh-aide line came from the host for
/// aide_overdue_hours, DEFCON 2 at twice that; each once until lines come again.
fn aide_overdue(cfg: &Config, now: u64, last: u64, alerted: &mut u8) -> Option<Ev> {
    if cfg.aide_overdue_hours == 0 {
        return None;
    }
    let limit = cfg.aide_overdue_hours * 3600;
    let age = now.saturating_sub(last);
    let level = if age > 2 * limit { 2 } else if age > limit { 3 } else {
        *alerted = 0;
        return None;
    };
    if *alerted != 0 && *alerted <= level {
        return None;
    }
    *alerted = level;
    Some(Ev {
        level,
        rule: "aide-overdue",
        key: String::new(),
        host: cfg.host_name.clone(),
        text: format!("no vh-aide line from {} for {} h: vh-aide.timer stopped, AIDE hangs, or the host's forwarding broke", cfg.host_name, age / 3600),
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
        rules.due(ts, &mut evs);
        for (rule, key, _) in rules.clears.drain(..) {
            println!("CLEAR    {rule:<20} {key}");
        }
        for ev in evs.drain(..) {
            *counts.entry((ev.level, ev.rule)).or_default() += 1;
            if ev.level <= 3 && shown < 200 {
                shown += 1;
                println!("DEFCON {} {:<20} {:<16} {}", ev.level, ev.rule, ev.key, ev.text);
            }
        }
    }
    rules.due(u64::MAX, &mut evs);
    for ev in evs.drain(..) {
        *counts.entry((ev.level, ev.rule)).or_default() += 1;
        if ev.level <= 3 && shown < 200 {
            shown += 1;
            println!("DEFCON {} {:<20} {:<16} {}", ev.level, ev.rule, ev.key, ev.text);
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
    #[test]
    fn updates_overdue_levels() {
        let cfg = Config { host_name: "irc".into(), updates_overdue_hours: 36, ..Config::default() };
        let h = 3600u64;
        let mut a = 0u8;
        assert!(updates_overdue(&cfg, 36 * h, 0, &mut a).is_none());
        assert_eq!(updates_overdue(&cfg, 36 * h + 1, 0, &mut a).unwrap().level, 3);
        assert!(updates_overdue(&cfg, 50 * h, 0, &mut a).is_none(), "DEFCON 3 once");
        assert_eq!(updates_overdue(&cfg, 72 * h + 1, 0, &mut a).unwrap().level, 2);
        assert!(updates_overdue(&cfg, 80 * h, 80 * h - 10, &mut a).is_none(), "reporting again: reset");
        assert_eq!(a, 0);
        assert!(updates_overdue(&Config::default(), 1_000_000_000, 0, &mut 0).is_none(), "not installed: no rule");
    }

    #[test]
    fn disk_overdue_levels() {
        let cfg = Config { host_name: "irc".into(), disk_overdue_minutes: 60, ..Config::default() };
        let mut a = 0u8;
        assert!(disk_overdue(&cfg, 3600, 0, &mut a).is_none());
        assert_eq!(disk_overdue(&cfg, 3601, 0, &mut a).unwrap().level, 3);
        assert!(disk_overdue(&cfg, 5000, 0, &mut a).is_none(), "DEFCON 3 once");
        assert_eq!(disk_overdue(&cfg, 3 * 3600 + 1, 0, &mut a).unwrap().level, 2);
        assert!(disk_overdue(&cfg, 4 * 3600, 4 * 3600 - 10, &mut a).is_none(), "reporting again: reset");
        assert_eq!(a, 0);
        assert!(disk_overdue(&Config::default(), 1_000_000, 0, &mut 0).is_none(), "not installed: no rule");
    }
}
