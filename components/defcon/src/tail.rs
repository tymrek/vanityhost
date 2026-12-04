//! Follows every <dir>/<host>/*.log file, surviving logrotate (rename + new file) and truncation.
//!
//! Positions persist (0.5.0): path -> (inode, offset of the next unread line) in
//! `<state_dir>/offsets.json`, written atomically at most once a second after the lines read
//! have been handled. On start, with that file: a log with the saved inode resumes where it
//! stopped; one rotated while defcon was stopped is finished first from `<log>.1` (the saved
//! inode there: logrotate's delaycompress), then the new file is read from 0; a truncated log
//! or one with no entry is read from 0. Without the file (a fresh install): logs present at
//! start begin at the end, as before (history isn't re-alerted). A restart can re-read at
//! most the last second of lines; it never skips one.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_READ: u64 = 4 << 20;

struct Tailed {
    file: File,
    ino: u64,
    pos: u64,
    partial: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Saved {
    pub ino: u64,
    pub pos: u64,
}

pub struct Tailer {
    dir: PathBuf,
    files: HashMap<PathBuf, Tailed>,
    last_scan: Option<Instant>,
    started: bool,
    /// offsets.json; None: positions aren't kept (--replay, tests)
    offsets: Option<PathBuf>,
    /// loaded at start; consumed by the first scan
    saved: Option<BTreeMap<String, Saved>>,
    last_written: Option<BTreeMap<String, Saved>>,
    last_save: Option<Instant>,
    /// lines read during the first scan (the rest of a file rotated while stopped)
    pending: Vec<String>,
}

impl Tailer {
    pub fn new(dir: &str) -> Self {
        Tailer {
            dir: dir.into(),
            files: HashMap::new(),
            last_scan: None,
            started: false,
            offsets: None,
            saved: None,
            last_written: None,
            last_save: None,
            pending: Vec::new(),
        }
    }

    /// Keep positions in OFFSETS (read now if it exists; an unreadable file is reported and
    /// treated as absent: start at the end, never re-alert all history).
    pub fn with_offsets(mut self, offsets: &str) -> Self {
        let p = PathBuf::from(offsets);
        match fs::read_to_string(&p) {
            Ok(s) => match serde_json::from_str::<BTreeMap<String, Saved>>(&s) {
                Ok(m) => {
                    eprintln!("defcon: resuming {} log(s) from {}", m.len(), p.display());
                    self.last_written = Some(m.clone());
                    self.saved = Some(m);
                }
                Err(e) => eprintln!("defcon: {} unreadable ({e}): starting at the end of every log", p.display()),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("defcon: no {} yet: starting at the end of every log", p.display())
            }
            Err(e) => eprintln!("defcon: cannot read {} ({e}): starting at the end of every log", p.display()),
        }
        self.offsets = Some(p);
        self
    }

    /// The positions now: the next unread line of every followed log.
    pub fn positions(&self) -> BTreeMap<String, Saved> {
        self.files
            .iter()
            .map(|(p, t)| (p.to_string_lossy().into_owned(), Saved { ino: t.ino, pos: t.pos - t.partial.len() as u64 }))
            .collect()
    }

    /// Write offsets.json if positions changed, at most once a second (FORCE: now). Call
    /// after the lines from poll() have been handled.
    pub fn save(&mut self, force: bool) {
        let Some(path) = self.offsets.clone() else { return };
        if !force && self.last_save.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        let now = self.positions();
        if self.last_written.as_ref() == Some(&now) {
            return;
        }
        let tmp = path.with_extension("json.tmp");
        let res = serde_json::to_string(&now)
            .map_err(|e| e.to_string())
            .and_then(|s| fs::write(&tmp, s).map_err(|e| e.to_string()))
            .and_then(|_| fs::rename(&tmp, &path).map_err(|e| e.to_string()));
        match res {
            Ok(()) => self.last_written = Some(now),
            Err(e) => eprintln!("defcon: cannot write {}: {e}", path.display()),
        }
        self.last_save = Some(Instant::now());
    }

    fn open(path: &Path, from_end: bool) -> Option<Tailed> {
        let file = File::open(path).ok()?;
        let md = file.metadata().ok()?;
        let pos = if from_end { md.len() } else { 0 };
        Some(Tailed { file, ino: md.ino(), pos, partial: Vec::new() })
    }

    fn scan(&mut self) {
        let Ok(hosts) = fs::read_dir(&self.dir) else {
            eprintln!("defcon: cannot read {}", self.dir.display());
            return;
        };
        for h in hosts.flatten() {
            if !h.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let Ok(entries) = fs::read_dir(h.path()) else { continue };
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("log") || self.files.contains_key(&p) {
                    continue;
                }
                if self.started {
                    // appeared while running: from the start
                    if let Some(t) = Self::open(&p, false) {
                        self.files.insert(p, t);
                    }
                    continue;
                }
                let Some(saved) = &self.saved else {
                    // no saved positions: skip history
                    if let Some(t) = Self::open(&p, true) {
                        self.files.insert(p, t);
                    }
                    continue;
                };
                let Some(mut t) = Self::open(&p, false) else { continue };
                match saved.get(p.to_string_lossy().as_ref()) {
                    Some(s) if s.ino == t.ino && s.pos <= t.file.metadata().map(|m| m.len()).unwrap_or(0) => t.pos = s.pos,
                    Some(s) if s.ino != t.ino => {
                        // rotated while stopped: finish the old file first, if it's still <log>.1
                        let mut old = p.clone().into_os_string();
                        old.push(".1");
                        if let Some(mut o) = Self::open(Path::new(&old), false) {
                            if o.ino == s.ino {
                                o.pos = s.pos;
                                Self::drain(&mut o, &mut self.pending);
                                eprintln!("defcon: {} rotated while stopped: finished the old file from {}", p.display(), s.pos);
                            }
                        }
                    }
                    _ => {} // truncated, or new while stopped: from 0
                }
                self.files.insert(p, t);
            }
        }
        self.started = true;
        self.saved = None;
    }

    fn drain(t: &mut Tailed, out: &mut Vec<String>) {
        if t.file.seek(SeekFrom::Start(t.pos)).is_err() {
            return;
        }
        let mut buf = Vec::new();
        if let Ok(n) = (&mut t.file).take(MAX_READ).read_to_end(&mut buf) {
            t.pos += n as u64;
        }
        if buf.is_empty() {
            return;
        }
        t.partial.extend_from_slice(&buf);
        while let Some(i) = t.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = t.partial.drain(..=i).collect();
            let s = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
            if !s.is_empty() {
                out.push(s);
            }
        }
        if t.partial.len() > 256 * 1024 {
            t.partial.clear();
        }
    }

    /// Append any newly written complete lines to `out`.
    pub fn poll(&mut self, out: &mut Vec<String>) {
        if self.last_scan.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            self.scan();
            self.last_scan = Some(Instant::now());
            out.append(&mut self.pending);
        }
        let mut gone = Vec::new();
        for (path, t) in self.files.iter_mut() {
            Self::drain(t, out);
            match fs::metadata(path) {
                Ok(md) if md.ino() != t.ino => {
                    // Rotated: old handle is fully read above; switch to the new file.
                    if let Some(n) = Self::open(path, false) {
                        *t = n;
                        Self::drain(t, out);
                    }
                }
                Ok(md) if md.len() < t.pos => {
                    t.pos = 0; // truncated
                    t.partial.clear();
                }
                Ok(_) => {}
                Err(_) => gone.push(path.clone()),
            }
        }
        for p in gone {
            self.files.remove(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("defcon-tail-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("irc")).unwrap();
        d
    }
    fn append(p: &Path, s: &str) {
        fs::OpenOptions::new().create(true).append(true).open(p).unwrap().write_all(s.as_bytes()).unwrap();
    }
    fn poll(t: &mut Tailer) -> Vec<String> {
        let mut v = Vec::new();
        t.poll(&mut v);
        v
    }
    fn start(d: &Path) -> Tailer {
        Tailer::new(d.to_str().unwrap()).with_offsets(d.join("offsets.json").to_str().unwrap())
    }

    #[test]
    fn fresh_install_starts_at_the_end() {
        let d = tmpdir("fresh");
        let log = d.join("irc/a.log");
        append(&log, "old 1\nold 2\n");
        let mut t = start(&d);
        assert!(poll(&mut t).is_empty(), "no offsets.json: history isn't read");
        append(&log, "new\n");
        assert_eq!(poll(&mut t), vec!["new"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn resumes_after_a_restart() {
        let d = tmpdir("resume");
        let log = d.join("irc/a.log");
        append(&log, "before\n");
        let mut t = start(&d);
        poll(&mut t);
        append(&log, "seen 1\nhalf a li");
        assert_eq!(poll(&mut t), vec!["seen 1"]);
        t.save(true);
        drop(t); // defcon stops
        append(&log, "ne\nwhile stopped\n");
        let mut t = start(&d);
        assert_eq!(poll(&mut t), vec!["half a line", "while stopped"], "the partial line and the missed one, nothing earlier");
        append(&log, "after\n");
        assert_eq!(poll(&mut t), vec!["after"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn rotated_and_new_files_while_stopped() {
        let d = tmpdir("rotate");
        let log = d.join("irc/a.log");
        append(&log, "x\n");
        let mut t = start(&d);
        poll(&mut t);
        append(&log, "seen\n");
        poll(&mut t);
        t.save(true);
        drop(t);
        append(&log, "late in the old file\n");
        fs::rename(&log, d.join("irc/a.log.1")).unwrap(); // logrotate (delaycompress)
        append(&log, "in the new file\n");
        append(&d.join("znc/b.log").tap_dir(), "a new log\n");
        let mut t = start(&d);
        let mut got = poll(&mut t);
        got.sort();
        assert_eq!(got, vec!["a new log", "in the new file", "late in the old file"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn truncated_while_stopped_and_unreadable_offsets() {
        let d = tmpdir("trunc");
        let log = d.join("irc/a.log");
        append(&log, "x\n");
        let mut t = start(&d);
        poll(&mut t);
        append(&log, "a long line that will be gone\n");
        poll(&mut t);
        t.save(true);
        drop(t);
        fs::write(&log, "short\n").unwrap(); // same inode, shorter than the saved position
        let mut t = start(&d);
        assert_eq!(poll(&mut t), vec!["short"]);
        drop(t);
        fs::write(d.join("offsets.json"), "{not json").unwrap();
        append(&log, "history\n");
        let mut t = start(&d);
        assert!(poll(&mut t).is_empty(), "a broken offsets.json is treated as absent: from the end");
        let _ = fs::remove_dir_all(&d);
    }

    trait TapDir {
        fn tap_dir(self) -> Self;
    }
    impl TapDir for PathBuf {
        fn tap_dir(self) -> Self {
            fs::create_dir_all(self.parent().unwrap()).unwrap();
            self
        }
    }
}
