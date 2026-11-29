//! Follows every <dir>/<host>/*.log file, surviving logrotate (rename + new file) and truncation.

use std::collections::HashMap;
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

pub struct Tailer {
    dir: PathBuf,
    files: HashMap<PathBuf, Tailed>,
    last_scan: Option<Instant>,
    started: bool,
}

impl Tailer {
    pub fn new(dir: &str) -> Self {
        Tailer { dir: dir.into(), files: HashMap::new(), last_scan: None, started: false }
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
                // Files present at startup: skip history. Files appearing later: read from the start.
                if let Some(t) = Self::open(&p, !self.started) {
                    self.files.insert(p, t);
                }
            }
        }
        self.started = true;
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
