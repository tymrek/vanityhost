//! clusterwatch — desktop view of a vanityhost cluster's logs.
//!
//! One tab per source, each fed by the read-only viewer scripts on the host over ssh
//! (`ssh <ssh_host> weblog -w -n 200` etc.; on a vanityhost install the restricted `viewer`
//! user, whose forced command allows only the viewers). Every site-specific value (title,
//! ssh host and arguments, WireGuard interface and unit, the heartbeat source and key) is
//! read at startup from `--config FILE` or `~/.config/clusterwatch/config.toml`
//! (`clusterwatch.example.toml` shows every key). Tabs light up on new activity, the status bar
//! shows WireGuard, the DEFCON level and disk use (from logmon's heartbeat), and
//! the tunnel is started automatically if it is down when the app launches.

use eframe::egui::{self, text::LayoutJob, Color32, FontId, RichText, TextFormat};
use std::collections::{BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_LINES: usize = 5000;
const RECONNECT_BACKLOG: usize = 20;
const RECONNECTED_MARKER: &str = "\u{1b}[90m--- reconnected ---\u{1b}[0m";
const DIGEST_POLL_SECS: u64 = 60;

/// The tabs: title, viewer command on the host, how it runs.
const TABS: [(&str, &str, Kind); 6] = [
    ("Web · www", "weblog -w", Kind::Stream),
    ("Telescope · host", "scopelog", Kind::Stream),
    ("Honeypot · honey", "honeylog", Kind::Stream),
    ("defcon · logmon", "defconlog", Kind::Stream),
    ("Attack check", "attackcheck 10", Kind::Every(60)),
    ("DNS · ns", "dnscheck", Kind::Every(300)),
];

/// Settings, read once at startup. Nothing site-specific is compiled in: these defaults are
/// the example values (clusterwatch.example.toml), used only for keys the file leaves out.
#[derive(serde::Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
struct Config {
    /// Window title.
    title: String,
    /// What `ssh` connects to: an alias from ~/.ssh/config or user@address.
    ssh_host: String,
    /// Extra ssh arguments, e.g. ["-i", "~/.ssh/viewer_ed25519"].
    ssh_args: Vec<String>,
    /// The WireGuard interface the host is reached through ("" = don't check).
    wg_interface: String,
    /// The unit started if that interface is down at launch ("" = don't start anything).
    wg_unit: String,
    /// rsync source of logmon's heartbeat file ("" = no health bar data).
    heartbeat_remote: String,
    /// ssh key for the heartbeat rsync (~ is expanded).
    heartbeat_key: String,
    /// Local file written atomically by vh-digest ("" = hide the Digest tab).
    digest_file: String,
}

impl Default for Config {
    fn default() -> Self {
        #[cfg(not(windows))]
        {
            Config {
                title: "clusterwatch · example.com".into(),
                ssh_host: "viewer@10.20.0.1".into(),
                ssh_args: Vec::new(),
                wg_interface: "wg0".into(),
                wg_unit: "wg-quick@wg0".into(),
                heartbeat_remote: "logmon@10.10.10.224:defcon/heartbeat".into(),
                heartbeat_key: "~/.ssh/logmon_ed25519".into(),
                digest_file: String::new(),
            }
        }
        // Windows (customer console): WireGuard tunnel names match the imported .conf filename
        // (rarely "wg0"), tunnels are managed in the WireGuard app (never auto-started), and
        // customers connect only as the restricted viewer user (no logmon rsync heartbeat).
        #[cfg(windows)]
        {
            Config {
                title: "clusterwatch · example.com".into(),
                ssh_host: "viewer@10.20.0.1".into(),
                ssh_args: Vec::new(),
                wg_interface: String::new(),
                wg_unit: String::new(),
                heartbeat_remote: String::new(),
                heartbeat_key: String::new(),
                digest_file: String::new(),
            }
        }
    }
}

static CFG: std::sync::OnceLock<Config> = std::sync::OnceLock::new();

fn cfg() -> &'static Config {
    CFG.get().expect("config is loaded in main")
}

/// Expand leading `~`, `~/`, `~\`, and (on Windows) `%USERPROFILE%` / `%APPDATA%` in paths and
/// `IdentityFile=` / `UserKnownHostsFile=` ssh `-o` arguments.
fn expand_path_for(p: &str, home: &str, appdata: Option<&str>, is_windows: bool) -> String {
    for prefix in ["IdentityFile=", "UserKnownHostsFile="] {
        if let Some(val) = p.strip_prefix(prefix) {
            let expanded = expand_path_for(val, home, appdata, is_windows);
            return format!("{prefix}{expanded}");
        }
    }
    let home = home.trim_end_matches(['/', '\\']);
    if p == "~" {
        return home.to_string();
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| if is_windows { p.strip_prefix("~\\") } else { None }) {
        if is_windows {
            let rest = rest.replace('/', "\\");
            return format!("{home}\\{rest}");
        }
        return format!("{home}/{rest}");
    }
    if is_windows {
        let mut out = p.to_string();
        if out.contains("%USERPROFILE%") {
            out = out.replace("%USERPROFILE%", home);
        }
        if let Some(ad) = appdata.filter(|s| !s.is_empty()) {
            let ad = ad.trim_end_matches(['/', '\\']);
            if out.contains("%APPDATA%") {
                out = out.replace("%APPDATA%", ad);
            }
        }
        return out;
    }
    p.to_string()
}

fn expand(p: &str) -> String {
    let appdata = std::env::var("APPDATA").ok();
    expand_path_for(p, &home(), appdata.as_deref(), cfg!(windows))
}

fn default_config_path_for(is_windows: bool, appdata: Option<&str>, xdg: Option<&str>, home: &str) -> String {
    if is_windows {
        let base = match appdata.filter(|s| !s.is_empty()) {
            Some(ad) => ad.trim_end_matches(['/', '\\']).to_string(),
            None => format!("{}\\AppData\\Roaming", home.trim_end_matches(['/', '\\'])),
        };
        format!("{base}\\clusterwatch\\config.toml")
    } else {
        let base = match xdg.filter(|s| !s.is_empty()) {
            Some(x) => x.to_string(),
            None => format!("{home}/.config"),
        };
        format!("{base}/clusterwatch/config.toml")
    }
}

fn default_config_path() -> String {
    let appdata = std::env::var("APPDATA").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    default_config_path_for(cfg!(windows), appdata.as_deref(), xdg.as_deref(), &home())
}

fn default_digest_seen_path_for(
    is_windows: bool,
    localappdata: Option<&str>,
    xdg_state: Option<&str>,
    home: &str,
) -> PathBuf {
    if is_windows {
        let base = match localappdata.filter(|s| !s.is_empty()) {
            Some(ad) => ad.trim_end_matches(['/', '\\']).to_string(),
            None => format!("{}\\AppData\\Local", home.trim_end_matches(['/', '\\'])),
        };
        PathBuf::from(format!("{base}\\clusterwatch\\digest-seen"))
    } else {
        let base = match xdg_state.filter(|s| !s.is_empty()) {
            Some(x) => x.trim_end_matches('/').to_string(),
            None => format!("{}/.local/state", home.trim_end_matches('/')),
        };
        PathBuf::from(format!("{base}/clusterwatch/digest-seen"))
    }
}

fn default_digest_seen_path() -> PathBuf {
    let localappdata = std::env::var("LOCALAPPDATA").ok();
    let xdg_state = std::env::var("XDG_STATE_HOME").ok();
    default_digest_seen_path_for(cfg!(windows), localappdata.as_deref(), xdg_state.as_deref(), &home())
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 64 lowercase hex characters (zero external crates).
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Load the last-seen Digest SHA-256 hash. Missing, unreadable, oversized, or corrupt -> `None`.
fn load_digest_seen(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > 256 {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if is_sha256_hex(trimmed) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

static DIGEST_SEEN_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Persist the seen Digest SHA-256 hash atomically (temp file in same directory + rename).
/// Directory mode 0700 and file mode 0600 on Unix.
fn save_digest_seen(path: &Path, hash: &str) -> std::io::Result<()> {
    if !is_sha256_hex(hash) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid sha256 hash"));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let seq = DIGEST_SEEN_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("digest-seen");
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = opts.open(&tmp)?;
        f.write_all(hash.to_ascii_lowercase().as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(parent) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn persist_digest_seen_async(path: PathBuf, hash: String) {
    thread::spawn(move || {
        let _ = save_digest_seen(&path, &hash);
    });
}

/// `--config FILE`, else `%APPDATA%\clusterwatch\config.toml` on Windows or
/// `$XDG_CONFIG_HOME` (or `~/.config`)/clusterwatch/config.toml on Linux.
/// A missing file is an error: clusterwatch never guesses where to connect.
fn load_config() -> Result<(Config, String), String> {
    let args: Vec<String> = std::env::args().collect();
    let path = match args.iter().position(|a| a == "--config") {
        Some(i) => args.get(i + 1).cloned().ok_or("--config needs a file")?,
        None => default_config_path(),
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{path}: {e}\ncopy clusterwatch.example.toml there and set your values"))?;
    let mut c: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    c.heartbeat_key = expand(&c.heartbeat_key);
    // SR-36: the key path goes into rsync -e, whose tokenizer doesn't undo shell quoting: a
    // quote, backslash or control character can't be passed safely, so it is refused here.
    // Only where rsync runs: never on Windows (no heartbeat there; its paths have backslashes)
    if !cfg!(windows) && !c.heartbeat_remote.is_empty() && !rsync_e_safe(&c.heartbeat_key) {
        return Err(format!("{path}: heartbeat_key {:?}: quotes, backslashes and control characters aren't allowed in the path: rename the file", c.heartbeat_key));
    }
    c.digest_file = expand(&c.digest_file);
    c.ssh_args = c.ssh_args.iter().map(|a| expand(a)).collect();
    Ok((c, path))
}

/// SR-36: a path that can go into rsync -e as one quoted word (rsync's own tokenizer doesn't
/// undo shell quoting, so no quote, backslash or control character).
fn rsync_e_safe(p: &str) -> bool {
    !p.chars().any(|ch| ch == '\'' || ch == '"' || ch == '\\' || ch.is_control())
}

enum Msg {
    Line(String),
    Marker(String),
    Replace(Vec<String>),
    ReplaceDigest { lines: Vec<String>, alert_sig: String },
    Status(String),
}

#[derive(Debug, PartialEq, Eq)]
enum ReconnectEvent {
    Marker,
    Line(String),
}

struct ReconnectState {
    tail: Vec<String>,
    buf: Vec<String>,
    best_match: usize,
    marker_emitted: bool,
}

/// Deduplicates the overlapping `-n 20` backlog printed when an SSH stream reconnects.
///
/// Tracks the last `max_overlap` lines shown before a disconnect and matches the longest
/// suffix of that tail against the prefix of the new backlog, dropping only lines already
/// shown without losing lines that arrived during the gap or over-deduping identical runs.
struct ReconnectDeduper {
    max_overlap: usize,
    recent: VecDeque<String>,
    reconnecting: Option<ReconnectState>,
}

impl ReconnectDeduper {
    fn new(max_overlap: usize) -> Self {
        Self { max_overlap, recent: VecDeque::new(), reconnecting: None }
    }

    fn record(&mut self, line: &str) {
        if self.max_overlap == 0 {
            return;
        }
        if self.recent.len() == self.max_overlap {
            self.recent.pop_front();
        }
        self.recent.push_back(line.to_string());
    }

    fn start_reconnect(&mut self) {
        self.reconnecting = Some(ReconnectState {
            tail: self.recent.iter().cloned().collect(),
            buf: Vec::new(),
            best_match: 0,
            marker_emitted: false,
        });
    }

    fn abort_reconnect(&mut self) {
        self.reconnecting = None;
    }

    fn is_reconnecting(&self) -> bool {
        self.reconnecting.is_some()
    }

    fn push(&mut self, line: String) -> Vec<ReconnectEvent> {
        let Some(mut st) = self.reconnecting.take() else {
            self.record(&line);
            return vec![ReconnectEvent::Line(line)];
        };

        if st.tail.is_empty() {
            let mut out = Vec::new();
            if !st.marker_emitted {
                out.push(ReconnectEvent::Marker);
            }
            self.record(&line);
            out.push(ReconnectEvent::Line(line));
            return out;
        }

        st.buf.push(line);
        let blen = st.buf.len();
        let tlen = st.tail.len();

        let mut any_match = false;
        let mut can_extend = false;
        if blen <= tlen {
            let max_start = tlen - blen;
            for s in 0..=max_start {
                if st.tail[s..s + blen] == st.buf[..] {
                    any_match = true;
                    if s == max_start {
                        st.best_match = blen;
                    } else {
                        can_extend = true;
                    }
                }
            }
        }

        if any_match && can_extend {
            self.reconnecting = Some(st);
            return Vec::new();
        }

        self.emit_resolved(st)
    }

    fn finish_backlog(&mut self) -> Vec<ReconnectEvent> {
        match self.reconnecting.take() {
            Some(st) => self.emit_resolved(st),
            None => Vec::new(),
        }
    }

    fn emit_resolved(&mut self, st: ReconnectState) -> Vec<ReconnectEvent> {
        let mut out = Vec::new();
        if !st.marker_emitted {
            out.push(ReconnectEvent::Marker);
        }
        for l in st.buf.into_iter().skip(st.best_match) {
            self.record(&l);
            out.push(ReconnectEvent::Line(l));
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Stream,
    Every(u64),
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDigest {
    date: String,
    defcon: u8,
    style: String,
    alert_sig: String,
    lines: Vec<String>,
}

/// Parse the atomic file written by `vh-digest` (`latest_file`).
///
/// Format:
///   VH-DIGEST date=YYYY-MM-DD defcon=N style=...
///   <styled text>
///   --- facts ---
///   <plain facts block>
///   <footer line>
///   VH-DIGEST-END
///
/// Returns `None` if the header, facts section, or closing `VH-DIGEST-END` sentinel is missing
/// so a half-written or truncated file is never displayed.
fn parse_digest(raw: &str) -> Option<ParsedDigest> {
    let raw_lines: Vec<&str> = raw.lines().collect();
    if raw_lines.len() < 4 {
        return None;
    }
    let header = raw_lines[0].strip_prefix("VH-DIGEST ")?;
    let last_nonempty = raw_lines.iter().rposition(|l| !l.trim().is_empty())?;
    if raw_lines[last_nonempty].trim() != "VH-DIGEST-END" {
        return None;
    }

    let mut date: Option<String> = None;
    let mut defcon: Option<u8> = None;
    let mut style = String::new();
    let mut rest = header.trim();
    while !rest.is_empty() {
        if let Some(s) = rest.strip_prefix("style=") {
            style = s.trim().to_string();
            break;
        }
        let (tok, tail) = match rest.split_once(' ') {
            Some((t, r)) => (t, r.trim_start()),
            None => (rest, ""),
        };
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "date" if !v.is_empty() => date = Some(v.to_string()),
                "defcon" => {
                    let lvl: u8 = v.parse().ok()?;
                    if (1..=5).contains(&lvl) {
                        defcon = Some(lvl);
                    }
                }
                _ => {}
            }
        }
        rest = tail;
    }

    let date = date?;
    let defcon = defcon?;
    let body = &raw_lines[1..last_nonempty];
    if !body.iter().any(|l| l.trim() == "--- facts ---") {
        return None;
    }

    let mut lines = Vec::with_capacity(body.len() + 2);
    let style_suffix = if style.is_empty() || style == "none" {
        String::new()
    } else {
        format!(" · style: {style}")
    };
    lines.push(format!("=== Digest · {date} · DEFCON {defcon}{style_suffix} ==="));
    for l in body {
        lines.push((*l).to_string());
    }
    // Trim trailing blank lines just before VH-DIGEST-END.
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }

    let alert_sig = if defcon <= 3 {
        let raw_sig = format!("{date}|{defcon}|{style}|{}|{}", raw.len(), body.join("\n"));
        sha256_hex(raw_sig.as_bytes())
    } else {
        String::new()
    };

    Some(ParsedDigest { date, defcon, style, alert_sig, lines })
}

#[derive(Debug, PartialEq, Eq)]
enum DigestPoll {
    Missing,
    Unchanged,
    Incomplete,
    Error(String),
    Updated(ParsedDigest),
}

struct DigestWatcher {
    path: PathBuf,
    last_stamp: Option<(Option<std::time::SystemTime>, u64)>,
    loaded_once: bool,
}

impl DigestWatcher {
    fn new(path: PathBuf) -> Self {
        Self { path, last_stamp: None, loaded_once: false }
    }

    fn poll(&mut self) -> DigestPoll {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.last_stamp = None;
                return DigestPoll::Missing;
            }
            Err(e) => return DigestPoll::Error(format!("cannot stat digest file: {e}")),
        };
        let stamp = (meta.modified().ok(), meta.len());
        if self.loaded_once && self.last_stamp == Some(stamp) {
            return DigestPoll::Unchanged;
        }
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.last_stamp = None;
                return DigestPoll::Missing;
            }
            Err(e) => return DigestPoll::Error(format!("cannot read digest file: {e}")),
        };
        match parse_digest(&raw) {
            Some(parsed) => {
                self.last_stamp = Some(stamp);
                self.loaded_once = true;
                DigestPoll::Updated(parsed)
            }
            // Do not update last_stamp so a subsequent poll picks up the finished file.
            None => DigestPoll::Incomplete,
        }
    }
}

struct Tab {
    title: &'static str,
    /// (sequence number, raw line). Sequence numbers survive the ring buffer
    /// dropping old lines, so a selection stays on the lines it was made on.
    lines: VecDeque<(u64, String)>,
    next_seq: u64,
    /// Selected lines (by sequence number) and the anchor for shift-click ranges.
    picked: BTreeSet<u64>,
    anchor: Option<u64>,
    unread: usize,
    alert: bool,
    /// The current alert signature (non-zero problem lines or DEFCON <= 3 digest).
    current_sig: String,
    /// The alert signature the user has already looked at. The tab goes red again only
    /// when `current_sig` changes (a new problem, count going up, or a new DEFCON <= 3 digest).
    seen_problems: String,
    status: String,
    rx: mpsc::Receiver<Msg>,
    filter: String,
    follow: bool,
    kind: Kind,
    /// Scroll state, per tab: `pinned` = sitting at the newest line and staying there.
    pinned: bool,
    offset: f32,
    view_h: f32,
    /// A jump asked for by Home/End/PgUp/PgDn/arrows, applied on the next layout.
    jump: Option<f32>,
}

#[derive(Default, Clone)]
struct Health {
    wg_up: bool,
    level: Option<u8>,
    defcon: String,
    disk: String,
    hb_age: Option<u64>,
    note: String,
}

struct App {
    tabs: Vec<Tab>,
    sel: usize,
    health: Arc<Mutex<Health>>,
    children: Arc<Mutex<Vec<Child>>>,
    digest_seen_path: PathBuf,
    dark: bool,
    wg_msg: String,
    /// Kept alive for the whole run: on X11 the process itself serves the
    /// PRIMARY selection, so the handle must outlive the copy. Disabled on Windows
    /// (PRIMARY selection is X11-only; standard clipboard uses egui's built-in handler).
    #[cfg(target_os = "linux")]
    primary: Option<arboard::Clipboard>,
    copy_note: String,
    /// Mouse sweep across lines: the line the button went down on, and whether the sweep
    /// has left that line (then it selects whole lines instead of text).
    drag_from: Option<u64>,
    drag_multi: bool,
    /// X convention: whatever is selected is the PRIMARY selection, no Ctrl+C needed.
    /// A text selection inside one line is fetched by injecting a Copy event next frame.
    #[cfg(target_os = "linux")]
    auto_primary_next: bool,
}

fn home() -> String {
    #[cfg(windows)]
    {
        if let Ok(u) = std::env::var("USERPROFILE") {
            if !u.is_empty() {
                return u;
            }
        }
        if let Ok(h) = std::env::var("HOME") {
            if !h.is_empty() {
                return h;
            }
        }
        if let (Ok(d), Ok(p)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH")) {
            if !d.is_empty() || !p.is_empty() {
                return format!("{d}{p}");
            }
        }
        ".".into()
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME").unwrap_or_else(|_| ".".into())
    }
}

/// Hide child console windows on Windows so background `ssh.exe` / `sc.exe` calls never flash
/// black terminal windows while the GUI is open.
#[cfg(windows)]
fn hide_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_cmd: &mut Command) {}

/// Tunnel name sanity check for WireGuard for Windows (`WireGuardTunnel$<name>`).
#[cfg_attr(not(windows), allow(dead_code))]
fn valid_wg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Parse `sc.exe query WireGuardTunnel$<name>` output: true when the STATE line says RUNNING.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_sc_query_running(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("STATE") && trimmed.contains("RUNNING")
    })
}

fn wg_up() -> bool {
    if cfg().wg_interface.is_empty() {
        return true;
    }
    #[cfg(windows)]
    {
        let name = &cfg().wg_interface;
        if !valid_wg_name(name) {
            return false;
        }
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sc = format!(r"{}\System32\sc.exe", sysroot.trim_end_matches(['\\', '/']));
        let service = format!("WireGuardTunnel${name}");
        let mut cmd = Command::new(&sc);
        cmd.args(["query", &service]).stdin(Stdio::null());
        hide_console(&mut cmd);
        cmd.output()
            .map(|o| o.status.success() && parse_sc_query_running(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        Command::new("ip")
            .args(["link", "show", &cfg().wg_interface])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Uses polkit on Linux: no prompt with the clusterwatch polkit rule, else the desktop asks for a
/// password. On Windows, never attempts to start or elevate a WireGuard tunnel.
#[cfg(not(windows))]
fn start_wg() -> String {
    if cfg().wg_unit.is_empty() {
        return String::new();
    }
    match Command::new("systemctl").args(["start", &cfg().wg_unit]).output() {
        Ok(o) if o.status.success() => "WireGuard started".into(),
        Ok(o) => format!("WireGuard start failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => format!("WireGuard start failed: {e}"),
    }
}

/// Ordered candidate locations for Windows' built-in OpenSSH client (`ssh.exe`), followed by
/// entries on `PATH`. Pure helper so it is unit-tested on Linux.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_ssh_candidates(system_root: Option<&str>, path_env: Option<&str>) -> Vec<PathBuf> {
    let root = system_root
        .filter(|s| !s.is_empty())
        .unwrap_or(r"C:\Windows")
        .trim_end_matches(['\\', '/']);
    let mut out = vec![
        PathBuf::from(format!(r"{root}\System32\OpenSSH\ssh.exe")),
        PathBuf::from(format!(r"{root}\Sysnative\OpenSSH\ssh.exe")),
    ];
    if let Some(path) = path_env {
        for raw in path.split(';') {
            let dir = raw.trim().trim_matches('"').trim_end_matches(['\\', '/']);
            if dir.is_empty() {
                continue;
            }
            let cand = PathBuf::from(format!(r"{dir}\ssh.exe"));
            if !out.iter().any(|p| p.to_string_lossy().eq_ignore_ascii_case(&cand.to_string_lossy())) {
                out.push(cand);
            }
        }
    }
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn locate_windows_ssh<F: Fn(&Path) -> bool>(
    system_root: Option<&str>,
    path_env: Option<&str>,
    exists: F,
) -> Result<PathBuf, String> {
    let candidates = windows_ssh_candidates(system_root, path_env);
    for cand in &candidates {
        if exists(cand) {
            return Ok(cand.clone());
        }
    }
    let primary = &candidates[0];
    Err(format!(
        "Windows OpenSSH client not found (checked {} and PATH). Install 'OpenSSH Client' in Windows Settings -> System -> Optional features.",
        primary.display()
    ))
}

fn ssh_binary() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let sysroot = std::env::var("SystemRoot").ok();
        let path_env = std::env::var("PATH").ok();
        locate_windows_ssh(sysroot.as_deref(), path_env.as_deref(), |p| p.is_file())
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("ssh"))
    }
}

fn ssh_cmd(remote: &[String]) -> Result<Command, String> {
    ssh_cmd_with(remote, &[])
}

/// One word for the shell rsync -e hands the ssh command line to (SR-24: a key path with a
/// space or a leading '-' can't break or inject). Linux/Unix only: Windows never shells out.
#[cfg(not(windows))]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// ssh to `ssh_host`; `extra` are ssh options placed before the configured ssh_args.
/// Passed directly as OS argv (never through `sh -c` or `cmd /c`).
fn ssh_cmd_with(remote: &[String], extra: &[&str]) -> Result<Command, String> {
    let bin = ssh_binary()?;
    let mut c = Command::new(bin);
    // SR-24: StrictHostKeyChecking=yes on the command line beats an accept-new in ~/.ssh/config
    c.args(["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"]);
    c.args(extra);
    c.args(&cfg().ssh_args);
    c.arg(&cfg().ssh_host);
    c.args(remote);
    hide_console(&mut c);
    Ok(c)
}

fn send_events(events: Vec<ReconnectEvent>, tx: &mpsc::Sender<Msg>, ctx: &egui::Context) -> bool {
    for ev in events {
        let msg = match ev {
            ReconnectEvent::Marker => Msg::Marker(RECONNECTED_MARKER.to_string()),
            ReconnectEvent::Line(l) => Msg::Line(l),
        };
        if tx.send(msg).is_err() {
            return false;
        }
        ctx.request_repaint();
    }
    true
}

fn spawn_stream(remote: Vec<String>, tx: mpsc::Sender<Msg>, children: Arc<Mutex<Vec<Child>>>, ctx: egui::Context) {
    thread::spawn(move || {
        let mut first = true;
        let mut deduper = ReconnectDeduper::new(RECONNECT_BACKLOG);
        loop {
            if !wg_up() {
                let _ = tx.send(Msg::Status("waiting for WireGuard".into()));
                ctx.request_repaint();
                thread::sleep(Duration::from_secs(5));
                continue;
            }
            let mut args = remote.clone();
            args.extend(["-n".to_string(), if first { 200 } else { RECONNECT_BACKLOG }.to_string()]);
            let mut cmd = match ssh_cmd(&args) {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Msg::Status(e));
                    ctx.request_repaint();
                    thread::sleep(Duration::from_secs(30));
                    continue;
                }
            };
            let child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
            let mut child = match child {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Msg::Status(format!("cannot run ssh: {e}")));
                    ctx.request_repaint();
                    thread::sleep(Duration::from_secs(30));
                    continue;
                }
            };
            let out = child.stdout.take().unwrap();
            let mut err = child.stderr.take().unwrap();
            let pid = child.id();
            children.lock().unwrap().push(child);
            let _ = tx.send(Msg::Status("live".into()));
            ctx.request_repaint();

            if !first {
                deduper.start_reconnect();
            }
            let (ltx, lrx) = mpsc::channel::<String>();
            thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    if ltx.send(line).is_err() {
                        break;
                    }
                }
            });

            let started = std::time::Instant::now();
            let mut saw_line = false;
            loop {
                let timeout = if deduper.is_reconnecting() {
                    Duration::from_millis(500)
                } else {
                    Duration::from_secs(5)
                };
                match lrx.recv_timeout(timeout) {
                    Ok(line) => {
                        saw_line = true;
                        let events = deduper.push(line);
                        if !send_events(events, &tx, &ctx) {
                            return;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        // Settle buffered reconnect overlap on idle, or confirm an empty-backlog
                        // reconnect once past ssh's ConnectTimeout (10 s).
                        if deduper.is_reconnecting() && (saw_line || started.elapsed() >= Duration::from_secs(11)) {
                            let events = deduper.finish_backlog();
                            if !send_events(events, &tx, &ctx) {
                                return;
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if deduper.is_reconnecting() {
                            if saw_line {
                                let events = deduper.finish_backlog();
                                if !send_events(events, &tx, &ctx) {
                                    return;
                                }
                            } else {
                                deduper.abort_reconnect();
                            }
                        }
                        break;
                    }
                }
            }

            let mut e = String::new();
            let _ = err.read_to_string(&mut e);
            {
                let mut ch = children.lock().unwrap();
                if let Some(i) = ch.iter().position(|c| c.id() == pid) {
                    let mut c = ch.remove(i);
                    let _ = c.wait();
                }
            }
            let reason = e.lines().last().unwrap_or("connection closed").to_string();
            let hint = if reason.contains("Permission denied") {
                if cfg!(windows) {
                    " (ssh key missing or not loaded? check ssh_args / ssh-add)"
                } else {
                    " (ssh key not loaded? run ssh-add)"
                }
            } else {
                ""
            };
            let _ = tx.send(Msg::Status(format!("disconnected: {reason}{hint}; retrying in 10 s")));
            ctx.request_repaint();
            if saw_line || started.elapsed() >= Duration::from_secs(11) {
                first = false;
            }
            thread::sleep(Duration::from_secs(10));
        }
    });
}

fn spawn_every(remote: Vec<String>, secs: u64, tx: mpsc::Sender<Msg>, ctx: egui::Context) {
    thread::spawn(move || loop {
        if !wg_up() {
            let _ = tx.send(Msg::Status("waiting for WireGuard".into()));
        } else {
            let _ = tx.send(Msg::Status("running…".into()));
            ctx.request_repaint();
            match ssh_cmd(&remote) {
                Ok(mut cmd) => match cmd.stdin(Stdio::null()).output() {
                    Ok(o) if o.status.success() => {
                        let lines = String::from_utf8_lossy(&o.stdout).lines().map(String::from).collect();
                        let _ = tx.send(Msg::Replace(lines));
                        let _ = tx.send(Msg::Status(format!("updated, refreshes every {secs} s")));
                    }
                    Ok(o) => {
                        let e = String::from_utf8_lossy(&o.stderr);
                        let _ = tx.send(Msg::Status(format!("failed: {}", e.lines().last().unwrap_or("?"))));
                    }
                    Err(e) => {
                        let _ = tx.send(Msg::Status(format!("cannot run ssh: {e}")));
                    }
                },
                Err(e) => {
                    let _ = tx.send(Msg::Status(e));
                }
            }
        }
        ctx.request_repaint();
        thread::sleep(Duration::from_secs(secs));
    });
}

fn spawn_digest(path: PathBuf, tx: mpsc::Sender<Msg>, ctx: egui::Context) {
    thread::spawn(move || {
        let mut watcher = DigestWatcher::new(path.clone());
        let mut shown_any = false;
        loop {
            match watcher.poll() {
                DigestPoll::Updated(d) => {
                    shown_any = true;
                    let status = format!("{} · DEFCON {} · polled every {} s", d.date, d.defcon, DIGEST_POLL_SECS);
                    if tx.send(Msg::ReplaceDigest { lines: d.lines, alert_sig: d.alert_sig }).is_err() {
                        return;
                    }
                    let _ = tx.send(Msg::Status(status));
                    ctx.request_repaint();
                }
                DigestPoll::Missing => {
                    if !shown_any {
                        let _ = tx.send(Msg::ReplaceDigest {
                            lines: vec![format!("Waiting for digest file: {}", path.display())],
                            alert_sig: String::new(),
                        });
                    }
                    let _ = tx.send(Msg::Status(format!("no file yet · checks every {DIGEST_POLL_SECS} s")));
                    ctx.request_repaint();
                }
                DigestPoll::Incomplete => {
                    let _ = tx.send(Msg::Status("digest file incomplete (waiting for complete write)".into()));
                    ctx.request_repaint();
                }
                DigestPoll::Error(e) => {
                    let _ = tx.send(Msg::Status(e));
                    ctx.request_repaint();
                }
                DigestPoll::Unchanged => {}
            }
            thread::sleep(Duration::from_secs(DIGEST_POLL_SECS));
        }
    });
}

fn spawn_health(h: Arc<Mutex<Health>>, ctx: egui::Context) {
    thread::spawn(move || loop {
        let up = wg_up();
        let mut new = Health { wg_up: up, ..Default::default() };
        #[cfg(windows)]
        {
            // logmon's spool account uses forced `rrsync -ro` (phases/08-defcon.sh), which only
            // speaks the rsync protocol; native Windows has no rsync and customer installs connect
            // only as the restricted viewer user. Report a clear status line instead of shelling out.
            if !cfg().heartbeat_remote.is_empty() {
                new.note = "heartbeat unavailable on Windows (requires rsync)".into();
            }
        }
        #[cfg(not(windows))]
        {
            if cfg().heartbeat_remote.is_empty() {
                new.note = "no heartbeat_remote configured".into();
            } else if up {
                let dst = std::env::temp_dir().join(format!("clusterwatch-hb-{}", std::process::id()));
                let key = &cfg().heartbeat_key;
                let ok = Command::new("rsync")
                    .args(["--timeout=20", "-e", &format!("ssh -i {} -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10", sh_quote(key)), &cfg().heartbeat_remote])
                    .arg(&dst)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    if let Ok(t) = std::fs::read_to_string(&dst) {
                        for l in t.lines() {
                            match l.split_once('=') {
                                Some(("level", v)) => new.level = v.trim().parse().ok(),
                                Some(("defcon", v)) => new.defcon = v.trim().into(),
                                Some(("disk_pct", v)) => new.disk = format!("{}%", v.trim()),
                                Some(("ts", v)) => {
                                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                                    new.hb_age = v.trim().parse::<u64>().ok().map(|t| now.saturating_sub(t));
                                }
                                _ => {}
                            }
                        }
                    }
                } else {
                    new.note = "heartbeat unreachable".into();
                }
            }
        }
        *h.lock().unwrap() = new;
        ctx.request_repaint();
        thread::sleep(Duration::from_secs(30));
    });
}

// ---------- colouring ----------

fn ansi_color(code: &str) -> Option<Color32> {
    Some(match code {
        "2" | "90" => Color32::from_gray(125),
        "31" => Color32::from_rgb(255, 110, 110),
        "32" => Color32::from_rgb(120, 220, 120),
        "33" => Color32::from_rgb(240, 200, 80),
        "35" => Color32::from_rgb(220, 130, 220),
        "36" => Color32::from_rgb(110, 200, 235),
        "97" => Color32::WHITE,
        _ => return None,
    })
}

/// Lines without ANSI colour get keyword colouring (defcon's journal, attackcheck).
fn should_be_zero(line: &str) -> Option<bool> {
    if !line.contains("(should be 0)") {
        return None;
    }
    Some(line.split(':').nth(1).and_then(|v| v.split_whitespace().next()).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) == 0)
}

fn keyword_color(line: &str, base: Color32) -> Color32 {
    if let Some(ok) = should_be_zero(line) {
        return if ok { Color32::from_rgb(120, 220, 120) } else { Color32::from_rgb(255, 90, 90) };
    }
    if line.contains("DEFCON 1") || line.contains("HONEY-OUT") {
        Color32::from_rgb(255, 90, 90)
    } else if line.contains("DEFCON 2") || line.contains("silent") || line.contains("failed") {
        Color32::from_rgb(255, 165, 60)
    } else if line.contains("DEFCON 3") {
        Color32::from_rgb(240, 200, 80)
    } else if line.contains("acknowledged") || line.contains("logging again") {
        Color32::from_rgb(120, 220, 120)
    } else if line.starts_with("---") || line.starts_with("===") {
        Color32::from_rgb(110, 200, 235)
    } else {
        base
    }
}

fn layout(line: &str, base: Color32) -> LayoutJob {
    let font = FontId::monospace(13.0);
    let mut job = LayoutJob::default();
    if !line.contains('\u{1b}') {
        job.append(line, 0.0, TextFormat { font_id: font, color: keyword_color(line, base), ..Default::default() });
        return job;
    }
    let (mut fg, mut bg) = (base, Color32::TRANSPARENT);
    let mut rest = line;
    while !rest.is_empty() {
        match rest.find("\u{1b}[") {
            Some(0) => {
                let end = rest.find('m').unwrap_or(rest.len() - 1);
                for code in rest[2..end].split(';') {
                    match code {
                        "" | "0" => (fg, bg) = (base, Color32::TRANSPARENT),
                        "41" => bg = Color32::from_rgb(150, 30, 30),
                        c => fg = ansi_color(c).unwrap_or(fg),
                    }
                }
                rest = &rest[end + 1..];
            }
            Some(i) => {
                job.append(&rest[..i], 0.0, TextFormat { font_id: font.clone(), color: fg, background: bg, ..Default::default() });
                rest = &rest[i..];
            }
            None => {
                job.append(rest, 0.0, TextFormat { font_id: font.clone(), color: fg, background: bg, ..Default::default() });
                break;
            }
        }
    }
    job
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            for d in it.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// IPv4/IPv6 addresses in a log line, in order, without duplicates. Handles
/// `SRC=1.2.3.4`, `1.2.3.4:443`, `[2001:db8::1]:443` and plain tokens.
/// http(s) URLs in a log line (byte ranges in the ANSI-stripped text). A URL ends at
/// whitespace, a quote or a closing bracket; trailing punctuation is not part of it.
fn url_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find("http") {
        let start = i + off;
        let rest = &text[start..];
        if !(rest.starts_with("http://") || rest.starts_with("https://")) {
            i = start + 4;
            continue;
        }
        let len = rest.find(|c: char| c.is_whitespace() || "\"'<>()[]{}`".contains(c)).unwrap_or(rest.len());
        let url = rest[..len].trim_end_matches(|c: char| ".,;:!?".contains(c));
        if url.len() > "https://".len() {
            out.push(start..start + url.len());
        }
        i = start + len.max(1);
    }
    out
}

fn find_urls(line: &str) -> Vec<String> {
    let t = strip_ansi(line);
    let mut v: Vec<String> = Vec::new();
    for r in url_ranges(&t) {
        let u = t[r].to_string();
        if !v.contains(&u) {
            v.push(u);
        }
    }
    v
}

/// Underline URLs in a laid-out line (works on the visible text, so ANSI colours stay).
fn mark_urls(job: &mut LayoutJob, link: Color32) {
    let urls = url_ranges(&job.text);
    if urls.is_empty() {
        return;
    }
    let mut out = Vec::new();
    for sec in job.sections.drain(..) {
        let mut cuts = vec![sec.byte_range.start, sec.byte_range.end];
        for u in &urls {
            for b in [u.start, u.end] {
                if b > sec.byte_range.start && b < sec.byte_range.end {
                    cuts.push(b);
                }
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        for w in cuts.windows(2) {
            let mut f = sec.format.clone();
            if urls.iter().any(|u| u.start <= w[0] && w[1] <= u.end) {
                f.color = link;
                f.underline = egui::Stroke::new(1.0_f32, link);
            }
            out.push(egui::text::LayoutSection { leading_space: 0.0_f32, byte_range: w[0]..w[1], format: f });
        }
    }
    job.sections = out;
}

fn find_ips(line: &str) -> Vec<String> {
    let clean = strip_ansi(line);
    let mut out: Vec<String> = Vec::new();
    for tok in clean.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')) {
        let tok = tok.trim_matches('.').trim_end_matches(':');
        let cand = if tok.parse::<std::net::IpAddr>().is_ok() {
            Some(tok)
        } else {
            // a.b.c.d:port
            tok.rsplit_once(':').map(|(a, _)| a).filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
        };
        if let Some(ip) = cand {
            // Bare numbers, times (12:34:56) and MACs don't parse as addresses, so a
            // successful parse is an address; "::" alone is not interesting.
            if ip != "::" && !out.iter().any(|o| o == ip) {
                out.push(ip.to_string());
            }
        }
    }
    out
}

/// The non-zero "(should be 0)" lines, ANSI stripped: identifies the current problem set.
fn problem_signature(lines: &[String]) -> String {
    lines.iter().filter(|l| should_be_zero(l) == Some(false)).map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n")
}


impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        let ctx = cc.egui_ctx.clone();
        ctx.set_theme(egui::Theme::Dark);
        let children = Arc::new(Mutex::new(Vec::new()));
        let health = Arc::new(Mutex::new(Health::default()));
        #[cfg(not(windows))]
        let wg_msg = if !wg_up() { start_wg() } else { String::new() };
        #[cfg(windows)]
        let wg_msg = String::new();
        let mut tabs: Vec<Tab> = TABS
            .into_iter()
            .map(|(title, cmd, kind)| {
                let (tx, rx) = mpsc::channel();
                let remote: Vec<String> = cmd.split(' ').map(String::from).collect();
                match kind {
                    Kind::Stream => spawn_stream(remote, tx, children.clone(), ctx.clone()),
                    Kind::Every(s) => spawn_every(remote, s, tx, ctx.clone()),
                    Kind::File => unreachable!("TABS only holds Stream and Every"),
                }
                Tab { title, lines: VecDeque::new(), next_seq: 0, picked: BTreeSet::new(), anchor: None, unread: 0, alert: false, current_sig: String::new(), seen_problems: String::new(), status: "starting".into(), rx, filter: String::new(), follow: true, kind, pinned: true, offset: 0.0, view_h: 0.0, jump: None }
            })
            .collect();
        let digest_seen_path = default_digest_seen_path();
        if !cfg().digest_file.is_empty() {
            let (tx, rx) = mpsc::channel();
            spawn_digest(PathBuf::from(&cfg().digest_file), tx, ctx.clone());
            let initial_seen = load_digest_seen(&digest_seen_path).unwrap_or_default();
            tabs.push(Tab {
                title: "Digest",
                lines: VecDeque::new(),
                next_seq: 0,
                picked: BTreeSet::new(),
                anchor: None,
                unread: 0,
                alert: false,
                current_sig: String::new(),
                seen_problems: initial_seen,
                status: "loading".into(),
                rx,
                filter: String::new(),
                follow: false,
                kind: Kind::File,
                pinned: false,
                offset: 0.0,
                view_h: 0.0,
                jump: None,
            });
        }
        spawn_health(health.clone(), ctx);
        let max_tab = tabs.len().saturating_sub(1);
        let sel = std::env::args().skip_while(|a| a != "--tab").nth(1).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0).min(max_tab);
        App {
            tabs,
            sel,
            health,
            children,
            digest_seen_path,
            dark: true,
            wg_msg,
            #[cfg(target_os = "linux")]
            primary: arboard::Clipboard::new().ok(),
            copy_note: String::new(),
            drag_from: None,
            drag_multi: false,
            #[cfg(target_os = "linux")]
            auto_primary_next: false,
        }
    }

    /// Copy to CLIPBOARD (Ctrl+V) through egui and, on Linux/X11 only, mirror to PRIMARY
    /// (middle-click) through arboard. On Windows PRIMARY does not exist and is disabled.
    /// `auto`: on X11, this frame's copy came from a mouse selection (goes to PRIMARY only).
    fn mirror_to_primary(&mut self, ctx: &egui::Context, auto: bool) {
        let copied = ctx.output(|o| {
            o.commands.iter().rev().find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
        });
        let Some(text) = copied else { return };
        #[cfg(target_os = "linux")]
        {
            if auto {
                ctx.output_mut(|o| o.commands.retain(|c| !matches!(c, egui::OutputCommand::CopyText(_))));
            }
            let ok = self.set_primary(&text);
            self.note(&text, if auto { "selected (middle-click pastes)" } else { "copied" }, Some(ok));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = auto;
            self.note(&text, "copied", None);
        }
    }

    #[cfg(target_os = "linux")]
    fn set_primary(&mut self, text: &str) -> bool {
        use arboard::{LinuxClipboardKind, SetExtLinux};
        self.primary.as_mut().map(|c| c.set().clipboard(LinuxClipboardKind::Primary).text(text.to_string()).is_ok()).unwrap_or(false)
    }

    fn note(&mut self, text: &str, what: &str, primary_status: Option<bool>) {
        self.copy_note = format_copy_note(text, what, primary_status);
    }

    fn drain(&mut self) {
        for (i, t) in self.tabs.iter_mut().enumerate() {
            while let Ok(m) = t.rx.try_recv() {
                match m {
                    Msg::Line(l) => {
                        t.lines.push_back((t.next_seq, l));
                        t.next_seq += 1;
                        if t.lines.len() > MAX_LINES {
                            if let Some((old, _)) = t.lines.pop_front() {
                                t.picked.remove(&old);
                            }
                        }
                        if i != self.sel {
                            t.unread += 1;
                        }
                    }
                    Msg::Marker(l) => {
                        t.lines.push_back((t.next_seq, l));
                        t.next_seq += 1;
                        if t.lines.len() > MAX_LINES {
                            if let Some((old, _)) = t.lines.pop_front() {
                                t.picked.remove(&old);
                            }
                        }
                    }
                    Msg::Replace(v) => {
                        let sig = problem_signature(&v);
                        let _ = apply_replace(t, v, sig, i == self.sel);
                    }
                    Msg::ReplaceDigest { lines, alert_sig } => {
                        if let Some(hash) = apply_replace(t, lines, alert_sig, i == self.sel) {
                            persist_digest_seen_async(self.digest_seen_path.clone(), hash);
                        }
                    }
                    Msg::Status(s) => t.status = s,
                }
            }
        }
    }
}

/// Apply a full-tab replacement (`Kind::Every` or `Kind::File`).
/// Returns `Some(hash)` when the Digest tab (`Kind::File`) just acknowledged a new DEFCON <= 3
/// digest while already selected, so the caller can persist the seen hash off the UI thread.
fn apply_replace(t: &mut Tab, v: Vec<String>, sig: String, is_selected: bool) -> Option<String> {
    if sig.is_empty() {
        // For Kind::File, keep persisted seen_problems intact if the file was momentarily missing;
        // a real DEFCON 4/5 digest simply sets alert = false.
        if t.kind != Kind::File {
            t.seen_problems.clear();
        }
    }
    let mut newly_seen = None;
    // Viewing the tab right now counts as seeing it.
    if is_selected && !sig.is_empty() && sig != t.seen_problems {
        t.seen_problems = sig.clone();
        if t.kind == Kind::File {
            newly_seen = Some(sig.clone());
        }
    }
    t.alert = !sig.is_empty() && sig != t.seen_problems;
    t.current_sig = sig;
    // Keep the selection across a refresh only if nothing is selected;
    // otherwise hold the old content so a copy in progress isn't lost.
    if t.picked.is_empty() {
        t.lines = v.into_iter().enumerate().map(|(i, l)| (i as u64, l)).collect();
        t.next_seq = t.lines.len() as u64;
    }
    newly_seen
}

/// Clear an active alert when the tab is viewed; returns `Some(hash)` for the Digest tab so
/// the seen SHA-256 hash can be persisted asynchronously.
fn acknowledge_alert(t: &mut Tab) -> Option<String> {
    if !t.alert {
        return None;
    }
    t.seen_problems = t.current_sig.clone();
    t.alert = false;
    if t.kind == Kind::File && !t.seen_problems.is_empty() {
        Some(t.seen_problems.clone())
    } else {
        None
    }
}

fn format_copy_note(text: &str, what: &str, primary_status: Option<bool>) -> String {
    let n = text.lines().count();
    let shown: String = text.chars().take(60).collect::<String>().replace('\n', " ⏎ ");
    let more = if text.chars().count() > 60 { "…" } else { "" };
    let lines = if n > 1 { format!(" ({n} lines)") } else { String::new() };
    let suffix = match primary_status {
        Some(false) => " (PRIMARY unavailable)",
        _ => "",
    };
    format!("{what}{lines}: {shown}{more}{suffix}")
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain();
        // Fetch last frame's in-line text selection for PRIMARY on Linux/X11.
        #[cfg(target_os = "linux")]
        let auto = {
            let a = std::mem::take(&mut self.auto_primary_next);
            if a {
                ctx.input_mut(|i| i.events.push(egui::Event::Copy));
            }
            a
        };
        #[cfg(not(target_os = "linux"))]
        let auto = false;
        ctx.request_repaint_after(Duration::from_millis(500));
        let base = if self.dark { Color32::from_gray(215) } else { Color32::from_gray(30) };

        egui::TopBottomPanel::top("tabs").show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                for i in 0..self.tabs.len() {
                    let t = &self.tabs[i];
                    let sel = i == self.sel;
                    let label = if t.unread > 0 && !sel { format!("{}  ({})", t.title, t.unread) } else { t.title.to_string() };
                    let mut btn = egui::Button::new(RichText::new(label).size(15.0).strong()).selected(sel).min_size(egui::vec2(150.0, 30.0));
                    if t.alert {
                        btn = btn.fill(Color32::from_rgb(150, 30, 30));
                    } else if t.unread > 0 && !sel {
                        btn = btn.fill(Color32::from_rgb(170, 100, 20));
                    }
                    if ui.add(btn).clicked() {
                        self.sel = i;
                        self.tabs[i].unread = 0;
                    }
                }
            });
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            let h = self.health.lock().unwrap().clone();
            ui.horizontal(|ui| {
                #[cfg(windows)]
                {
                    if cfg().wg_interface.is_empty() {
                        ui.label("WireGuard: not checked");
                    } else if h.wg_up {
                        ui.label(RichText::new("WireGuard: up").color(Color32::from_rgb(120, 220, 120)));
                    } else {
                        ui.label(
                            RichText::new(format!("WireGuard: DOWN (activate '{}' in WireGuard app)", cfg().wg_interface))
                                .color(Color32::from_rgb(255, 110, 110)),
                        );
                    }
                }
                #[cfg(not(windows))]
                {
                    if h.wg_up {
                        ui.label(RichText::new("WireGuard: up").color(Color32::from_rgb(120, 220, 120)));
                    } else {
                        ui.label(RichText::new("WireGuard: DOWN").color(Color32::from_rgb(255, 110, 110)));
                        if ui.button("Start WireGuard").clicked() {
                            self.wg_msg = start_wg();
                        }
                    }
                }
                if !cfg!(windows) || !cfg().heartbeat_remote.is_empty() {
                    ui.separator();
                    match h.level {
                        Some(l) => {
                            let c = match l {
                                1 => Color32::from_rgb(255, 80, 80),
                                2 => Color32::from_rgb(255, 150, 50),
                                3 => Color32::from_rgb(240, 200, 80),
                                _ => Color32::from_rgb(120, 220, 120),
                            };
                            ui.label(RichText::new(format!("DEFCON {l}")).strong().color(c));
                        }
                        None => {
                            ui.label("DEFCON ?");
                        }
                    }
                    if !h.defcon.is_empty() && h.defcon != "active" {
                        ui.label(RichText::new(format!("defcon {}", h.defcon)).color(Color32::from_rgb(255, 110, 110)));
                    }
                    ui.separator();
                    ui.label(format!("disk {}", if h.disk.is_empty() { "?" } else { &h.disk }));
                    if let Some(a) = h.hb_age {
                        ui.separator();
                        let txt = format!("heartbeat {a} s ago");
                        ui.label(if a > 900 { RichText::new(txt).color(Color32::from_rgb(255, 150, 50)) } else { RichText::new(txt) });
                    }
                } else {
                    ui.separator();
                    ui.label("heartbeat: off");
                }
                if !h.note.is_empty() {
                    ui.separator();
                    ui.label(RichText::new(&h.note).color(Color32::from_rgb(255, 150, 50)));
                }
                if !self.wg_msg.is_empty() {
                    ui.separator();
                    ui.label(&self.wg_msg);
                }
                if !self.copy_note.is_empty() {
                    ui.separator();
                    ui.label(RichText::new(&self.copy_note).color(Color32::from_rgb(120, 220, 120)));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(if self.dark { "Light mode" } else { "Dark mode" }).clicked() {
                        self.dark = !self.dark;
                        ctx.set_theme(if self.dark { egui::Theme::Dark } else { egui::Theme::Light });
                    }
                });
            });
        });

        let mut to_copy: Option<String> = None;
        let mut pick_changed = false;
        let (pressed, down, released, ppos) =
            ctx.input(|i| (i.pointer.primary_pressed(), i.pointer.primary_down(), i.pointer.primary_released(), i.pointer.interact_pos()));
        let mut clear_now = false;
        let drag_from = &mut self.drag_from;
        let drag_multi = &mut self.drag_multi;
        let mut new_filter: Option<String> = None;
        let mut persist_seen: Option<String> = None;
        let text_sel = egui::text_selection::LabelSelectionState::load(ctx).has_selection();
        egui::CentralPanel::default().show(ctx, |ui| {
            let t = &mut self.tabs[self.sel];
            t.unread = 0;
            if let Some(hash) = acknowledge_alert(t) {
                persist_seen = Some(hash);
            }
            let f = t.filter.to_lowercase();
            let idx: Vec<usize> = if f.is_empty() {
                (0..t.lines.len()).collect()
            } else {
                (0..t.lines.len()).filter(|&i| strip_ansi(&t.lines[i].1).to_lowercase().contains(&f)).collect()
            };
            let picked_text = |t: &Tab| -> String {
                t.lines.iter().filter(|(q, _)| t.picked.contains(q)).map(|(_, l)| strip_ansi(l)).collect::<Vec<_>>().join("\n")
            };
            let visible_text = |t: &Tab, idx: &[usize]| -> String {
                idx.iter().map(|&i| strip_ansi(&t.lines[i].1)).collect::<Vec<_>>().join("\n")
            };

            ui.horizontal(|ui| {
                ui.label("filter:");
                ui.add(egui::TextEdit::singleline(&mut t.filter).desired_width(260.0).hint_text("text to match"));
                if t.kind == Kind::Stream {
                    ui.checkbox(&mut t.follow, "follow");
                    // Emptying the buffer mid-frame would leave this frame's row list pointing
                    // at lines that no longer exist (the 0.1.6 crash): clear after the frame.
                    if ui.button("clear").clicked() {
                        clear_now = true;
                    }
                }
                ui.separator();
                if ui.add_enabled(!t.picked.is_empty(), egui::Button::new(format!("copy selected ({})", t.picked.len()))).clicked() {
                    to_copy = Some(picked_text(t));
                }
                if ui.button("copy visible").clicked() {
                    to_copy = Some(visible_text(t, &idx));
                }
                if !t.picked.is_empty() && ui.button("deselect").clicked() {
                    t.picked.clear();
                    t.anchor = None;
                }
                ui.separator();
                ui.label(RichText::new(&t.status).italics());
                ui.label(format!("· {} lines", t.lines.len()));
                if !t.picked.is_empty() || text_sel {
                    ui.label(RichText::new("· paused while something is selected (Esc clears)").color(Color32::from_rgb(240, 200, 80)));
                }
            });
            ui.separator();

            // Keyboard: Ctrl+C copies the selection (egui turns Ctrl+C into Event::Copy),
            // unless a text field has focus; Esc clears; Ctrl+A selects everything visible.
            let typing = ui.ctx().memory(|m| m.focused().is_some());
            if !typing {
                let (copy, esc, all) = ui.input(|i| {
                    (
                        i.events.iter().any(|e| matches!(e, egui::Event::Copy)),
                        i.key_pressed(egui::Key::Escape),
                        i.modifiers.command && i.key_pressed(egui::Key::A),
                    )
                });
                if all {
                    t.picked = idx.iter().map(|&i| t.lines[i].0).collect();
                    pick_changed = true;
                }
                // Home/End/PageUp/PageDown/arrows scroll the log. End re-pins to the newest line.
                let (home, end, pgup, pgdn, up, dn) = ui.input(|i| {
                    (
                        i.key_pressed(egui::Key::Home),
                        i.key_pressed(egui::Key::End),
                        i.key_pressed(egui::Key::PageUp),
                        i.key_pressed(egui::Key::PageDown),
                        i.key_pressed(egui::Key::ArrowUp),
                        i.key_pressed(egui::Key::ArrowDown),
                    )
                });
                let page = (t.view_h - 2.0 * ui.text_style_height(&egui::TextStyle::Monospace)).max(20.0);
                let line = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0) + ui.spacing().item_spacing.y;
                if home {
                    t.jump = Some(0.0);
                    t.pinned = false;
                }
                if end {
                    t.jump = None;
                    t.pinned = true;
                    t.follow = true;
                }
                for (hit, d) in [(pgup, -page), (pgdn, page), (up, -line), (dn, line)] {
                    if hit {
                        t.jump = Some((t.offset + d).max(0.0));
                        if d < 0.0 {
                            t.pinned = false;
                        }
                    }
                }
                if esc {
                    t.picked.clear();
                    t.anchor = None;
                    let mut st = egui::text_selection::LabelSelectionState::load(ui.ctx());
                    st.clear_selection();
                    st.store(ui.ctx());
                }
                // A text selection inside a line wins: egui copies it itself.
                if copy && !auto && !text_sel && !t.picked.is_empty() {
                    to_copy = Some(picked_text(t));
                }
            }

            let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0);
            let link = if self.dark { Color32::from_rgb(110, 170, 255) } else { Color32::from_rgb(20, 80, 200) };
            let hl = if self.dark { Color32::from_rgb(40, 70, 120) } else { Color32::from_rgb(180, 205, 245) };
            // Following: a tab that sits at its newest line stays there, across new lines and
            // tab switches. Scrolling up (wheel, scrollbar, keys) un-pins it; scrolling back to
            // the bottom or pressing End pins it again. A selection freezes the view so lines
            // don't move under the mouse; pinning resumes when it's cleared.
            let frozen = !t.picked.is_empty() || text_sel;
            // A wheel or touchpad scroll upwards over the log un-pins at once (smooth scrolling
            // would otherwise deliver it in pieces too small to escape the pin).
            if ui.ui_contains_pointer() && ui.input(|i| i.raw_scroll_delta.y > 0.0 || i.smooth_scroll_delta.y > 0.0) {
                t.pinned = false;
            }
            let row_step = row_h + ui.spacing().item_spacing.y;
            let content_h = (idx.len() as f32 * row_step - ui.spacing().item_spacing.y).max(0.0);
            let bottom = (content_h - t.view_h).max(0.0);
            let follow = t.follow && t.kind == Kind::Stream && t.pinned && !frozen;
            let mut area = egui::ScrollArea::both().id_salt(t.title).auto_shrink([false, false]);
            if let Some(y) = t.jump.take() {
                area = area.vertical_scroll_offset(y.min(bottom));
            } else if follow {
                area = area.vertical_scroll_offset(bottom);
            }
            let out = area.show_rows(ui, row_h, idx.len(), |ui, range| {
                    let mut under: Option<u64> = None;
                    for row in range {
                        let i = idx[row];
                        let (seq, ref line) = t.lines[i];
                        let on = t.picked.contains(&seq);
                        // Reserve a slot behind the text so the highlight is drawn under it.
                        let bg = ui.painter().add(egui::Shape::Noop);
                        let mut job = layout(line, base);
                        mark_urls(&mut job, link);
                        let resp = ui.add(egui::Label::new(job).selectable(true).extend());
                        if on {
                            let r = egui::Rect::from_min_max(egui::pos2(ui.max_rect().left(), resp.rect.top()), egui::pos2(ui.max_rect().right(), resp.rect.bottom()));
                            ui.painter().set(bg, egui::Shape::rect_filled(r, 0.0, hl));
                        }
                        // Which line is the pointer on (by height only, so a sweep past the
                        // end of a short line still counts)?
                        if let Some(p) = ppos {
                            if p.y >= resp.rect.top() && p.y < resp.rect.bottom() {
                                under = Some(seq);
                                // Start a sweep only on the text, never on the scrollbars (which
                                // float over the right and bottom edges of the view).
                                let clip = ui.clip_rect();
                                let sc = &ui.spacing().scroll;
                                let bar = sc.bar_width + sc.bar_inner_margin + sc.bar_outer_margin + 4.0;
                                let on_text = clip.contains(p) && p.x < clip.right() - bar && p.y < clip.bottom() - bar;
                                if pressed && on_text {
                                    *drag_from = Some(seq);
                                    *drag_multi = false;
                                }
                            }
                        }
                        if resp.clicked() {
                            let m = ui.input(|i| i.modifiers);
                            if m.shift {
                                if let Some(a) = t.anchor {
                                    let (lo, hi) = if a <= seq { (a, seq) } else { (seq, a) };
                                    if !m.command {
                                        t.picked.clear();
                                    }
                                    for &j in &idx {
                                        let q = t.lines[j].0;
                                        if q >= lo && q <= hi {
                                            t.picked.insert(q);
                                        }
                                    }
                                    pick_changed = true;
                                } else {
                                    t.picked.insert(seq);
                                    t.anchor = Some(seq);
                                }
                            } else if m.command {
                                if !t.picked.remove(&seq) {
                                    t.picked.insert(seq);
                                }
                                t.anchor = Some(seq);
                                pick_changed = true;
                            } else {
                                t.picked.clear();
                                t.picked.insert(seq);
                                t.anchor = Some(seq);
                            }
                        }
                        resp.context_menu(|ui| {
                            for url in find_urls(line) {
                                let shown: String = if url.chars().count() > 70 { format!("{}…", url.chars().take(70).collect::<String>()) } else { url.clone() };
                                if ui.button(format!("Open {shown}")).on_hover_text(&url).clicked() {
                                    ui.ctx().open_url(egui::OpenUrl::new_tab(url.clone()));
                                    ui.close_menu();
                                }
                                if ui.button("Copy link").clicked() {
                                    to_copy = Some(url.clone());
                                    ui.close_menu();
                                }
                            }
                            let ips = find_ips(line);
                            for ip in &ips {
                                if ui.button(format!("Copy {ip}")).clicked() {
                                    to_copy = Some(ip.clone());
                                    ui.close_menu();
                                }
                                if ui.button(format!("Filter on {ip}")).clicked() {
                                    new_filter = Some(ip.clone());
                                    ui.close_menu();
                                }
                            }
                            if !ips.is_empty() {
                                ui.separator();
                            }
                            if ui.button("Copy line").clicked() {
                                to_copy = Some(strip_ansi(line));
                                ui.close_menu();
                            }
                            if t.picked.len() > 1 && ui.button(format!("Copy {} selected lines", t.picked.len())).clicked() {
                                to_copy = Some(picked_text(t));
                                ui.close_menu();
                            }
                        });
                    }
                    // Sweep: once the button is held and the pointer has left the starting
                    // line, select whole lines from there to here (text selection can't span
                    // separately laid-out lines reliably).
                    if down {
                        if let (Some(a), Some(b)) = (*drag_from, under) {
                            if a != b || *drag_multi {
                                *drag_multi = true;
                                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                                let sel: BTreeSet<u64> = idx.iter().map(|&j| t.lines[j].0).filter(|q| *q >= lo && *q <= hi).collect();
                                if sel != t.picked {
                                    t.picked = sel;
                                    t.anchor = Some(a);
                                    pick_changed = true;
                                }
                            }
                        }
                    }
                });
            t.offset = out.state.offset.y;
            t.view_h = out.inner_rect.height();
            if !frozen {
                // At (or within a line of) the bottom = pinned; anywhere else = reading history.
                let content = out.content_size.y;
                t.pinned = t.offset + t.view_h >= content - row_step * 1.5 || content <= t.view_h;
            }
            if let Some(f) = new_filter {
                t.filter = f;
                t.picked.clear();
                t.anchor = None;
            }
        });
        if let Some(hash) = persist_seen {
            persist_digest_seen_async(self.digest_seen_path.clone(), hash);
        }
        if clear_now {
            let t = &mut self.tabs[self.sel];
            t.lines.clear();
            t.picked.clear();
            t.anchor = None;
            t.pinned = true;
            t.offset = 0.0;
        }
        if let Some(text) = to_copy {
            ctx.copy_text(text);
        }
        self.mirror_to_primary(ctx, auto);

        // Line sweep in progress: drop egui's partial text highlight so only whole lines show.
        if self.drag_multi {
            let mut st = egui::text_selection::LabelSelectionState::load(ctx);
            if st.has_selection() {
                st.clear_selection();
                st.store(ctx);
            }
        }
        // Whatever was just selected becomes PRIMARY (middle-click) on X11/Linux only.
        #[cfg(target_os = "linux")]
        if pick_changed && !self.drag_multi {
            let t = &self.tabs[self.sel];
            let text = t.lines.iter().filter(|(q, _)| t.picked.contains(q)).map(|(_, l)| strip_ansi(l)).collect::<Vec<_>>().join("\n");
            if !text.is_empty() {
                let ok = self.set_primary(&text);
                self.note(&text, "selected (middle-click pastes)", Some(ok));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pick_changed;
        if released {
            #[cfg(target_os = "linux")]
            if self.drag_multi {
                let t = &self.tabs[self.sel];
                let text = t.lines.iter().filter(|(q, _)| t.picked.contains(q)).map(|(_, l)| strip_ansi(l)).collect::<Vec<_>>().join("\n");
                if !text.is_empty() {
                    let ok = self.set_primary(&text);
                    self.note(&text, "selected (middle-click pastes)", Some(ok));
                }
            } else if text_sel || egui::text_selection::LabelSelectionState::load(ctx).has_selection() {
                // Text selected inside one line: have egui hand it over next frame.
                self.auto_primary_next = true;
                ctx.request_repaint();
            }
            self.drag_from = None;
            self.drag_multi = false;
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        for c in self.children.lock().unwrap().iter_mut() {
            let _ = c.kill();
        }
    }
}

/// `--check SECONDS`: no window. Runs every tab's command once, as the app does (streams
/// with -n 200, read for SECONDS; the others once), prints each line as "<tab>\t<line>",
/// then "SUMMARY\t<tab>\t<lines>\t<OK|QUIET|FAIL>\t<detail>" per tab:
///   OK     lines arrived
///   QUIET  connected, no lines (a stream still running at the end, or a command that
///          exited 0 with no output): fine, the source is just quiet
///   FAIL   ssh couldn't connect (exit 255), or the viewer failed (non-zero exit: vh-view
///          refused it, sudo or the script errored)
/// "Connected" means ssh logged in: in this mode ssh runs with LogLevel=VERBOSE, and a tab
/// with no output is QUIET only if ssh printed "Authenticated to"; still waiting for that
/// at the end (a stalled tunnel, a slow key exchange) is FAIL. A tab with no lines is
/// never stopped before 12 s. Exit 0 when no tab FAILed.
fn run_check(secs: u64) -> i32 {
    if !wg_up() {
        #[cfg(windows)]
        eprintln!(
            "clusterwatch --check: WireGuard tunnel '{}' is not running (activate WireGuardTunnel${} in the WireGuard app, or set wg_interface = \"\" to skip)",
            cfg().wg_interface,
            cfg().wg_interface
        );
        #[cfg(not(windows))]
        eprintln!("clusterwatch --check: WireGuard interface {} is down", cfg().wg_interface);
        return 2;
    }
    let start = std::time::Instant::now();
    let deadline = start + Duration::from_secs(secs);
    let quiet_floor = start + Duration::from_secs(12);
    let mut handles = Vec::new();
    for (title, cmd, kind) in TABS {
        let mut remote: Vec<String> = cmd.split(' ').map(String::from).collect();
        handles.push(thread::spawn(move || -> (String, Vec<String>, &'static str, String) {
            if kind == Kind::Stream {
                remote.extend(["-n".to_string(), "200".to_string()]);
            }
            let mut ssh = match ssh_cmd_with(&remote, &["-o", "LogLevel=VERBOSE"]) {
                Ok(c) => c,
                Err(e) => return (title.to_string(), Vec::new(), "FAIL", e),
            };
            let mut child = match ssh.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
                Ok(c) => c,
                Err(e) => return (title.to_string(), Vec::new(), "FAIL", format!("cannot run ssh: {e}")),
            };
            // ssh's stderr, read as it comes: "Authenticated to" = logged in; the rest is the error
            let errlog = Arc::new(Mutex::new(Vec::<String>::new()));
            let err = child.stderr.take().unwrap();
            let el = errlog.clone();
            thread::spawn(move || {
                for l in BufReader::new(err).lines().map_while(Result::ok) {
                    el.lock().unwrap().push(l);
                }
            });
            let (tx, rx) = mpsc::channel();
            let out = child.stdout.take().unwrap();
            thread::spawn(move || {
                for l in BufReader::new(out).lines().map_while(Result::ok) {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
            });
            let mut lines = Vec::new();
            let mut closed = false;
            loop {
                let until = if lines.is_empty() { deadline.max(quiet_floor) } else { deadline };
                let left = until.saturating_duration_since(std::time::Instant::now());
                match rx.recv_timeout(left.min(Duration::from_millis(500))) {
                    Ok(l) => lines.push(l),
                    Err(mpsc::RecvTimeoutError::Timeout) if left.is_zero() => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        closed = true;
                        break;
                    }
                }
            }
            let authed = || errlog.lock().unwrap().iter().any(|l| l.starts_with("Authenticated to "));
            // the error, without ssh's verbose chatter
            let err_tail = || {
                thread::sleep(Duration::from_millis(200)); // let the reader catch up
                let log = errlog.lock().unwrap();
                log.iter()
                    .rev()
                    .find(|l| !(l.starts_with("Authenticated to ") || l.starts_with("Transferred: ") || l.starts_with("Bytes per second")))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_default()
            };
            // stdout closed = the command ended: wait for its status (it closes stdout a moment
            // before it can be reaped, so try_wait() could still say "running")
            let status = if closed { child.wait().map(Some) } else { child.try_wait() };
            let (state, detail) = match status {
                // still running: streaming or computing, if ssh logged in
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if lines.is_empty() && !authed() {
                        ("FAIL", "no connection: ssh hadn't logged in by the end (tunnel down or stalled?)".to_string())
                    } else if lines.is_empty() {
                        ("QUIET", "connected, no lines".to_string())
                    } else if kind == Kind::Stream {
                        ("OK", "streaming (stopped at the deadline)".to_string())
                    } else {
                        ("OK", "still running at the deadline (output so far)".to_string())
                    }
                }
                Ok(Some(st)) if st.success() => {
                    if lines.is_empty() { ("QUIET", "exited ok, no output".to_string()) } else { ("OK", "exited ok".to_string()) }
                }
                Ok(Some(st)) if st.code() == Some(255) => ("FAIL", format!("ssh failed: {}", err_tail())),
                Ok(Some(st)) => ("FAIL", format!("viewer error ({st}): {}", err_tail())),
                Err(e) => ("FAIL", format!("wait failed: {e}")),
            };
            (title.to_string(), lines, state, detail)
        }));
    }
    let mut failed = false;
    let mut summary = Vec::new();
    for h in handles {
        let (title, lines, state, detail) =
            h.join().unwrap_or_else(|_| ("?".into(), Vec::new(), "FAIL", "panicked".into()));
        for l in &lines {
            println!("{title}\t{l}");
        }
        failed |= state == "FAIL";
        summary.push(format!("SUMMARY\t{title}\t{}\t{state}\t{detail}", lines.len()));
    }
    for s in summary {
        println!("{s}");
    }
    if failed { 1 } else { 0 }
}

fn print_help() {
    println!(
        "clusterwatch {} — desktop log viewer for a vanityhost cluster\n\n\
         USAGE:\n  \
           clusterwatch [--config FILE] [--tab N] [--check [SECONDS]]\n  \
           clusterwatch --help | --version\n\n\
         OPTIONS:\n  \
           --config FILE      TOML config file (default: {})\n  \
           --tab N            initial tab index (0..5, or 6 for Digest when digest_file is set)\n  \
           --check [SECONDS]  headless connection check for all tabs (default 20 s), no window\n  \
           -h, --help         print this help and exit\n  \
           -V, --version      print version and exit",
        env!("CARGO_PKG_VERSION"),
        default_config_path()
    );
}

#[cfg(windows)]
fn native_options(title: &str) -> eframe::NativeOptions {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    use eframe::wgpu;

    let mut setup = WgpuSetupCreateNew::default();
    // Prefer Direct3D 12 on Windows: works on hardware GPUs and automatically falls back to
    // Microsoft's built-in WARP software rasteriser on VMs, RDP, and basic display drivers
    // (where Windows' GDI OpenGL is only 1.1 and glow cannot start).
    setup.instance_descriptor.backends =
        wgpu::Backends::from_env().unwrap_or(wgpu::Backends::DX12);
    setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        let mut compatible: Vec<&wgpu::Adapter> = adapters
            .iter()
            .filter(|a| surface.is_none_or(|s| a.is_surface_supported(s)))
            .collect();
        compatible.sort_by_key(|a| match a.get_info().device_type {
            wgpu::DeviceType::DiscreteGpu => 0,
            wgpu::DeviceType::IntegratedGpu => 1,
            wgpu::DeviceType::VirtualGpu => 2,
            wgpu::DeviceType::Cpu => 3, // Microsoft Basic Render Driver (WARP)
            wgpu::DeviceType::Other => 4,
        });
        compatible.first().map(|a| (*a).clone()).ok_or_else(|| {
            if adapters.is_empty() {
                "no Direct3D 12 graphics adapters found (including Microsoft WARP)".to_string()
            } else {
                let names: Vec<String> = adapters
                    .iter()
                    .map(|a| {
                        let i = a.get_info();
                        format!("{} ({:?}, {:?})", i.name, i.device_type, i.backend)
                    })
                    .collect();
                format!(
                    "none of the available graphics adapters support this window: {}",
                    names.join("; ")
                )
            }
        })
    }));
    setup.device_descriptor = Arc::new(|adapter| wgpu::DeviceDescriptor {
        label: Some("clusterwatch wgpu device"),
        required_features: wgpu::Features::default(),
        required_limits: wgpu::Limits::downlevel_webgl2_defaults()
            .using_resolution(adapter.limits()),
        memory_hints: wgpu::MemoryHints::MemoryUsage,
    });

    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1250.0, 780.0])
            .with_title(title),
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: WgpuConfiguration {
            wgpu_setup: WgpuSetup::CreateNew(setup),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[cfg(not(windows))]
fn native_options(title: &str) -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1250.0, 780.0])
            .with_title(title),
        ..Default::default()
    }
}

fn format_gui_error(detail: &str, is_windows: bool) -> String {
    if is_windows {
        format!(
            "clusterwatch: could not initialise the graphics window (Direct3D 12 / WARP):\n  \
             {detail}\n\n\
             What to try:\n  \
               - Update your Windows display drivers (or install Windows Updates).\n  \
               - In a virtual machine, enable 3D acceleration or make sure Direct3D 12 / Microsoft Basic Render Driver (WARP) is available.\n  \
               - To test your SSH connection without opening a window, run: clusterwatch.exe --check 10"
        )
    } else {
        format!("clusterwatch: {detail}")
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().skip(1).any(|a| a == "-V" || a == "--version") {
        println!("clusterwatch {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let (config, path) = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("clusterwatch: {e}");
            std::process::exit(2);
        }
    };
    let title = config.title.clone();
    let _ = CFG.set(config);
    if let Some(i) = args.iter().position(|a| a == "--check") {
        let secs = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(20);
        eprintln!("clusterwatch --check: config {path}, {secs} s");
        std::process::exit(run_check(secs));
    }
    let opts = native_options(&title);
    if let Err(e) = eframe::run_native("clusterwatch", opts, Box::new(|cc| Ok(Box::new(App::new(cc))))) {
        eprintln!("{}", format_gui_error(&e.to_string(), cfg!(windows)));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        acknowledge_alert, ansi_color, apply_replace, default_config_path_for,
        default_digest_seen_path_for, expand_path_for, find_ips, find_urls, format_copy_note,
        format_gui_error, is_sha256_hex, load_digest_seen, locate_windows_ssh, parse_digest,
        parse_sc_query_running, save_digest_seen, sha256_hex, strip_ansi, valid_wg_name,
        windows_ssh_candidates, Config, DigestPoll, DigestWatcher, Kind, ReconnectDeduper,
        ReconnectEvent, Tab, RECONNECTED_MARKER,
    };
    use std::collections::{BTreeSet, VecDeque};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    #[test]
    fn sr36_rsync_e_paths() {
        assert!(super::rsync_e_safe("/home/a/.ssh/logmon ed25519"));
        for bad in ["/home/a/it's", "/a/\"b", "/a\\b", "/a\nb", "/a\u{7f}"] {
            assert!(!super::rsync_e_safe(bad), "{bad:?} accepted");
        }
    }
    #[test]
    fn ips() {
        assert_eq!(find_ips("TELESCOPE: IN=enp5s0f0 SRC=203.0.113.9 DST=198.51.100.219 PROTO=TCP SPT=443 DPT=23"), vec!["203.0.113.9", "198.51.100.219"]);
        assert_eq!(find_ips("12:34:56 conn from 192.0.2.7:51544 mac aa:bb:cc:dd:ee:ff"), vec!["192.0.2.7"]);
        assert_eq!(find_ips("v6 [2001:db8::1]:443 and ::1 and \u{1b}[31m10.0.0.1\u{1b}[0m."), vec!["2001:db8::1", "::1", "10.0.0.1"]);
        assert!(find_ips("status 404 1234 bytes 2026-11-30").is_empty());
    }

    #[test]
    fn urls() {
        assert_eq!(find_urls("Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"), vec!["https://openai.com/searchbot"]);
        assert_eq!(find_urls("see http://a.example/x?y=1, and \"https://b.example/\"."), vec!["http://a.example/x?y=1", "https://b.example/"]);
        assert!(find_urls("GET /http-check httpd https:// plain").is_empty());
    }

    #[test]
    fn config_paths_linux_and_windows() {
        assert_eq!(
            default_config_path_for(true, Some(r"C:\Users\Alice\AppData\Roaming"), None, r"C:\Users\Alice"),
            r"C:\Users\Alice\AppData\Roaming\clusterwatch\config.toml"
        );
        assert_eq!(
            default_config_path_for(true, Some(r"C:\Users\Alice\AppData\Roaming\"), None, r"C:\Users\Alice"),
            r"C:\Users\Alice\AppData\Roaming\clusterwatch\config.toml"
        );
        assert_eq!(
            default_config_path_for(true, None, None, r"C:\Users\Alice"),
            r"C:\Users\Alice\AppData\Roaming\clusterwatch\config.toml"
        );
        assert_eq!(
            default_config_path_for(false, None, None, "/home/alice"),
            "/home/alice/.config/clusterwatch/config.toml"
        );
        assert_eq!(
            default_config_path_for(false, None, Some("/tmp/xdg"), "/home/alice"),
            "/tmp/xdg/clusterwatch/config.toml"
        );
    }

    #[test]
    fn path_expansion_windows_and_linux() {
        let win_home = r"C:\Users\Alice Smith";
        let win_appdata = Some(r"C:\Users\Alice Smith\AppData\Roaming");
        assert_eq!(
            expand_path_for("~/.ssh/viewer_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(r"~\.ssh\viewer_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(r"%USERPROFILE%\.ssh\viewer_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(r"%APPDATA%\clusterwatch\viewer_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\AppData\Roaming\clusterwatch\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for("IdentityFile=~/.ssh/viewer_ed25519", win_home, win_appdata, true),
            r"IdentityFile=C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(r"C:\Keys\my key\viewer_ed25519", win_home, win_appdata, true),
            r"C:\Keys\my key\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for("~/.ssh/viewer_ed25519", "/home/alice", None, false),
            "/home/alice/.ssh/viewer_ed25519"
        );
    }

    #[test]
    fn windows_ssh_locator_order_and_errors() {
        let cands = windows_ssh_candidates(
            Some(r"C:\Windows"),
            Some(r#""C:\Program Files\Git\usr\bin";C:\Windows\System32\OpenSSH\;C:\Tools"#),
        );
        assert_eq!(cands[0], PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"));
        assert_eq!(cands[1], PathBuf::from(r"C:\Windows\Sysnative\OpenSSH\ssh.exe"));
        assert_eq!(cands[2], PathBuf::from(r"C:\Program Files\Git\usr\bin\ssh.exe"));
        assert_eq!(cands[3], PathBuf::from(r"C:\Tools\ssh.exe"));
        assert_eq!(cands.len(), 4); // duplicate System32\OpenSSH entry deduplicated

        // Prefers built-in System32 OpenSSH over PATH
        let found = locate_windows_ssh(Some(r"C:\Windows"), Some(r"C:\Tools"), |p| {
            p == Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe")
                || p == Path::new(r"C:\Tools\ssh.exe")
        });
        assert_eq!(found.unwrap(), PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"));

        // Falls back to PATH when System32 OpenSSH is absent
        let fallback = locate_windows_ssh(Some(r"C:\Windows"), Some(r"C:\Tools"), |p| {
            p == Path::new(r"C:\Tools\ssh.exe")
        });
        assert_eq!(fallback.unwrap(), PathBuf::from(r"C:\Tools\ssh.exe"));

        // Clear actionable error when missing everywhere
        let err = locate_windows_ssh(Some(r"D:\Win"), Some(r"C:\Tools"), |_| false).unwrap_err();
        assert!(err.contains(r"D:\Win\System32\OpenSSH\ssh.exe"), "got: {err}");
        assert!(err.contains("OpenSSH Client"), "got: {err}");
    }

    #[test]
    fn windows_wireguard_sc_query_parsing() {
        let running = "\
SERVICE_NAME: WireGuardTunnel$vanityhost
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
";
        let stopped = "\
SERVICE_NAME: WireGuardTunnel$vanityhost
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 1  STOPPED
";
        let missing = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\nThe specified service does not exist as an installed service.";
        assert!(parse_sc_query_running(running));
        assert!(!parse_sc_query_running(stopped));
        assert!(!parse_sc_query_running(missing));

        assert!(valid_wg_name("wg0"));
        assert!(valid_wg_name("vanityhost-prod_1"));
        assert!(!valid_wg_name(""));
        assert!(!valid_wg_name("wg0 & calc"));
        assert!(!valid_wg_name("bad name"));
    }

    #[test]
    fn copy_note_hides_primary_on_windows() {
        assert_eq!(format_copy_note("hello", "copied", None), "copied: hello");
        assert_eq!(format_copy_note("hello", "copied", Some(true)), "copied: hello");
        assert_eq!(
            format_copy_note("hello", "copied", Some(false)),
            "copied: hello (PRIMARY unavailable)"
        );
    }

    #[test]
    fn gui_error_message_is_actionable_on_windows() {
        let msg = format_gui_error("NoSuitableAdapterFound", true);
        assert!(msg.contains("Direct3D 12 / WARP"));
        assert!(msg.contains("display drivers"));
        assert!(msg.contains("3D acceleration"));
        assert!(msg.contains("--check 10"));
        assert_eq!(format_gui_error("boom", false), "clusterwatch: boom");
    }

    fn feed(d: &mut ReconnectDeduper, lines: &[&str]) -> Vec<ReconnectEvent> {
        let mut out = Vec::new();
        for l in lines {
            out.extend(d.push((*l).to_string()));
        }
        out.extend(d.finish_backlog());
        out
    }

    #[test]
    fn reconnect_overlapping_backlog_drops_duplicates_keeps_new() {
        let mut d = ReconnectDeduper::new(20);
        for l in ["l1", "l2", "l3", "l4", "l5"] {
            assert_eq!(d.push(l.into()), vec![ReconnectEvent::Line(l.into())]);
        }

        // Partial overlap: l3..l5 already shown, l6..l7 arrived during the gap
        d.start_reconnect();
        let evs = feed(&mut d, &["l3", "l4", "l5", "l6", "l7"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("l6".into()),
                ReconnectEvent::Line("l7".into()),
            ]
        );

        // Full overlap (nothing arrived during the gap): only the marker is shown,
        // and the next live line passes straight through
        d.start_reconnect();
        let evs = feed(&mut d, &["l4", "l5", "l6", "l7"]);
        assert_eq!(evs, vec![ReconnectEvent::Marker]);
        assert_eq!(d.push("l8".into()), vec![ReconnectEvent::Line("l8".into())]);
    }

    #[test]
    fn reconnect_no_overlap_gap_longer_than_backlog_keeps_all() {
        let mut d = ReconnectDeduper::new(5);
        for i in 1..=10 {
            d.push(format!("old-{i}"));
        }

        // Gap longer than the 5-line backlog: none of the new lines overlap
        d.start_reconnect();
        let evs = feed(&mut d, &["new-1", "new-2", "new-3", "new-4", "new-5"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("new-1".into()),
                ReconnectEvent::Line("new-2".into()),
                ReconnectEvent::Line("new-3".into()),
                ReconnectEvent::Line("new-4".into()),
                ReconnectEvent::Line("new-5".into()),
            ]
        );

        // False-start prefix: first line happens to match an older tail line, then diverges.
        // Must not drop the matching first line.
        let mut d2 = ReconnectDeduper::new(5);
        for l in ["a", "b", "c"] {
            d2.push(l.into());
        }
        d2.start_reconnect();
        let evs = feed(&mut d2, &["a", "x", "y"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("a".into()),
                ReconnectEvent::Line("x".into()),
                ReconnectEvent::Line("y".into()),
            ]
        );
    }

    #[test]
    fn reconnect_identical_repeated_lines_does_not_over_dedupe() {
        // Anchored run: 3 identical "dup" lines before disconnect, 2 more arrived in gap
        let mut d = ReconnectDeduper::new(20);
        for l in ["anchor", "dup", "dup", "dup"] {
            d.push(l.into());
        }
        d.start_reconnect();
        let evs = feed(&mut d, &["anchor", "dup", "dup", "dup", "dup", "dup"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("dup".into()),
                ReconnectEvent::Line("dup".into()),
            ]
        );

        // Unanchored run: only 3 identical lines ever seen, 2 more arrived in gap
        let mut d2 = ReconnectDeduper::new(20);
        for l in ["dup", "dup", "dup"] {
            d2.push(l.into());
        }
        d2.start_reconnect();
        let evs = feed(&mut d2, &["dup", "dup", "dup", "dup", "dup"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("dup".into()),
                ReconnectEvent::Line("dup".into()),
            ]
        );

        // Repeating pattern [a, b, a, b]: only the trailing [a, b] overlapped before "c"
        let mut d3 = ReconnectDeduper::new(20);
        for l in ["a", "b", "a", "b"] {
            d3.push(l.into());
        }
        d3.start_reconnect();
        let evs = feed(&mut d3, &["a", "b", "c"]);
        assert_eq!(
            evs,
            vec![ReconnectEvent::Marker, ReconnectEvent::Line("c".into())]
        );
    }

    #[test]
    fn reconnect_with_empty_backlog_preserves_history_and_emits_marker() {
        // Empty history + empty backlog -> marker only, then live line works
        let mut d = ReconnectDeduper::new(20);
        d.start_reconnect();
        assert_eq!(d.finish_backlog(), vec![ReconnectEvent::Marker]);
        assert_eq!(d.push("first".into()), vec![ReconnectEvent::Line("first".into())]);

        // Non-empty history + empty backlog -> marker only, history kept for next reconnect
        let mut d2 = ReconnectDeduper::new(20);
        for l in ["l1", "l2", "l3"] {
            d2.push(l.into());
        }
        d2.start_reconnect();
        assert_eq!(d2.finish_backlog(), vec![ReconnectEvent::Marker]);
        assert!(!d2.is_reconnecting());

        // Subsequent reconnect still knows l1..l3 were shown
        d2.start_reconnect();
        let evs = feed(&mut d2, &["l2", "l3", "l4"]);
        assert_eq!(
            evs,
            vec![ReconnectEvent::Marker, ReconnectEvent::Line("l4".into())]
        );

        // Failed reconnect (abort) leaves history intact and emits nothing
        d2.start_reconnect();
        d2.abort_reconnect();
        assert!(!d2.is_reconnecting());
        d2.start_reconnect();
        let evs = feed(&mut d2, &["l3", "l4", "l5"]);
        assert_eq!(
            evs,
            vec![ReconnectEvent::Marker, ReconnectEvent::Line("l5".into())]
        );
    }

    #[test]
    fn reconnected_marker_is_dim_and_strips_cleanly() {
        assert!(ansi_color("90").is_some());
        assert!(ansi_color("2").is_some());
        assert_eq!(strip_ansi(RECONNECTED_MARKER), "--- reconnected ---");
    }

    fn sample_digest(date: &str, defcon: u8, style: &str, prose: &str, facts: &str) -> String {
        format!(
            "VH-DIGEST date={date} defcon={defcon} style={style}\n\n\
             {prose}\n\n\
             --- facts ---\n\
             {facts}\n\n\
             prose: ollama m1 · style: {style} · numbers: computed · vh-digest 0.2.0\n\
             VH-DIGEST-END\n"
        )
    }

    fn dummy_digest_tab() -> Tab {
        let (_tx, rx) = mpsc::channel();
        Tab {
            title: "Digest",
            lines: VecDeque::new(),
            next_seq: 0,
            picked: BTreeSet::new(),
            anchor: None,
            unread: 0,
            alert: false,
            current_sig: String::new(),
            seen_problems: String::new(),
            status: String::new(),
            rx,
            filter: String::new(),
            follow: false,
            kind: Kind::File,
            pinned: false,
            offset: 0.0,
            view_h: 0.0,
            jump: None,
        }
    }

    fn temp_digest_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "clusterwatch-digest-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("latest.txt")
    }

    #[test]
    fn digest_tab_hidden_by_default() {
        assert!(Config::default().digest_file.is_empty());
    }

    #[test]
    fn digest_file_missing_then_appears_then_updates() {
        let path = temp_digest_path("lifecycle");
        let mut w = DigestWatcher::new(path.clone());

        // 1. Missing file
        assert_eq!(w.poll(), DigestPoll::Missing);

        // 2. File appears with DEFCON 4 (no red alert)
        let d1 = sample_digest(
            "2026-12-08",
            4,
            "shipping forecast",
            "Fair visibility, 300 routine probes.",
            "Day 2026-12-08 UTC, 24/24 hours of data\nDEFCON 4 (hostile-routine): 300",
        );
        std::fs::write(&path, &d1).unwrap();
        let p1 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated, got {other:?}"),
        };
        assert_eq!(p1.date, "2026-12-08");
        assert_eq!(p1.defcon, 4);
        assert_eq!(p1.style, "shipping forecast");
        assert!(p1.alert_sig.is_empty());
        assert!(p1.lines.iter().any(|l| l.contains("Fair visibility")));
        assert!(p1.lines.iter().any(|l| l == "--- facts ---"));
        assert!(p1.lines.iter().any(|l| l.contains("DEFCON 4 (hostile-routine): 300")));
        assert!(!p1.lines.iter().any(|l| l.contains("VH-DIGEST-END")));

        // Unchanged poll does not re-emit
        assert_eq!(w.poll(), DigestPoll::Unchanged);

        // Apply to a background Digest tab -> not red for DEFCON 4
        let mut tab = dummy_digest_tab();
        apply_replace(&mut tab, p1.lines, p1.alert_sig, false);
        assert!(!tab.alert);

        // 3. File updates to DEFCON 3 (turns red when not viewed, clears once viewed)
        let d2 = sample_digest(
            "2026-12-09",
            3,
            "noir detective",
            "Rain on the glass, 2 notable hits and 410 routine probes.",
            "Day 2026-12-09 UTC, 24/24 hours of data\nDEFCON 3 (notable): 2\nDEFCON 4 (hostile-routine): 410",
        );
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &d2).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let p2 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on new digest, got {other:?}"),
        };
        assert_eq!(p2.date, "2026-12-09");
        assert_eq!(p2.defcon, 3);
        assert!(!p2.alert_sig.is_empty());

        apply_replace(&mut tab, p2.lines.clone(), p2.alert_sig.clone(), false);
        assert!(tab.alert, "DEFCON 3 digest must turn tab red");

        // Viewing the tab clears the red alert, and re-applying the same digest stays cleared
        tab.seen_problems = tab.current_sig.clone();
        tab.alert = false;
        apply_replace(&mut tab, p2.lines, p2.alert_sig, false);
        assert!(!tab.alert, "already-viewed DEFCON 3 digest must stay cleared");

        // 4. Another new DEFCON 2 digest turns red again
        let d3 = sample_digest(
            "2026-12-10",
            2,
            "captain's log",
            "Captain's log: 1 serious alert overnight.",
            "Day 2026-12-10 UTC, 24/24 hours of data\nDEFCON 2 (serious): 1",
        );
        std::fs::write(&tmp, &d3).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let p3 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on DEFCON 2 digest, got {other:?}"),
        };
        apply_replace(&mut tab, p3.lines, p3.alert_sig, false);
        assert!(tab.alert, "new DEFCON 2 digest must turn tab red again");

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn digest_file_half_written_is_never_shown() {
        let path = temp_digest_path("halfwritten");
        let mut w = DigestWatcher::new(path.clone());

        // Half-written file on initial start (missing VH-DIGEST-END and truncated mid-facts)
        let partial = "VH-DIGEST date=2026-12-09 defcon=2 style=noir detective\n\nHalf of a sentence...\n\n--- facts ---\nDEFCON 2";
        std::fs::write(&path, partial).unwrap();
        assert_eq!(w.poll(), DigestPoll::Incomplete);
        // Must still refuse if polled again while incomplete
        assert_eq!(w.poll(), DigestPoll::Incomplete);

        // Once the complete file lands, the next poll loads it cleanly
        let full = sample_digest(
            "2026-12-09",
            2,
            "noir detective",
            "Complete prose with 1 DEFCON 2 event.",
            "Day 2026-12-09 UTC, 24/24 hours of data\nDEFCON 2 (serious): 1",
        );
        std::fs::write(&path, &full).unwrap();
        let loaded = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated after complete write, got {other:?}"),
        };
        assert_eq!(loaded.date, "2026-12-09");

        // Overwriting an existing good file with a half-written file must return Incomplete
        // (never replace with partial content) and recover when the complete write finishes
        std::fs::write(&path, "VH-DIGEST date=2026-12-10 defcon=1 style=haiku\n\ntruncated").unwrap();
        assert_eq!(w.poll(), DigestPoll::Incomplete);

        let full2 = sample_digest(
            "2026-12-10",
            1,
            "haiku",
            "Red sirens at dawn / one critical alarm sounds / check the logs at once\n\n1 DEFCON 1 event.",
            "Day 2026-12-10 UTC, 24/24 hours of data\nDEFCON 1 (critical): 1",
        );
        std::fs::write(&path, &full2).unwrap();
        let loaded2 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated after recovery, got {other:?}"),
        };
        assert_eq!(loaded2.date, "2026-12-10");
        assert_eq!(loaded2.defcon, 1);

        // Direct parser rejects malformed headers and missing sections
        assert!(parse_digest("").is_none());
        assert!(parse_digest("VH-DIGEST date=2026-12-10 defcon=0 style=noir\n\n--- facts ---\nVH-DIGEST-END\n").is_none());
        assert!(parse_digest("VH-DIGEST date=2026-12-10 defcon=6 style=noir\n\n--- facts ---\nVH-DIGEST-END\n").is_none());
        assert!(parse_digest("VH-DIGEST date=2026-12-10 defcon=3 style=noir\n\nno facts block\nVH-DIGEST-END\n").is_none());

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn digest_seen_paths_linux_and_windows() {
        assert_eq!(
            default_digest_seen_path_for(false, None, Some("/tmp/state"), "/home/alice"),
            PathBuf::from("/tmp/state/clusterwatch/digest-seen")
        );
        assert_eq!(
            default_digest_seen_path_for(false, None, None, "/home/alice"),
            PathBuf::from("/home/alice/.local/state/clusterwatch/digest-seen")
        );
        assert_eq!(
            default_digest_seen_path_for(true, Some(r"C:\Users\Alice\AppData\Local"), None, r"C:\Users\Alice"),
            PathBuf::from(r"C:\Users\Alice\AppData\Local\clusterwatch\digest-seen")
        );
        assert_eq!(
            default_digest_seen_path_for(true, None, None, r"C:\Users\Alice"),
            PathBuf::from(r"C:\Users\Alice\AppData\Local\clusterwatch\digest-seen")
        );
    }

    #[test]
    fn digest_seen_hash_round_trip() {
        let dir = temp_digest_path("seen-rt").parent().unwrap().to_path_buf();
        let state_path = dir.join("state").join("digest-seen");

        let d = sample_digest(
            "2026-12-09",
            2,
            "noir detective",
            "Secret body text that must never be persisted verbatim.",
            "Day 2026-12-09 UTC\nDEFCON 2 (serious): 1",
        );
        let parsed = parse_digest(&d).unwrap();
        assert!(is_sha256_hex(&parsed.alert_sig));
        assert!(!parsed.alert_sig.contains("Secret body text"));

        save_digest_seen(&state_path, &parsed.alert_sig).unwrap();
        assert_eq!(load_digest_seen(&state_path).as_deref(), Some(parsed.alert_sig.as_str()));

        // Verify stored file contains only the hash, no temp leftovers, and 0700/0600 modes on Unix
        let stored = std::fs::read_to_string(&state_path).unwrap();
        assert_eq!(stored.trim(), parsed.alert_sig);
        let parent = state_path.parent().unwrap();
        assert!(
            std::fs::read_dir(parent)
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().contains(".tmp.")),
            "temp file left behind after atomic rename"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(parent).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_seen_persists_across_restart_and_alerts_on_change() {
        let digest_path = temp_digest_path("seen-restart");
        let dir = digest_path.parent().unwrap().to_path_buf();
        let state_path = dir.join("state").join("digest-seen");

        let d1 = sample_digest(
            "2026-12-09",
            2,
            "noir detective",
            "First serious digest: 1 DEFCON 2 event.",
            "Day 2026-12-09 UTC\nDEFCON 2 (serious): 1",
        );
        std::fs::write(&digest_path, &d1).unwrap();

        // Run 1: no state file yet -> red alert on DEFCON 2
        let mut w1 = DigestWatcher::new(digest_path.clone());
        let p1 = match w1.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated, got {other:?}"),
        };
        let mut tab1 = dummy_digest_tab();
        tab1.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
        apply_replace(&mut tab1, p1.lines, p1.alert_sig, false);
        assert!(tab1.alert, "unseen DEFCON 2 digest must turn red");

        // User views the tab -> clears red alert and persists hash
        let saved_hash = acknowledge_alert(&mut tab1).expect("expected hash to persist");
        assert!(!tab1.alert);
        save_digest_seen(&state_path, &saved_hash).unwrap();

        // Run 2 (restart with the SAME digest file): must NOT turn red
        let mut w2 = DigestWatcher::new(digest_path.clone());
        let p2 = match w2.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on restart, got {other:?}"),
        };
        let mut tab2 = dummy_digest_tab();
        tab2.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
        apply_replace(&mut tab2, p2.lines, p2.alert_sig, false);
        assert!(!tab2.alert, "already-seen digest must stay not red after restart");

        // Digest changes to a new DEFCON 3 digest
        let d2 = sample_digest(
            "2026-12-10",
            3,
            "shipping forecast",
            "Second digest: 2 DEFCON 3 events.",
            "Day 2026-12-10 UTC\nDEFCON 3 (notable): 2",
        );
        std::fs::write(&digest_path, &d2).unwrap();

        // Run 3 (restart after digest changed): MUST turn red again
        let mut w3 = DigestWatcher::new(digest_path.clone());
        let p3 = match w3.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on changed digest, got {other:?}"),
        };
        let mut tab3 = dummy_digest_tab();
        tab3.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
        apply_replace(&mut tab3, p3.lines, p3.alert_sig, false);
        assert!(tab3.alert, "changed DEFCON 3 digest must turn red after restart");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_seen_corrupt_state_file_means_unseen_without_panic() {
        let digest_path = temp_digest_path("seen-corrupt");
        let dir = digest_path.parent().unwrap().to_path_buf();
        let state_path = dir.join("digest-seen");

        let d = sample_digest(
            "2026-12-09",
            3,
            "captain's log",
            "Log entry: 2 DEFCON 3 events.",
            "Day 2026-12-09 UTC\nDEFCON 3 (notable): 2",
        );
        std::fs::write(&digest_path, &d).unwrap();

        // Missing, empty, short, non-hex, and oversized state files all load as None
        assert!(load_digest_seen(&state_path).is_none());
        for garbage in [
            "".to_string(),
            "not-a-hash\n".to_string(),
            "z".repeat(64),
            "a".repeat(32),
            "a".repeat(512),
        ] {
            std::fs::write(&state_path, &garbage).unwrap();
            assert!(load_digest_seen(&state_path).is_none());

            let mut w = DigestWatcher::new(digest_path.clone());
            let parsed = match w.poll() {
                DigestPoll::Updated(p) => p,
                other => panic!("expected Updated, got {other:?}"),
            };
            let mut tab = dummy_digest_tab();
            tab.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
            apply_replace(&mut tab, parsed.lines, parsed.alert_sig, false);
            assert!(tab.alert, "corrupt state file must treat DEFCON 3 digest as unseen (red)");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
