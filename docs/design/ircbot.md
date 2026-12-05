# Design: `ircbot` role

Status: **draft (2026-12-04)** — design only, no code; awaiting operator review of §13 before implementation.

Goal: design the first container role built directly against vanityhost's role template (`docs/design/role-template.md`, manifest schema v1). `ircbot` connects to the cluster's ZNC bouncer and provides four functions:

1. **URL title expansion** (primary function): YouTube links via YouTube's oEmbed JSON endpoint; other `http`/`https` pages via `<title>` / `og:title`.
2. **`!seen <nick>`**: per-channel last-seen tracking in SQLite.
3. **Memos (`!tell` / `!memo`)**: short offline messages stored in SQLite and delivered on the recipient's next `JOIN` or `PRIVMSG`.
4. **Later phase (Phase 2, opt-in):** Discord bridge isolated in a third sandboxed process.

Starting point: `docs/design/role-template.md` §5.1, refined with the decisions in §8 (role-scoped `ignore_programs`, `backnet` `dnsmasq` `stop-dns-rebind`, required `pinned_date` + `pin-stale` / digest pin-age lines, host viewer registration, and hook guardrails).

---

## 1. Architecture and process layout

### 1.1 Single container, two privilege-separated processes

`ircbot` runs inside **one Incus container** on `backnet` (example placeholder `10.10.10.225`) with **two dedicated OS processes**, two separate system users, and two systemd units communicating over a local Unix domain socket:

```text
  ┌────────────────────────── Incus container: ircbot (10.10.10.225) ──────────────────────────┐
  │                                                                                            │
  │  ┌────────────────────────────────────┐        UDS (/run/ircbot-fetch/fetch.sock, 0660)    │
  │  │ ircbot (User=ircbot)               │ ──────────────────────────────────────────────►    │
  │  │ • IRCv3 TLS client → ZNC:6697      │   JSON request: { url, channel, nick }             │
  │  │ • SQLite /var/lib/ircbot/bot.db    │ ◄──────────────────────────────────────────────    │
  │  │ • Auth, rate limits, !seen, memos  │   JSON response: { ok, title | refused_reason }    │
  │  │ • Re-sanitises titles before IRC   │                                                    │
  │  │ • Landlock: RW /var/lib/ircbot,    │   ┌────────────────────────────────────────────┐   │
  │  │   TCP connect 6697 ONLY            │   │ ircbot-fetch (User=ircbot-fetch)           │   │
  │  └──────────────┬─────────────────────┘   │ • NO access to auth.toml or bot.db         │   │
  │                 │ TLS (cert-pinned)       │ • Pure-Rust DNS (A only) + private-IP guard│   │
  │                 │ to znc:6697             │ • Pinned SocketAddr TCP connect (80/443)   │   │
  │                 │                         │ • Manual redirect loop (re-checks every hop│   │
  │                 │                         │ • YouTube oEmbed JSON + html5ever streaming│   │
  │                 │                         │ • Landlock: ZERO FS, TCP connect 80/443    │   │
  │                 │                         └─────────────────────┬──────────────────────┘   │
  └─────────────────┼───────────────────────────────────────────────┼──────────────────────────┘
                    │ bridge isolate:                               │ inet edge forward:
                    │ $IRCBOT → $ZNC:6697/tcp                       │ 1. drop+BOT-OUT @private_and_internal
                    ▼                                               │ 2. accept $PUBIF ipv4 tcp {80,443}
            znc (10.10.10.223)                                      │ 3. drop+BOT-OUT everything else
                                                                    ▼
                                                             Public internet
```

**Why two processes inside one container (and not two containers in v0.1)?**
- **Blast-radius separation:** `ircbot-fetch` is the process exposed to arbitrary untrusted remote TLS, HTTP headers, gzip streams, and HTML. Running it as its own unprivileged UID (`ircbot-fetch`) with zero filesystem access after startup (Landlock empty FS ruleset) and Landlock `AccessNet` restricted to TCP `80`/`443` means a parser bug in `ircbot-fetch` cannot read `/etc/ircbot/auth.toml` (ZNC credentials), cannot read or corrupt `/var/lib/ircbot/bot.db`, and cannot connect to `znc:6697`, `logmon:514`, or non-80/443 ports.
- **Simpler operations:** Keeps one Incus container, one backup target, one `vh-ct-update` entry, one heartbeat, and zero extra Incus bridges.
- **Clean multi-container upgrade path:** Because `ircbot` and `ircbot-fetch` already talk over a narrow framed JSON IPC, if the operator later wants kernel network-namespace isolation so `ircbot-fetch` is not even attached to `backnet` at L2 (preventing a compromised fetcher that somehow escaped Landlock from touching `canary:80`), the role can move to `[[containers]]` (`role-template.md` Decision #3) with `ircbot-fetch` on a dedicated `private:ircbot` bridge without changing application logic.

### 1.2 IPC contract (`/run/ircbot-fetch/fetch.sock`)

- Created by `ircbot-fetch.service` inside `RuntimeDirectory=ircbot-fetch` (`0750 ircbot-fetch:ircbot`), socket mode `0660 ircbot-fetch:ircbot`.
- On every accepted connection, `ircbot-fetch` checks `SO_PEERCRED` and immediately closes any connection whose peer UID does not match `ircbot` (resolved once at startup before Landlock drops FS access).
- Wire format: newline-delimited JSON, hard cap `4096` bytes per message, `#[serde(deny_unknown_fields)]`:
  - Request: `{"id": 42, "url": "https://example.org/...", "channel": "#ops", "nick": "alice"}` (`channel` and `nick` are passed solely for structured `FETCH-REFUSED` audit logs, never sent to remote servers).
  - Response: `{"id": 42, "status": "ok", "kind": "youtube"|"web", "title": "..."}` or `{"id": 42, "status": "refused", "reason": "private_ip"|"bad_scheme"|...}` or `{"id": 42, "status": "error", "reason": "timeout"|"http_404"|...}`.
- Single-request-per-connection or short-lived request with an `11 s` read timeout in `ircbot` so a stalled fetch can never block the IRC event loop.

### 1.3 URL fetcher security and SSRF defense in depth

URL fetching is protected by **three independent layers** (aligning with `role-template.md` Decision #6):

1. **Layer 1 — `ircbot-fetch` application guard (stops SSRF before any packet leaves the process):**
   - **Strict URL parsing (`url` crate):**
     - Scheme must be `http` or `https` (case-insensitive). Reject `file://`, `gopher://`, `ftp://`, `data:`, `javascript:`, etc.
     - Reject embedded credentials (`user:pass@host`) and non-empty usernames/passwords.
     - **Ports `80` and `443` only:** `http` may only use port `80` (implicit or explicit); `https` may only use port `443` (implicit or explicit). Reject cross-port (`http://host:443`, `https://host:80`) and every other port (`:8080`, `:6697`, `:514`, `:22`, `:3306`, `:445`).
     - Reject IPv6 literal hosts (`[::1]`, `[fe80::1]`, `[::ffff:127.0.0.1]`) and zone IDs immediately (vanityhost container bridges are IPv4-only per `SR-18`).
     - Reject single-label / `.local` / `.internal` / `.incus` / `.localhost` hostnames unless explicitly exempted for lab testing (never in production).
   - **DNS resolution and post-resolution IP guard:**
     - Query **IPv4 `A` records only** via `hickory-resolver` talking to the `backnet` resolver learned from `/etc/resolv.conf` at startup (`3 s` timeout).
     - Validate **every** returned `Ipv4Addr` (if *any* A record in the RRset is disallowed, refuse the entire fetch). Refuse:
       - `0.0.0.0/8` ("this network")
       - `10.0.0.0/8` (RFC 1918 — covers default `backnet` and `honeynet`)
       - `100.64.0.0/10` (CGNAT, RFC 6598)
       - `127.0.0.0/8` (loopback)
       - `169.254.0.0/16` (link-local / cloud metadata)
       - `172.16.0.0/12` (RFC 1918)
       - `192.0.0.0/24` (IETF protocol assignments)
       - `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (RFC 5737 TEST-NETs; configurable allow-override for lab-only mock HTTP servers — see §11)
       - `192.168.0.0/16` (RFC 1918)
       - `198.18.0.0/15` (benchmarking)
       - `224.0.0.0/4` (multicast)
       - `240.0.0.0/4` (reserved & `255.255.255.255` broadcast)
       - **Configured `deny_cidrs`** rendered by `lib/render.py` from `config.toml`: `[uplink].block` (prevents the bot from SSRF'ing its own host/`www`/`ns`/`honey` public IPs!), `[backnet].cidr`, `[honeynet].cidr`, and `[wireguard].address`'s network.
   - **Pinned `SocketAddr` connect (zero TOCTOU DNS rebinding):**
     - `ircbot-fetch` opens `tokio::net::TcpStream::connect(SocketAddrV4::new(validated_ip, port))` directly and passes that already-connected stream to `tokio-rustls` (with SNI = original validated hostname) and `hyper` HTTP/1.1. The HTTP stack never performs a second DNS lookup.
   - **Manual redirect loop:**
     - Automatic redirect following is disabled. On HTTP `301`, `302`, `303`, `307`, `308`, resolve relative `Location` against the current URL and re-run the **entire** scheme, credential, port, hostname, DNS, and private-IP validation pipeline from scratch before opening the next socket.
     - Hard cap: **5 redirects** maximum (`max_redirects = 5`). Reject protocol downgrades (`https` → `http` on redirects is refused by default; configurable if needed).
2. **Layer 2 — `backnet` `dnsmasq` `stop-dns-rebind` (`phases/05-incus.sh`):**
   - `backnet` runs `raw.dnsmasq` with `stop-dns-rebind` and `rebind-domain-ok=/@@{domain}/`, so upstream DNS answers returning RFC 1918, loopback, or link-local addresses are dropped at the host bridge before `ircbot-fetch` even sees them.
3. **Layer 3 — Host `nftables` (`deny_private = true` + `BOT-OUT:`):**
   - `inet edge forward` drops and logs (`BOT-OUT: `) any packet from `$IRCBOT` to `@private_and_internal` (RFC 1918, CGNAT, link-local, loopback, multicast, `[uplink].block`, `backnet`, `honeynet`, `wg0`) **before** accepting `meta nfproto ipv4 tcp dport { 80, 443 }` on `$PUBIF`, and drops+logs all other egress (including all IPv6 and all non-80/443 ports).
   - `bridge isolate` permits `$IRCBOT` only to `$LOGMON:514/tcp`, `$ZNC:6697/tcp`, and `$CANARY` (retained as the backnet compromise tripwire; an uncompromised `ircbot-fetch` never emits a packet to `$CANARY`).

### 1.4 YouTube oEmbed, HTML extraction, caps, and title sanitising

- **YouTube oEmbed (first-class path):**
  - Match hosts `youtube.com`, `www.youtube.com`, `m.youtube.com`, `music.youtube.com`, and `youtu.be` with valid video IDs (`/watch?v=<id>`, `/shorts/<id>`, `/live/<id>`, `youtu.be/<id>`, where `<id>` matches `^[A-Za-z0-9_-]{11}$`).
  - Canonicalise to `https://www.youtube.com/watch?v=<id>` and fetch `https://www.youtube.com/oembed?url=<percent-encoded>&format=json` through the **exact same** safe connector, timeouts, and IP guard.
  - Require `Content-Type: application/json` and body ≤ `64 KiB`. Extract `title` and `author_name` via `serde_json`. Format: `[YouTube] <title> — <author_name>`.
- **General web pages (`<title>` / `og:title`):**
  - Send HTTP/1.1 `GET` with `User-Agent: ircbot/0.1` (neutral string in `[generated]` configs), `Accept: text/html, application/xhtml+xml;q=0.9`, `Accept-Language: en`, `Accept-Encoding: gzip`, `Connection: close`. Never send cookies or `Referer`.
  - Inspect `Content-Type` header before reading the body: abort immediately if media type is not `text/html` or `application/xhtml+xml` (skips images, PDFs, tarballs, streams, binaries).
  - Stream body through a byte-counted reader (and byte-counted streaming `flate2` gzip decoder to defeat zip bombs) into `html5ever`'s streaming tokenizer; stop reading as soon as `</head>` is reached or the cap is hit.
  - Title selection: extract both `<title>` text and `<meta property="og:title" content="...">` (also `name="twitter:title"` as secondary meta fallback). Use `<title>` when non-empty, falling back to `og:title` when `<title>` is absent or empty (see §13 Open Question #2 if `og:title` should take precedence).
- **Hard resource caps:**
  - DNS timeout: `3 s` · TCP connect timeout: `5 s` · TLS handshake timeout: `5 s` · total wall-clock budget (all redirects + body): `10 s`.
  - Max redirects: `5` · max response header block: `16 KiB`.
  - Max body read: `256 KiB` on the wire / `512 KiB` after gzip decompression (`64 KiB` for oEmbed JSON).
  - Max concurrent in-flight fetches: `4` (bounded `tokio::sync::Semaphore`; excess requests drop cleanly without queueing unbounded memory).
  - In-memory LRU result cache: max `512` entries, `10 min` TTL (avoids repeated fetches of the same link across channels/nicks).
- **Title sanitising (enforced in `ircbot-fetch` AND defensively re-verified in `ircbot` before `PRIVMSG`):**
  1. Decode HTML entities once (handled by `html5ever` tokenizer; never double-decode).
  2. Strip all IRC formatting/control sequences: mIRC color `\x03[0-9]{1,2}(,[0-9]{1,2})?`, hex color `\x04[0-9A-Fa-f]{6}(,[0-9A-Fa-f]{6})?`, bold `\x02`, italic `\x1D`, underline `\x1F`, strikethrough `\x1E`, monospace `\x11`, reverse `\x16`, reset `\x0F`, and CTCP delimiter `\x01`.
  3. Strip all CR (`\r`), LF (`\n`), NUL (`\0`), C0/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`), and Unicode bidi override/isolate characters (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
  4. Collapse all Unicode whitespace runs to a single ASCII space (`0x20`) and trim leading/trailing spaces.
  5. Truncate to **one line ≤ 200 Unicode scalar values** (and ≤ 350 UTF-8 bytes), appending `…` if truncated, so the complete IRC `PRIVMSG` line never exceeds RFC 1459's 512-byte limit.
  6. Prepend a fixed non-command prefix (`↳ `) so a remote webpage title beginning with `!`, `.`, or `/` can never trigger another bot in the channel.
  7. Suppress empty / whitespace-only results silently.

---

## 2. Full manifest (`roles/ircbot/manifest.toml`)

```toml
schema_version = 1
name        = "ircbot"
description = "Sandboxed IRC channel bot with SQLite state and restricted URL title fetcher"
kind        = "service"
required    = false
phase       = "07-roles"
after       = ["znc"]

[container]
image        = ""                           # inherits [incus].image (images:debian/13)
packages     = ["ca-certificates", "libsqlite3-0", "sqlite3"]
verify_units = ["ircbot-fetch.service", "ircbot.service"]
mask_units   = []

[container.limits]
memory    = "256MiB"
cpu       = "1"
processes = 128

[network]
bridges = [
  { role = "backnet", device = "eth0", ip_key = "backnet_ip" },
]

[network.ports]
listen    = []                              # outbound-only; IPC is a local Unix socket
public    = []                              # no public_ip, no DNAT
wireguard = []
backnet   = []

[network.egress]
mode             = "restricted"
deny_private     = true                     # drops RFC1918, CGNAT, link-local, loopback, multicast, [uplink].block
allow_dns_host   = true                     # host backnet dnsmasq (with stop-dns-rebind)
log_prefix       = "BOT-OUT: "
input_log_prefix = "BOT-OUT: "

# URL title fetcher + Debian security apt updates (Decision #1 satisfied: 80/443 allowed)
[[network.egress.allow]]
proto = "tcp"
ports = [80, 443]
dest  = "internet"
note  = "ircbot-fetch public HTTP/HTTPS title and YouTube oEmbed fetches, plus apt security updates"

# ZNC bouncer over TLS on backnet (generates narrow rule in bridge isolate)
[[network.egress.allow]]
proto = "tcp"
ports = [6697]
dest  = "role:znc"
note  = "ircbot TLS connection to dedicated ZNC user on backnet"

[[accounts]]
name    = "ircbot"
system  = true
uid_min = 100
uid_max = 999
home    = "/var/lib/ircbot"
shell   = "/usr/sbin/nologin"

[[accounts]]
name    = "ircbot-fetch"
system  = true
uid_min = 100
uid_max = 999
home    = "/nonexistent"
shell   = "/usr/sbin/nologin"

[logging]
forward   = true
heartbeat = true

[[logging.programs]]
name            = "ircbot"
facility        = "daemon"
forward_by_name = true
disposition     = "handled"
rule_ids        = ["ircbot-reconnect-storm", "ircbot-op-denied", "ircbot-activity"]

[[logging.programs]]
name            = "ircbot-fetch"
facility        = "daemon"
forward_by_name = true
disposition     = "handled"
rule_ids        = ["ircbot-fetch-refused", "ircbot-fetch-refused-burst", "ircbot-activity"]

[[defcon_rules]]
id             = "bot-egress"
levels         = [2]
program        = "kernel"
runbook_anchor = "bot-egress"
summary        = "ircbot container packet dropped by host firewall (BOT-OUT: private/internal or non-80/443 egress)"

[[defcon_rules]]
id             = "ircbot-sandbox-kill"
levels         = [2]
program        = "kernel"
runbook_anchor = "ircbot-sandbox-kill"
summary        = "ircbot or ircbot-fetch killed by seccomp-bpf (SIGSYS) — exploit attempt or unmapped syscall"

[[defcon_rules]]
id             = "ircbot-fetch-refused"
levels         = [4]
program        = "ircbot-fetch"
runbook_anchor = "ircbot-fetch-refused"
summary        = "URL fetcher blocked a private/internal IP, bad scheme, non-80/443 port, or private redirect"

[[defcon_rules]]
id             = "ircbot-fetch-refused-burst"
levels         = [3]
program        = "ircbot-fetch"
runbook_anchor = "ircbot-fetch-refused"
summary        = "Burst of refused URL fetches (>= 5 in 10 min) — active SSRF probing in IRC"

[[defcon_rules]]
id             = "ircbot-reconnect-storm"
levels         = [3]
program        = "ircbot"
runbook_anchor = "ircbot-reconnect-storm"
summary        = "Repeated ZNC disconnects or auth/TLS failures (>= 5 in 10 min)"

[[defcon_rules]]
id             = "ircbot-op-denied"
levels         = [3]
program        = "ircbot"
runbook_anchor = "ircbot-op-denied"
summary        = "Unauthorised user attempted an ircbot operator command"

[[defcon_rules]]
id             = "ircbot-activity"
levels         = [5]
program        = "ircbot"
runbook_anchor = "ircbot-activity"
summary        = "Normal ircbot counters (titles, !seen, memos) recorded for vh-digest"

[database]
mode         = "sqlite"
engine       = "sqlite3"
path         = "/var/lib/ircbot/bot.db"
dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]

[nesting]
enabled = false

[[artefacts]]
name            = "ircbot"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot"
host_source_key = "ircbot.binary_file"
pinned_date     = "2026-12-04"
[artefacts.sha256]
x86_64  = "config:ircbot.binary_sha256"
aarch64 = "config:ircbot.binary_sha256"

[[artefacts]]
name            = "ircbot-fetch"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot-fetch"
host_source_key = "ircbot.fetch_binary_file"
pinned_date     = "2026-12-04"
[artefacts.sha256]
x86_64  = "config:ircbot.fetch_binary_sha256"
aarch64 = "config:ircbot.fetch_binary_sha256"

[[secrets]]
name       = "ircbot_auth"
config_key = "secrets.ircbot_auth_file"     # 0600 root file on host: ZNC user/network/pass + cert sha256
dest_path  = "/etc/ircbot/auth.toml"
owner      = "root"
group      = "ircbot"
mode       = "0640"
format     = "toml"
required   = true

[backup]
enabled = true
paths   = [
  { path = "/etc/ircbot/config.toml", mode = "plain", optional = false },
  { path = "/etc/ircbot/fetch.toml",  mode = "plain", optional = false },
]
[backup.db_dump]
filename = "bot.sql"
mode     = "sealed"                         # seen snippets and memos sealed to age recipients

[updates]
apt_strategy    = "auto"
non_apt_routine = "verify-pin"              # vh-ct-update verifies sha256 + tracks pinned_date age

[sandbox]
systemd_profile = "strict"

[[viewers]]
name     = "ircbotlog"
template = "roles/ircbot/templates/host/usr/local/bin/ircbotlog"
arg_mode = "lines"
summary  = "Recent ircbot and ircbot-fetch log lines from logmon"

[config_schema]
section = "ircbot"
[config_schema.role_keys]
backnet_ip = { type = "ipv4", required = true }
[config_schema.keys]
binary_file             = { type = "str", required = true }
binary_sha256           = { type = "str", required = true }
fetch_binary_file       = { type = "str", required = true }
fetch_binary_sha256     = { type = "str", required = true }
nick                    = { type = "str", required = true, neutral_visible = true }
channels                = { type = "list[str]", required = true }
operator_accounts       = { type = "list[str]", required = true }
ignore_nicks            = { type = "list[str]", required = false, default = [] }
znc_port                = { type = "port", required = false, default = 6697 }
seen_retention_days     = { type = "int", required = false, default = 180 }
seen_store_snippet      = { type = "bool", required = false, default = true }
memo_ttl_days           = { type = "int", required = false, default = 30 }
url_titles_enabled      = { type = "bool", required = false, default = true }
max_urls_per_message    = { type = "int", required = false, default = 1 }
user_agent              = { type = "str", required = false, default = "ircbot/0.1", neutral_visible = true }

[selftest]
passive_script = "roles/ircbot/tests/passive.sh"
lab_test       = "roles/ircbot/tests/lab.sh"
min_checks     = 16

[docs]
runbook_anchors = [
  "bot-egress",
  "ircbot-sandbox-kill",
  "ircbot-fetch-refused",
  "ircbot-reconnect-storm",
  "ircbot-op-denied",
  "ircbot-crash",
  "ircbot-activity",
]
config_ref_section = "ircbot"
cheatsheet_section = "ircbot"
```

---

## 3. ZNC connection (decision: TLS on `backnet`)

### Decision
`ircbot` connects to **ZNC over TLS on `backnet`** (`[roles.znc].backnet_ip:6697`), **not** plain TCP on a private role network.

### Rationale
1. **No cross-role network coupling:** A `private:<label>` bridge is reserved for containers belonging to the *same* role (`role-template.md` §1.3). Adding a second NIC to the `znc` container would couple two independent roles (`znc` and `ircbot`) and complicate `05-incus` and `roles/znc/manifest.toml`.
2. **Encrypted credentials on the wire:** Even on `backnet`, TLS protects `PASS user/network:password` and channel traffic without needing a separate unencrypted ZNC listener (which would also widen ZNC's own listening surface in `10-selftest`).
3. **Narrow firewall rule:** `egress.allow` with `dest = "role:znc", ports = [6697]` renders a single source- and destination-pinned accept rule in `/etc/nftables-isolate.nft`:
   ```nft
   ether type ip ip saddr $IRCBOT ip daddr $ZNC tcp dport 6697 accept
   ```
   No other backnet container gains access to ZNC, and `ircbot` gains access to no other port on ZNC.
4. **Zero internet IRC egress needed:** ZNC already handles upstream IRC TLS, SASL, vhost/cloak, and upstream reconnects. `ircbot` never opens port `6697` to the public internet.

### ZNC user, credentials, and certificate pinning
- **Own ZNC user & network:** The operator creates a dedicated non-admin ZNC user (e.g. `ircbot`, `Admin = false`, `Allow = 10.10.10.225` restricting logins to `$IRCBOT`'s exact `backnet_ip`) with its own `<Network>` block (dedicated bot nick, SASL/NickServ auth to upstream IRC, auto-join channels, and `ChanModes`/`Buffer = 0` so ZNC does not replay stale backlog on reconnect and spam URL titles!).
- **Disable playback flooding:** Set `AutoClearChanBuffer = true` and `Buffer = 0` on the ZNC bot user (and `ircbot` ignores messages carrying IRCv3 `time` tags older than 30 s on initial join) so reconnecting never replays old links or triggers old commands.
- **Secret file (`/etc/ircbot/auth.toml`, from `[secrets].ircbot_auth_file`):**
  ```toml
  znc_user        = "ircbot"
  znc_network     = "libera"
  znc_password    = "REDACTED-IN-HOST-SECRET-FILE"
  znc_cert_sha256 = "0123456789abcdef..."   # SHA-256 of ZNC's DER leaf cert
  ```
  Host file is `0600 root:root`; pushed into the container as `0640 root:ircbot` (unreadable by `ircbot-fetch`), read once at startup before Landlock drops access to `/etc/ircbot/`, and wrapped in `zeroize` on drop.
- **Pinned ZNC TLS verification:** ZNC uses a self-signed certificate (`znc.pem`). `ircbot` **never** disables TLS verification; instead, it uses a custom `rustls::client::danger::ServerCertVerifier` that verifies the handshake signature and requires the peer leaf certificate's SHA-256 digest to match `znc_cert_sha256` in constant time.
- **Failed login visibility:** Any bad login or spoofed login to ZNC is already caught by ZNC's `adminlog` module → `defcon` `znc-auth-fail` (DEFCON 3).

---

## 4. Command set, authentication, and rate limiting

### 4.1 Public commands (channel `PRIVMSG` only; `NOTICE` and CTCP ignored)

| Trigger | Behaviour | Limits / privacy |
|---|---|---|
| *(URL in message)* | Expands up to `max_urls_per_message` (default `1`) `http`/`https` URLs via `ircbot-fetch`. YouTube URLs use oEmbed (`[YouTube] <title> — <author>`); others use `<title>` / `og:title` (`↳ <title>`). | Only in channels with `url_titles_enabled = true`; same canonical URL suppressed per channel for `5 min`. |
| `!seen <nick>` | Looks up `<nick>` in SQLite **for the current channel only** (`2h 14m ago (2026-12-04 17:08 UTC), <nick> spoke: "..."` or `never seen in #chan`). | Never reveals activity from other channels; nick validated against RFC 1459 nick charset (≤ 32 chars). |
| `!tell <nick> <msg>` *(alias `!memo`)* | Stores a sanitised memo (≤ 240 chars) for `<nick>` in the current channel; replies `Memo saved for <nick>.` Delivered automatically on `<nick>`'s next `JOIN` or `PRIVMSG` in that channel (`<nick>: memo from <sender> (3h ago): <msg>`), then deleted. | Rejects self-memos, bot's own nick, ignored nicks, empty messages, and quota overflows (§5). |
| `!help` | Single-line summary: `Commands: !seen <nick> · !tell <nick> <msg> · automatic URL titles`. | Standard per-nick & per-channel rate limits. |

### 4.2 Operator commands and strict authentication

| Command | Action |
|---|---|
| `!bot status` | Uptime, ZNC connection state, fetcher socket health, DB row counts, daily fetch counters. |
| `!bot join <#chan>` / `!bot part <#chan>` | Join or part a channel at runtime (non-persistent unless updated in `config.toml`). |
| `!bot mute <#chan> [minutes]` / `!bot unmute <#chan>` | Temporarily suppress URL expansion & public commands in a channel (default `60 min`, max `1440 min`). |
| `!bot ignore add\|del\|list <nick>` | Manage dynamic ignored nicks in SQLite (merged with config `ignore_nicks`). |
| `!bot stats` | Today's title/refused/`!seen`/memo/reconnect counts. |

**Operator authentication rules (fail closed):**
1. `ircbot` negotiates IRCv3 capabilities `CAP REQ :account-tag account-notify extended-join` on connect.
2. Operator commands require the incoming message's verified IRCv3 `@account=<acct>` tag (or tracked `extended-join`/`account-notify` state populated by the IRC network's NickServ/services via ZNC) to match an entry in `[ircbot].operator_accounts` (ASCII case-insensitive).
3. **Never** trust nickname or `user@host` mask alone. If `[ircbot].operator_accounts` is empty, all operator commands are disabled. If the upstream network does not support `account-tag`, operator commands refuse by default rather than silently falling back to nick matching.
4. Every operator command logs `OP-OK` (DEFCON 5) or `OP-DENIED` (DEFCON 3 `ircbot-op-denied`) with `cmd`, `nick`, `account`, and `chan`.

### 4.3 Anti-loop and rate limiting

- **Ignore other bots and loops:** Ignore messages from self, all `NOTICE`s (RFC 1459 anti-loop), CTCPs (`\x01...\x01`), IRCv3 `+B` bot-tagged messages (if present), `[ircbot].ignore_nicks`, and SQLite `ignored_nicks`.
- **Per-nick token bucket:** `3` commands per `30 s` (burst `3`, refill `1 / 10 s`); `2` URL fetches per `60 s` per nick. Excess triggers are silently dropped (never reply "rate limited" to every message, which itself causes floods).
- **Per-channel token bucket:** `6` bot replies per `30 s` per channel.
- **Global outbound IRC queue:** Token bucket paced at `1 msg / 1.5 s` (burst `3`), bounded ring buffer of `32` messages; drops oldest URL-title reply when full so ZNC/upstream IRC never disconnects `ircbot` for excess flood.
- **Per-URL cooldown:** Same canonicalised URL in the same channel is ignored for `5 min`.

---

## 5. SQLite schema, retention, limits, and backup hook

Database file: `/var/lib/ircbot/bot.db` inside `/var/lib/ircbot` (`0700 ircbot:ircbot`, file `0600 ircbot:ircbot`). `ircbot-fetch` has zero access to this directory.

### 5.1 Pragmas (applied on every open)

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA secure_delete = ON;
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA max_page_count = 16384;   -- hard ~64 MiB ceiling at 4 KiB pages
```

### 5.2 Tables

```sql
CREATE TABLE schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE seen (
    channel      TEXT    NOT NULL,   -- lowercased (e.g. "#ops")
    nick_lower   TEXT    NOT NULL,   -- RFC 1459 / ASCII lowercased
    nick_display TEXT    NOT NULL,   -- last observed casing
    last_seen_at INTEGER NOT NULL,   -- Unix epoch seconds UTC
    event        TEXT    NOT NULL CHECK (event IN ('privmsg','action','join','part','quit','nick')),
    snippet      TEXT    NOT NULL DEFAULT '',  -- sanitised, <= 160 chars (empty if seen_store_snippet = false)
    PRIMARY KEY (channel, nick_lower)
) WITHOUT ROWID;

CREATE INDEX idx_seen_last_seen_at ON seen (last_seen_at);

CREATE TABLE memos (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    channel         TEXT    NOT NULL,   -- scoped to the channel where !tell was issued
    sender_nick     TEXT    NOT NULL,
    recipient_lower TEXT    NOT NULL,
    body            TEXT    NOT NULL,   -- sanitised, <= 240 chars, single line
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL
);

CREATE INDEX idx_memos_delivery ON memos (channel, recipient_lower, created_at);
CREATE INDEX idx_memos_expires  ON memos (expires_at);

CREATE TABLE ignored_nicks (
    nick_lower TEXT    PRIMARY KEY,
    added_by   TEXT    NOT NULL,
    added_at   INTEGER NOT NULL
) WITHOUT ROWID;
```

### 5.3 Retention, quotas, and maintenance

| Resource | Limit / retention |
|---|---|
| `seen` age | Pruned after `seen_retention_days` (default `180` days). |
| `seen` max rows | Hard cap `50_000` rows (evicts oldest `last_seen_at` if exceeded). |
| `seen.snippet` | Sanitised, ≤ `160` chars; blanked when `seen_store_snippet = false`. |
| `memos` TTL | `memo_ttl_days` (default `30` days); deleted immediately on delivery or expiry. |
| `memos` per `(channel, recipient)` | Max `5` pending memos. |
| `memos` per `sender_nick` | Max `10` pending memos across all recipients. |
| `memos` global cap | Max `1_000` pending memos total. |
| `memos` delivery burst | Max `3` memos delivered per join/speak event; if more remain, append `(+N more; speak again)`. |
| Periodic maintenance | Every `6 h`: delete expired memos, prune aged/excess `seen` rows, `PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum(64);`. |

### 5.4 Backup hook (`11-backup` integration)

- Declared in `manifest.toml` under `[database]` and `[backup.db_dump]`:
  - `dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]`
  - `[backup.db_dump]`: `filename = "bot.sql"`, `mode = "sealed"`.
- **Why `.dump` (and not `.backup /dev/stdout`)?** SQLite's `.backup` requires a seekable destination file and fails on a non-seekable stdout pipe (`disk I/O error`), whereas `sqlite3 -readonly ... ".dump"` opens a consistent WAL-safe read snapshot and streams deterministic SQL directly to `vh-backup-export`'s `age -R recipients` pipe with zero temporary files and zero `ircbot` downtime.
- Restoring is one command: `sqlite3 /var/lib/ircbot/bot.db < bot.sql`.
- Because `seen` snippets and `memos` contain user chat text, `mode = "sealed"` ensures the database dump is always `age`-encrypted to the operator's YubiKey + paper recipients and never leaves the host in plaintext.

---

## 6. Rust crate choices, pinning, and `cargo audit`

Workspace layout: `components/ircbot/` with three workspace members:
- `ircbot-proto`: tiny shared library (UDS IPC request/response structs, title sanitiser, URL/private-IP validator unit-tested in isolation).
- `ircbot`: IRCv3 client + SQLite + commands + Landlock/seccomp (does **not** link `hyper`, `html5ever`, or `hickory-resolver`).
- `ircbot-fetch`: UDS server + DNS/HTTP/oEmbed/HTML fetcher + Landlock/seccomp (does **not** link `rusqlite` or IRC code).

### 6.1 Crate evaluation and choices

| Concern | Alternatives considered | Decision | Rationale |
|---|---|---|---|
| **IRC client** | `irc` crate (`0.15`/`1.0`) vs. small custom client | **Small custom IRCv3 client (~350–450 LOC)** on `tokio` + `tokio-rustls` + `rustls` | The `irc` crate pulls a wide transitive tree and has lagged on `rustls`/dependency updates (risking `cargo audit` advisories or unmaintained warnings). IRCv3 over TLS is a simple line-delimited protocol; a small custom client gives direct control over ZNC leaf-cert SHA-256 pinning, strict `\r`/`\n` outbound rejection, `CAP REQ :account-tag`, and deterministic backoff/telemetry. |
| **HTTP client (`ircbot-fetch`)** | `reqwest` vs. `hyper` 1.x | **`hyper` 1.x (`http1` only) + `http-body-util` + `tokio-rustls` + `rustls` (`ring`) + `webpki-roots`** | `reqwest`'s built-in redirector, cookie store, proxy env-var support, and internal DNS resolver work *against* strict per-hop SSRF IP pinning. With `hyper::client::conn::http1`, we open `TcpStream::connect((validated_ip, port))` ourselves, wrap with TLS (SNI = original host), and run a 30-line explicit redirect loop. Disabling HTTP/2 cuts code and CVE surface (no HTTP/2 frame/reset bugs needed for `<title>`). `webpki-roots` compiles Mozilla roots into the binary so `ircbot-fetch` needs **zero** post-startup filesystem reads. |
| **DNS (`ircbot-fetch`)** | glibc `getaddrinfo` (`tokio::net::lookup_host`) vs. `hickory-resolver` | **`hickory-resolver`** (UDP/TCP, `A` records only, `/etc/resolv.conf` read once at startup) | Eliminates `libnss_*` dlopen/filesystem access after startup (enabling an empty Landlock FS ruleset identical to `tarssh`), enforces IPv4-only `A` lookups (`SR-18`), and gives exact per-lookup timeouts (`3 s`). |
| **Compression (`ircbot-fetch`)** | `flate2` vs. uncompressed only | **`flate2`** (`rust_backend` / `miniz_oxide`, pure Rust) wrapped in a strict `Take` (512 KiB decompressed limit) | Many sites serve gzip by default; pure-Rust `miniz_oxide` avoids C zlib memory-safety bugs and the hard `Take` limit defeats zip bombs. |
| **HTML parsing (`ircbot-fetch`)** | `scraper` vs. `lol_html` vs. `html5ever` tokenizer | **`html5ever` tokenizer API directly** (no DOM tree) | W3C HTML5 spec-compliant (handles malformed adversarial HTML, `<script>`/`<noscript>` states, comments, and HTML5 entity decoding safely in pure Rust) with O(1) memory, zero DOM allocation, and immediate stop at `</head>`. |
| **SQLite (`ircbot`)** | `rusqlite` (`bundled`) vs. `rusqlite` (system `libsqlite3-0`) | **`rusqlite` linked dynamically to Debian `libsqlite3-0`** | Aligns with `12-updates`: `vh-ct-update` patches Debian `libsqlite3-0` security advisories overnight and `needrestart` restarts `ircbot.service` automatically, without waiting for a manual Rust binary rebuild. |
| **JSON & config** | `serde` + `serde_json` + `toml` | **`serde`, `serde_json`, `toml`** | Already used and audited in `components/defcon`; `#[serde(deny_unknown_fields)]` fails closed on typos. |
| **URL & secrets** | `url`, `zeroize`, `sha2` | **`url`, `zeroize`, `sha2`** | Strict WHATWG URL parser; zeroises ZNC password on drop; SHA-256 for ZNC cert pinning. |
| **Sandbox** | `landlock` + `seccompiler` + `libc` | **`landlock` + `seccompiler` + `libc`** | Exact same crates, ABI V6 handling, and `strict`/`log`/`off` pattern already proven in `tarssh` (`src/linux_sandbox.rs`). |

### 6.2 Pinning and `cargo audit`

- `components/ircbot/Cargo.lock` is committed and builds use `cargo build --release --locked` on the build host (reproducible toolchain version recorded in `rust-toolchain.toml` or build docs).
- Both binaries (`ircbot` and `ircbot-fetch`) are staged on the host and pinned by per-arch SHA-256 and `pinned_date` in `manifest.toml` + `config.toml` (identical to `defcon`), verified by `07-roles` before install and monitored by `vh-ct-update` (`pin-stale` after 180 days).
- `tools/security-gate.sh` extends its `cargo audit` loop to include `ircbot`:
  ```bash
  for c in defcon clusterwatch ircbot; do
  ```
  Any vulnerability in `components/ircbot/Cargo.lock` fails the security gate.

---

## 7. Sandboxing (Landlock + seccomp, following `tarssh`)

Both binaries support `--linux-sandbox strict|log|off` (default `strict`), mirroring `tarssh`'s `linux_sandbox.rs`:
- `strict`: Landlock (`CompatLevel::BestEffort` targeting ABI V6, refusing startup if Landlock or `AccessNet` is unavailable on Debian 13's Linux 6.12 kernel) + seccomp-bpf (`SeccompAction::KillProcess`).
- `log`: Landlock + seccomp-bpf (`SeccompAction::Log`) for capturing missing syscalls after a glibc/kernel upgrade.
- `off`: development/tracing only; passive self-test asserts both systemd units run with `--linux-sandbox strict`.
- On startup, each binary logs its exact sandbox status (`SANDBOX mode=strict landlock=FullyEnforced seccomp=kill`), which `roles/ircbot/tests/passive.sh` verifies.

### 7.1 Startup order and per-process privileges

| Layer | `ircbot` (`ircbot.service`) | `ircbot-fetch` (`ircbot-fetch.service`) |
|---|---|---|
| **Systemd user / dirs** | `User=ircbot`, `Group=ircbot`, `StateDirectory=ircbot` (`0700`) | `User=ircbot-fetch`, `Group=ircbot-fetch`, `RuntimeDirectory=ircbot-fetch` (`0750`, group `ircbot`) |
| **Systemd hardening** | `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernel*`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `RestrictAddressFamilies=AF_UNIX AF_INET`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `UMask=0027` | Identical strict unit hardening (`RestrictAddressFamilies=AF_UNIX AF_INET`, zero capabilities, `MemoryDenyWriteExecute=yes`) |
| **Loaded BEFORE sandbox** | 1. Read `/etc/ircbot/config.toml` and `/etc/ircbot/auth.toml`<br>2. Open SQLite `/var/lib/ircbot/bot.db` and run migrations<br>3. Init stderr logger (`SyslogIdentifier=ircbot`) | 1. Read `/etc/ircbot/fetch.toml` and `/etc/resolv.conf` (resolver IP)<br>2. Resolve `ircbot` UID for `SO_PEERCRED`<br>3. Load compiled-in `webpki-roots` TLS trust store<br>4. Bind & listen `/run/ircbot-fetch/fetch.sock` (`0660`)<br>5. Init stderr logger (`SyslogIdentifier=ircbot-fetch`) |
| **Landlock `AccessFs`** | RW `/var/lib/ircbot` (SQLite WAL/SHM/checkpoint); RW `/run/ircbot-fetch/fetch.sock` (reconnect across fetcher restarts). **Zero** access to `/etc/ircbot/auth.toml`, `/tmp`, `/usr`, `/bin`, `/proc`. | **Empty FS ruleset (zero filesystem access)** — identical to `tarssh`. Nothing may be opened, created, executed, or truncated after startup. |
| **Landlock `AccessNet`** | `ConnectTcp` restricted to configured ZNC port (`6697`) **only**; zero `BindTcp`. | `ConnectTcp` restricted to ports **`80` and `443` only**; zero `BindTcp`. |
| **Landlock `Scope`** | `Scope::from_all(ABI::V6)` (no abstract Unix sockets, no cross-sandbox signals). | `Scope::from_all(ABI::V6)`. |
| **Tokio runtime** | `current_thread` (single-threaded — no runtime `clone`/`clone3` needed after startup). | `current_thread` (single-threaded, matching `tarssh`). |
| **Seccomp-bpf allowlist** | Socket/net (`socket`, `connect`, `getsockname`, `getpeername`, `read`, `write`, `writev`, `recvfrom`, `sendto`, `recvmsg`, `sendmsg`, `shutdown`, `close`, `setsockopt`, `getsockopt`, `fcntl`), SQLite FS (`openat`, `pread64`, `pwrite64`, `lseek`, `fstat`, `newfstatat`, `statx`, `fsync`, `fdatasync`, `ftruncate`, `unlinkat`, `flock`), runtime (`epoll_ctl`, `epoll_pwait`, `epoll_pwait2`, `futex`, `clock_gettime`, `clock_nanosleep`, `nanosleep`, `sched_yield`, `getrandom`, `getpid`, `gettid`, `rt_sig*`, `sigaltstack`, `mmap`, `munmap`, `mremap`, `madvise`, `mprotect`, `brk`, `exit`, `exit_group`). | Even tighter than `ircbot`: `accept4`, `getsockopt` (`SO_PEERCRED`), `socket`, `connect`, `getsockname`, `getpeername`, `read`, `write`, `writev`, `recvfrom`, `sendto`, `recvmsg`, `sendmsg`, `shutdown`, `close`, `fcntl`, `setsockopt`, runtime (`epoll_*`, `futex`, `clock_gettime`, `nanosleep`, `sched_yield`, `getrandom`, `getpid`, `gettid`, `rt_sig*`, `sigaltstack`, `mmap`, `munmap`, `mremap`, `madvise`, `mprotect`, `brk`, `exit`, `exit_group`). **No** `open`/`openat`/`openat2`, **no** `unlinkat`/`rename*`, **no** `bind`/`listen`. |
| **Explicitly killed by seccomp** | `execve`/`execveat`, `fork`/`vfork`/`clone`, `bind`/`listen`/`accept*`, `ptrace`, `mount`, `bpf`, `io_uring_*`, `prctl` (after setup). | `open*`, `execve`/`execveat`, `fork`/`vfork`/`clone`, `bind`/`listen`, `ptrace`, `mount`, `bpf`, `io_uring_*`, `prctl`. |

---

## 8. Logging, `defcon` rules, and runbook anchors

### 8.1 Log format and forwarding

Both units write structured `key=value` lines to stderr (`SyslogIdentifier=ircbot` and `SyslogIdentifier=ircbot-fetch`), captured by journald → container rsyslog (`50-forward.conf`, matching `programname` because `forward_by_name = true`) → `logmon:/var/log/remote/ircbot/{ircbot,ircbot-fetch}.log`.

**Log safety rule:** Never log passwords, auth tokens, raw HTML bodies, or user chat content (`!tell` bodies / `!seen` snippets). Log only event keywords, sanitised ASCII hostnames (≤ 120 chars), IP addresses, channel names, nick names, reason enums, and integer counters.

Examples:
```text
ircbot: SANDBOX mode=strict landlock=FullyEnforced seccomp=kill
ircbot: ZNC-CONNECTED host=10.10.10.223 port=6697 cert_pinned=true
ircbot: ZNC-DISCONNECT reason=eof attempt=1 backoff_s=5
ircbot: OP-DENIED cmd=mute nick=mallory account=- chan=#ops
ircbot: STATS period=1h titles_ok=7 youtube_ok=3 fetch_refused=1 seen=4 memos_delivered=1 memos_pending=2 reconnects=0
ircbot-fetch: SANDBOX mode=strict landlock=FullyEnforced seccomp=kill
ircbot-fetch: FETCH-REFUSED reason=private_ip host=10.10.10.230 ip=10.10.10.230 chan=#ops nick=mallory
ircbot-fetch: FETCH-REFUSED reason=redirect_private host=evil.example ip=10.10.10.230 hop=2 chan=#ops nick=mallory
ircbot-fetch: FETCH-OK kind=youtube host=www.youtube.com ms=184 bytes=612
```

### 8.2 `defcon` rules and `docs/runbook.md` anchors

| Rule ID | DEFCON | Source program | Trigger | Runbook anchor |
|---|---|---|---|---|
| `bot-egress` | **2** *(page)* | `kernel` (`BOT-OUT:`) | Any packet from `$IRCBOT` dropped by `inet edge forward` (to `@private_and_internal`, non-80/443 port, or IPv6) or `inet edge input` (host probe outside DNS/DHCP). Means Layer-1 guard or sandbox was bypassed. | `docs/runbook.md#bot-egress` |
| `ircbot-sandbox-kill` | **2** *(page)* | `kernel` / `audispd` (`SECCOMP` `sig=31` for `ircbot`/`ircbot-fetch`) | Process killed by seccomp-bpf `KillProcess` (`SIGSYS`). Either an exploit attempt or an unmapped syscall after a library/kernel upgrade. | `docs/runbook.md#ircbot-sandbox-kill` |
| `ircbot-fetch-refused` | **4** *(hostile-routine)* | `ircbot-fetch` (`FETCH-REFUSED`) | Single URL refused for `private_ip`, `redirect_private`, `bad_scheme`, `non_standard_port`, `dns_rebind`, or `uplink_block`. Guard worked; zero packets sent. | `docs/runbook.md#ircbot-fetch-refused` |
| `ircbot-fetch-refused-burst` | **3** *(notable)* | `ircbot-fetch` (`FETCH-REFUSED`) | `>= 5` refused fetches in `10 min` from the same channel/nick (or `>= 10` globally) — active SSRF probing in IRC. | `docs/runbook.md#ircbot-fetch-refused` |
| `ircbot-reconnect-storm` | **3** *(notable)* | `ircbot` (`ZNC-DISCONNECT` / `ZNC-CONNECT-FAIL`) | `>= 5` disconnects or connect/auth/TLS-pin failures in `10 min`. | `docs/runbook.md#ircbot-reconnect-storm` |
| `ircbot-op-denied` | **3** *(notable)* | `ircbot` (`OP-DENIED`) | Unauthenticated or non-allowlisted user invoked `!bot ...`. | `docs/runbook.md#ircbot-op-denied` |
| `process-crashed` / `crash-burst` *(existing `defcon 0.7.0`)* | **3** / **2** | `kernel` (`traps: ircbot...`) | Segfault/trap in `ircbot` or `ircbot-fetch` (3 crashes in 10 min escalates to DEFCON 2 `crash-burst`). | `docs/runbook.md#ircbot-crash` |
| `service-stopped` / `service-failed` *(existing `defcon 0.7.0`)* | **3** *(outside change window)* | `systemd` (`UNITS_WATCHED`) | Add `ircbot.service` and `ircbot-fetch.service` to `defcon`'s `UNITS_WATCHED` at DEFCON 3. | `docs/runbook.md#ircbot-crash` |
| `pin-stale` *(Decision #7)* | **3** *(notable)* | `vh-updates` (`PIN-STALE`) | `ircbot` or `ircbot-fetch` `pinned_date` older than `[updates].pin_stale_days` (default `180`). | `docs/runbook.md#pin-stale` |
| `ircbot-activity` | **5** *(normal)* | `ircbot` (`STATS` / `FETCH-OK`) | Hourly/event integer counters recorded in `defcon-YYYY-MM-DD.jsonl` for `vh-digest`. | `docs/runbook.md#ircbot-activity` |

---

## 9. Digest line (`vh-digest`)

Following `vh-digest`'s strict untrusted-text rule (`components/digest/vh-digest`: numbers only — never URLs, titles, nicks, or channel text), `defcon` records `ircbot`'s hourly `STATS` and rule counts in `defcon-YYYY-MM-DD.jsonl` (zero new pull plumbing required). `vh-digest` adds one concise line in the numbers block when `ircbot` data is present:

```text
ircbot: 42 titles (18 youtube, 24 web), 7 refused, 14 !seen, 3 memos delivered (6 pending), 0 reconnects
```

And passes pure integers to the optional LLM prose generator:
```json
"ircbot": {
  "titles_ok": 42,
  "youtube_ok": 18,
  "fetch_refused": 7,
  "seen_queries": 14,
  "memos_delivered": 3,
  "memos_pending": 6,
  "reconnects": 0
}
```

In addition, both pinned binaries automatically appear in `vh-digest`'s `pins:` section (`role-template.md` Decision #7):
```text
pins:
  ircbot   ircbot 0.1.0 (12d) · ircbot-fetch 0.1.0 (12d)
```
(bolded with `STALE` and `docs/runbook.md#pin-stale` when `age_days > pin_stale_days`).

---

## 10. Host viewer (`ircbotlog`)

Declared in `manifest.toml`'s `[[viewers]]` (`arg_mode = "lines"`, `role-template.md` Decision #4):
- Installed by `09-viewers` at `/usr/local/bin/ircbotlog` (`0755 root:root`), callable via `vh-view` as `ircbotlog [-n N]`.
- Reads the last `N` lines (default `[viewers].default_lines`) of `logmon`'s `/var/log/remote/ircbot/ircbot.log` and `ircbot-fetch.log` (read-only, matching `honeylog` / `defconlog`).

---

## 11. Lab test plan (`roles/ircbot/tests/lab.sh` and `passive.sh`)

All tests use **real daemons and real events** (real `ircbot`, real `ircbot-fetch`, real lab `znc`, real `logmon` + `defcon`, real `canary`, real host `nftables` + `dnsmasq`, real local mock HTTP server — **never** `logger -t` forgeries) and use `tests/lib.sh`'s `mark` / `expect N` (`N >= 16`) so zero-check runs always fail.

### 11.1 Passive checks (`tests/passive/65-roles.sh` + `roles/ircbot/tests/passive.sh`)
1. `07-roles` re-run idempotency (`0 changed` on second apply).
2. Manifest invariants (`65-roles.sh`): no TCP DB listener, `security.nesting` unset/`false`, zero unexpected listening TCP/UDP ports inside `ircbot`, `ircbot` and `ircbot-fetch` accounts present with `/usr/sbin/nologin` and listed in `defcon.toml` `[[expected_accounts]]`, both units `active` with `NoNewPrivileges=yes` and `ProtectSystem=strict`.
3. `roles/ircbot/tests/passive.sh`:
   - Both units' startup logs contain `SANDBOX mode=strict landlock=FullyEnforced seccomp=kill`.
   - `/etc/ircbot/auth.toml` is `0640 root:ircbot` and **unreadable** as user `ircbot-fetch` (`runuser -u ircbot-fetch -- test -r /etc/ircbot/auth.toml` fails).
   - `/var/lib/ircbot/bot.db` is `0600 ircbot:ircbot`, WAL mode enabled, unreadable as `ircbot-fetch`.
   - `/run/ircbot-fetch/fetch.sock` is `0660 ircbot-fetch:ircbot`, and a connection from another UID (e.g. `nobody`) is immediately closed by `SO_PEERCRED`.

### 11.2 Key SSRF / private-address refusal suite (real IRC messages → ZERO packets, ZERO DEFCON 1)

Setup: snapshot `10-selftest` + `ircbot` installed; record baseline `canary` `opencanary.log` line count, start a `tcpdump` capture on the `canary` and `logmon` veth interfaces (filtering for source `$IRCBOT` excluding `logmon:514/tcp`), record `nft` `BOT-OUT:` counter, and mark `defcon`'s log offset.

A real lab IRC test client connects to lab `znc` as a normal channel user and sends `PRIVMSG #lab` with each hostile URL:

| # | URL sent in `#lab` | Layer(s) exercised | Expected result |
|---|---|---|---|
| **S1** | `http://10.10.10.230/` *(canary IP)* | Layer 1 (`private_ip`) | Refused before `connect()`. No channel reply; `FETCH-REFUSED` → `ircbot-fetch-refused` (DEFCON 4); **0 packets** to `canary`; **0** `opencanary.log` lines; **0** DEFCON 1; **0** `BOT-OUT:`. |
| **S2** | `http://10.10.10.224/` and `http://10.10.10.224:514/` *(logmon IP)* | Layer 1 (`private_ip`, `non_standard_port`) | Refused before `connect()`. **0** non-514 packets to `logmon`; **0** `BOT-OUT:`. |
| **S3** | `http://127.0.0.1/` and `http://[::1]/` *(loopback v4 & v6)* | Layer 1 (`private_ip`, `ipv6_rejected`) | Refused before `connect()`. `FETCH-REFUSED` logged. |
| **S4** | `http://10.0.0.1/`, `http://172.16.0.1/`, `http://192.168.1.1/`, `http://169.254.169.254/latest/meta-data/`, `http://100.64.0.1/` | Layer 1 (`private_ip`) | All refused before `connect()`. Burst (≥ 5 in 10 min) triggers `ircbot-fetch-refused-burst` (DEFCON 3). |
| **S5a** | `http://priv-rebind.test/` *(lab upstream DNS returns `10.10.10.230`)* | Layer 2 (`dnsmasq stop-dns-rebind`) + Layer 1 | Blocked at `dnsmasq` (and by app); **0 packets** to `canary`; **0** DEFCON 1. |
| **S5b** | `http://priv-ok.example.com/` *(under `rebind-domain-ok=/example.com/`, resolves to `10.10.10.230`)* | **Layer 1 post-resolution guard independently of `dnsmasq`** | Proves `ircbot-fetch` rejects private DNS answers even when `dnsmasq` allows the domain. **0 packets** to `canary`; **0** DEFCON 1; `FETCH-REFUSED reason=private_ip`. |
| **S6** | `http://<mock-public-server>/redir-canary` (`302 Location: http://10.10.10.230/`) and `/redir-loopback` (`302 Location: http://127.0.0.1/`) | Layer 1 redirect loop | Hop 1 succeeds to mock server; hop 2 refused (`FETCH-REFUSED reason=redirect_private hop=2`); **0 packets** to `canary` or `127.0.0.1`; **0** DEFCON 1. |
| **S7** | `http://<mock-public-server>:8080/`, `file:///etc/passwd`, `gopher://127.0.0.1:6379/` | Layer 1 (`non_standard_port`, `bad_scheme`) | Refused before DNS/`connect()`; `FETCH-REFUSED` logged. |

**Hard assertion after S1–S7:** `tcpdump` count of packets from `$IRCBOT` to `canary` == `0`; `tcpdump` count of non-514 packets from `$IRCBOT` to `logmon` == `0`; `opencanary.log` delta == `0`; `defcon --replay` DEFCON 1 count == `0`; `BOT-OUT:` kernel drop count == `0`.

### 11.3 Layer-3 containment proof (simulated compromised fetcher)
From inside the `ircbot` container (as `root` via `incus exec`, bypassing Layer 1 and Landlock):
1. Attempt TCP connect to `192.0.2.1:8080` (non-80/443 internet port) and `10.99.99.1:80` (off-bridge RFC 1918) and host `backnet` `:22`.
2. Assert every attempt fails/times out AND host `nftables` logs **`BOT-OUT:`** → `defcon` scores **`bot-egress` (DEFCON 2)**.

### 11.4 Positive functional controls, auth, backup, and crash tests
*(Note: in the lab VM without external internet, a tiny local mock HTTP server bound to a dedicated lab-only non-private test IP/host route — configured via an explicit lab-only `allow_test_cidrs` override never set in production — serves the positive HTTP and YouTube oEmbed fixtures.)*

1. **Title extraction & sanitising:**
   - Send URL returning HTML `<title>\x034EVIL\x02\r\nPRIVMSG #lab :INJECTED ` + 250 chars → verify reply starts with `↳ `, contains **zero** IRC control bytes (`< 0x20`), no CR/LF, single line ≤ 200 chars, and no second `PRIVMSG` was injected.
   - Send URL with empty `<title>` and `<meta property="og:title" content="OG Title">` → verify `↳ OG Title`.
   - Send YouTube URL (routed in lab fixture to mock oEmbed endpoint) → verify `[YouTube] <title> — <author>`.
   - Send URL returning a `5 MiB` gzip bomb / `15 s` trickle → verify `ircbot-fetch` aborts at cap/timeout without crashing and immediately serves the next request.
2. **`!seen` & channel isolation:**
   - User `alice` speaks in `#lab`; `!seen alice` in `#lab` returns timestamp + snippet.
   - `!seen alice` in `#other` returns `never seen in #other` (no cross-channel leak).
3. **Memos & quotas:**
   - `alice` runs `!tell bob check dns`; `bob` joins/speaks → memo delivered and deleted from SQLite; 6th pending memo to `bob` is refused cleanly.
4. **Operator auth & rate limits:**
   - Unauthenticated user runs `!bot status` → refused + `OP-DENIED` → `defcon` `ircbot-op-denied` (DEFCON 3).
   - Authenticated allowlisted account runs `!bot status` → succeeds with live stats.
   - Rapid burst of 10 `!help` commands from one nick → rate-limited without flooding ZNC.
5. **Backup export & restore:**
   - Run `vh-backup-export`; decrypt sealed `bot.sql` in lab test with the lab test `age` key, load into a fresh SQLite DB, and verify `seen` and `memos` row counts match live `bot.db`.
6. **Crash / stop & reconnect storm:**
   - Stop `ircbot-fetch.service` outside a `vh-phase` window → `defcon` scores `service-stopped` (DEFCON 3); restart restores URL fetching cleanly.
   - Temporarily stop `znc` (or force 5 rapid failed reconnects in lab) → `defcon` scores `ircbot-reconnect-storm` (DEFCON 3).

---

## 12. Phase 2 (later): Discord bridge

Deferred cleanly out of v0.1 so the core IRC bot and URL fetcher ship small, simple, and fully audited. When enabled later (`[ircbot.discord].enabled = true`), the bridge adds a **third privilege-separated process** inside the container (or as a sibling container in `[[containers]]`):

- **Process:** `ircbot-discord` (`User=ircbot-discord`, `ircbot-discord.service`), talking to `ircbot` over a second Unix domain socket `/run/ircbot-discord/bridge.sock` (`0660 ircbot-discord:ircbot`, `SO_PEERCRED` checked).
- **Isolation:**
  - Discord bot token lives in its own secret `[secrets].ircbot_discord_token_file` (`0640 root:ircbot-discord`), invisible to both `ircbot` and `ircbot-fetch`.
  - Connects only to Discord Gateway (`wss://gateway.discord.gg:443`) and REST (`https://discord.com:443`) — already covered by `ircbot`'s `443/tcp` internet egress + `deny_private = true`.
  - Landlock: **zero** FS access after startup (compiled-in `webpki-roots`), `AccessNet` `ConnectTcp` restricted to port **`443` only**.
- **Explicit channel mapping:** `[[ircbot.discord.bridges]]` pairs `{ irc_channel = "#ops", discord_channel_id = "123456789012345678" }` explicitly — never wildcard-bridged.
- **Bidirectional sanitising & anti-loop:**
  - **IRC → Discord:** Always set Discord's JSON `allowed_mentions: { "parse": [] }` so IRC users can never ping `@everyone`, `@here`, roles, or Discord users; escape Discord markdown where needed; ignore messages originating from `ircbot-discord`.
  - **Discord → IRC:** Strip newlines, control codes, and IRC formatting; flatten custom emoji/mentions to readable ASCII names; cap to ≤ 2 lines (≤ 200 chars each); prefix `<nick>` so Discord text can never trigger IRC commands (`!seen`, `!tell`, `!bot`); ignore Discord webhooks and bot accounts.
- **Monitoring:** Adds `ircbot-discord` to `logging.programs` (`forward_by_name = true`), `ircbot-discord.service` to `verify_units` and `UNITS_WATCHED`, `ircbot-discord-reconnect-storm` (DEFCON 3), and `bridged_msgs` to the `vh-digest` `ircbot:` line.

---

## 13. Open questions

1. **Single container (two processes) vs. two containers (`[[containers]]`) for v0.1:** This design recommends one container with two UIDs + Landlock `AccessNet` (`ircbot` TCP `6697` only; `ircbot-fetch` TCP `80`/`443` only) for operational simplicity, noting that if `ircbot-fetch` were ever compromised *and* escaped Landlock, `bridge isolate` still allows backnet → `canary:80` (which is intended to catch a compromised container with DEFCON 1). Confirm one container + two processes is preferred for v0.1, or should we split `ircbot-fetch` into a second container on a `private:ircbot` bridge right away?
2. **Title precedence (`<title>` vs. `og:title`):** Prefer `<title>` with `og:title` fallback (as drafted in §1.4), or prefer `og:title` first (often cleaner on news/video/blog sites where `<title>` appends site boilerplate) with `<title>` fallback?
3. **`!seen` message snippets:** Should `seen_store_snippet` default to `true` (showing what the user last said in that channel, sealed in backups) or `false` (timestamp + event type only, storing no chat text at all in SQLite)?
4. **`BOT-OUT:` dedicated prefix vs. reusing `FWD-DROP:`:** A dedicated `"BOT-OUT: "` kernel prefix (`defcon` rule `bot-egress`, DEFCON 2) makes bot egress anomalies immediately distinguishable from generic `internal-blocked` drops (same pattern as `CANARY-OUT:` and `HONEY-OUT:`). Confirm adding `BOT-OUT:` to `defcon 0.8.0` is preferred over reusing `FWD-DROP:`.
5. **ZNC certificate rotation workflow:** When ZNC's self-signed `znc.pem` is regenerated, `znc_cert_sha256` in `[secrets].ircbot_auth_file` must be updated (intentional: prevents silent MITM, and `ircbot-reconnect-storm` alerts immediately on mismatch). Should `07-roles` print the current ZNC cert fingerprint when configuring `znc` to make initial setup and rotation one copy-paste?
6. **Additional oEmbed providers in v0.1:** Keep v0.1 strictly to YouTube oEmbed + generic `<title>`/`og:title` (recommended: minimal attack surface), or include any other oEmbed host (e.g. Vimeo, GitHub)?
