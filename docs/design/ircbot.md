# Design: `ircbot` role

Status: **decisions recorded (2026-12-04)** — design only, no code; operator answers to §13 are recorded in §14 and folded into §1–§12 below. Implementation waits for the roles framework and `defcon 0.8.0`.

Goal: design the first container role built directly against vanityhost's role template (`docs/design/role-template.md`, manifest schema v1). `ircbot` connects to the cluster's ZNC bouncer and provides four functions:

1. **URL title expansion** (primary function): YouTube links via YouTube's oEmbed JSON endpoint; other `http`/`https` pages via `og:title` first, `<title>` fallback (v0.1: YouTube oEmbed + generic titles only — Decision #6).
2. **`!seen <nick>`**: per-channel last-seen tracking in SQLite (timestamp + event + channel only by default — Decision #3).
3. **Memos (`!tell` / `!memo`)**: short offline messages stored in SQLite and delivered on the recipient's next `JOIN` or `PRIVMSG`.
4. **Later phase (Phase 2, opt-in):** Discord bridge isolated in a third sandboxed container/process.

Starting point: `docs/design/role-template.md` §5.1, updated with all role-template decisions (`role-template.md` §8) and the `ircbot` decisions (§14).

---

## 1. Architecture and two-container layout (`[[containers]]`)

### 1.1 Two containers on a `private:ircbot` bridge (Decision #1)

> **Operator decision 2026-12-10 (NAT for ircbot-fetch).** The private bridge never NATs
> (`lib/roles.py` refuses `nat = true`). ircbot-fetch, whose egress is `"internet"`, gets one
> host SNAT rule on its own address, out of the uplink only (`ip edge_nat`:
> `iifname vhpircbot ip saddr <fetch> oifname $PUBIF snat to <host>`), rendered from its egress
> next to its BOT-OUT rules. Its log lines to logmon, and anything to the backnet or another
> bridge, keep its real address; ircbot (no egress) gets no translation and no route out. The
> framework's form of the rest of this design (per-container sections, `container:<suffix>`
> pairs, DNS, naming): `docs/design/role-framework-changes.md` "Interface decisions".

`ircbot` is a **two-container role** declared in a single `roles/ircbot/manifest.toml` using `[[containers]]` (`role-template.md` Decision #3) connected over a dedicated `private:ircbot` Incus bridge (example placeholder `10.10.30.0/29`, host `.1`):

```text
                backnet (10.10.10.0/24)                     private:ircbot (10.10.30.0/29, NO NAT, stop-dns-rebind)
  ┌──────────────────────────┐    ┌─────────────────────────────────────┐         ┌─────────────────────────────────────┐
  │ znc (10.10.10.223:6697)  │◄───│ ircbot (primary container)          │         │ ircbot-fetch (suffix = "fetch")     │
  │   TLS, dedicated user    │    │ • eth0: backnet 10.10.10.225        │  TCP    │ • eth0: private:ircbot 10.10.30.3   │
  └──────────────────────────┘    │ • eth1: private:ircbot 10.10.30.2   │  9100   │ • NO backnet NIC, NO SQLite,        │
                                  │ • NO internet egress, NO DNS        ├────────►│   NO ZNC creds, NO chat data        │
  ┌──────────────────────────┐    │ • SQLite /var/lib/ircbot/bot.db     │  framed │ • Pure-Rust DNS (A only) via .1:53  │
  │ logmon (10.10.10.224:514)│◄───│ • /etc/ircbot/auth.toml (ZNC creds) │◄────────┤ • Post-DNS private-IP guard +       │
  └────────────▲─────────────┘    │ • Auth, rate limits, !seen, memos   │  reply  │   pinned SocketAddr (80/443 only)   │
               │                  │ • Landlock: RW /var/lib/ircbot,     │  only   │ • Manual redirect loop (re-checks)  │
               │                  │   TCP connect 6697 & 9100 ONLY      │         │ • YouTube oEmbed + og:title/<title> │
               │                  └─────────────────────────────────────┘         │ • Landlock: ZERO FS, TCP 80/443 ONLY│
               │                                                                  └──────────────────┬──────────────────┘
               │ inet edge forward: $IRCBOT_FETCH → $LOGMON:514/tcp                                  │ inet edge forward:
               └─────────────────────────────────────────────────────────────────────────────────────┤ 1. accept $LOGMON:514/tcp
                                                                                                     │ 2. drop+BOT-OUT @private_and_internal
                                                                                                     │ 3. accept $PUBIF ipv4 tcp {80,443}
                                                                                                     │ 4. drop+BOT-OUT everything else
                                                                                                     ▼
                                                                                              Public internet
```

**Why two containers beats two processes in one container:**
- **Kernel-level network isolation for the untrusted parser:** `ircbot-fetch` has **no `backnet` interface at all**. Even if an attacker achieved full code execution inside `ircbot-fetch` *and* bypassed Landlock/seccomp, it still cannot send an L2 frame to `znc`, `canary`, `www`, `ns`, or `logmon` (outside `514/tcp`); every packet to any private/backnet address (including `canary:80`) hits host `nftables` `inet edge forward`, is dropped, and logs **`BOT-OUT: `** (DEFCON 2) with zero packets reaching `canary`.
- **Zero internet egress and zero DNS on the secret-holding container:** `ircbot` (holding ZNC credentials and SQLite chat state) connects only by static IP to `znc:6697` on `backnet`, `logmon:514` on `backnet`, and `ircbot-fetch:9100` on `private:ircbot`. It needs **no internet egress and no DNS** in live operation (`egress.allow_dns_host = false`, `updates.apt_strategy = "manual-refresh"` — satisfying `role-template.md` Decision #1 — or `[updates].apt_proxy` if configured).
- **Zero secrets and zero chat data in `ircbot-fetch`:** `ircbot-fetch` never touches ZNC credentials, SQLite, channel names, or nicks.

### 1.2 Private-bridge IPC protocol (`ircbot` → `ircbot-fetch:9100`)

**Choice: small length-prefixed JSON over TCP on `private:ircbot:9100`, authenticated by peer IP allowlist + a 256-bit shared HMAC/bearer token (not mTLS).**

**Justification:**
- `private:ircbot` is a host-local Incus veth bridge containing *only* `ircbot` (`10.10.30.2`) and `ircbot-fetch` (`10.10.30.3`), enforced at L2 by `bridge isolate` (only `$IRCBOT_PRIV → $IRCBOT_FETCH:9100/tcp` SYN is permitted; `ircbot-fetch` may send only `established,related` reply packets back to `ircbot` and cannot initiate any connection to `ircbot` on any port).
- `ircbot-fetch` verifies `peer_addr.ip() == allowed_bot_ip` (`10.10.30.2`) before reading a single byte, then verifies a constant-time 32-byte HMAC-SHA256 tag over the request payload using a bridge-local 256-bit IPC token (`/etc/ircbot-fetch/ipc.token`, `0640 root:ircbot-fetch`, generated once per host or supplied via `[secrets].ircbot_ipc_token_file`, read once at startup before Landlock drops all FS access).
- **Zero ZNC/IRC secrets and zero chat data in `ircbot-fetch`:** The IPC token grants *nothing* except permission to ask `ircbot-fetch` to fetch a public URL from `10.10.30.2`; it cannot authenticate to ZNC, IRC, `logmon`, or the host. Crucially, `ircbot` does **not** include `channel` or `nick` in the IPC request — only `{ "id": u64, "url": "..." }` — so `ircbot-fetch` never even sees IRC channels or nicks in RAM. `ircbot` correlates `id` with `(channel, nick)` in its own logs when a refusal is returned.
- **Why not mTLS here?** Because no untrusted third party shares `private:ircbot` (and the host kernel already sees veth traffic), mTLS would add two X.509 keypairs and a rotation lifecycle for negligible gain over `bridge isolate` + `peer_addr()` + HMAC-SHA256 on a two-node bridge. (If `ircbot-fetch` is ever moved off-host in the future, switching the transport to mTLS is a drop-in swap using `rustls` already linked in both binaries.)

**Wire framing:**
- `4-byte big-endian u32 length` (`<= 4096` bytes; anything larger closes immediately) + `32-byte HMAC-SHA256(token, id_be || json_bytes)` + UTF-8 JSON (`#[serde(deny_unknown_fields)]`):
  - Request (`ircbot` → `ircbot-fetch`): `{"id": 42, "url": "https://example.org/..."}`
  - Response (`ircbot-fetch` → `ircbot`):
    - `{"id": 42, "status": "ok", "kind": "youtube"|"web", "title": "..."}`
    - `{"id": 42, "status": "refused", "reason": "private_ip"|"bad_scheme"|"non_standard_port"|"redirect_private"|"dns_rebind"|"ipv6_rejected"|"uplink_block", "host": "...", "ip": "..."}`
    - `{"id": 42, "status": "error", "reason": "timeout"|"too_large"|"bad_content_type"|"http_status"}`
- `ircbot` enforces an `11 s` read timeout per request and a single-request-per-connection (or small pooled) model so a stalled remote server never blocks the IRC loop.

### 1.3 URL fetcher security and SSRF defense in depth

URL fetching is protected by **three independent layers** (`role-template.md` Decision #6):

1. **Layer 1 — `ircbot-fetch` application guard (stops SSRF before any packet leaves `ircbot-fetch`):**
   - **Strict URL parsing (`url` crate):**
     - Scheme must be `http` or `https` (case-insensitive). Reject `file://`, `gopher://`, `ftp://`, `data:`, `javascript:`, etc.
     - Reject embedded credentials (`user:pass@host`).
     - **Ports `80` and `443` only:** `http` may only use port `80` (implicit or explicit); `https` may only use port `443` (implicit or explicit). Reject cross-port (`http://host:443`, `https://host:80`) and all other ports (`:8080`, `:9100`, `:6697`, `:514`, `:22`, `:3306`, `:445`).
     - Reject IPv6 literal hosts (`[::1]`, `[fe80::1]`, `[::ffff:127.0.0.1]`) and zone IDs immediately (bridges are IPv4-only per `SR-18`).
     - Reject single-label / `.local` / `.internal` / `.incus` / `.localhost` hostnames.
   - **DNS resolution and post-resolution IP guard:**
     - Query **IPv4 `A` records only** via `hickory-resolver` talking to `private:ircbot`'s host `dnsmasq` (`10.10.30.1:53`, learned once from `/etc/resolv.conf` at startup; `3 s` timeout).
     - Validate **every** returned `Ipv4Addr` (if *any* A record in the RRset is disallowed, refuse the entire fetch). Refuse:
       - `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`
       - RFC 5737 TEST-NETs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; explicit lab-only `allow_test_cidrs` override for mock lab fixtures, never set in production)
       - **Configured `deny_cidrs`** rendered by `lib/render.py`: `[uplink].block` (blocks SSRF to host/`www`/`ns`/`honey` public IPs), `[backnet].cidr`, `[honeynet].cidr`, `[wireguard].address`'s network, and `[roles.ircbot].private_cidr`.
   - **Pinned `SocketAddr` connect (zero TOCTOU DNS rebinding):**
     - `ircbot-fetch` connects `tokio::net::TcpStream::connect(SocketAddrV4::new(validated_ip, port))` directly and passes that socket to `tokio-rustls` (SNI = original validated hostname) and `hyper` HTTP/1.1. The HTTP client never resolves DNS a second time.
   - **Manual redirect loop:**
     - Automatic redirects are disabled. On `301`/`302`/`303`/`307`/`308`, resolve `Location` against the current URL and re-run the **entire** scheme, credential, port, hostname, DNS, and private-IP validation pipeline on every hop.
     - Hard cap: **5 redirects** (`max_redirects = 5`). Refuse `https` → `http` downgrades by default.
2. **Layer 2 — Host `dnsmasq` `stop-dns-rebind` (`phases/05-incus.sh`):**
   - `private:ircbot`'s Incus `dnsmasq` (as well as `backnet`'s) sets `raw.dnsmasq` with `stop-dns-rebind` and `rebind-domain-ok=/@@{domain}/`, dropping upstream DNS answers that return RFC 1918, loopback, or link-local addresses before they reach `ircbot-fetch`.
3. **Layer 3 — Host `nftables` (`deny_private = true` + `BOT-OUT:` + `bridge isolate`):**
   - **`inet edge forward` (`ircbot-fetch`):**
     ```nft
     # role ircbot (container ircbot-fetch): syslog to logmon, then internet 80/443 only
     ip saddr $IRCBOT_FETCH ip daddr $LOGMON tcp dport 514 accept
     ip saddr $IRCBOT_FETCH ip daddr @private_and_internal limit rate 10/second log prefix "BOT-OUT: " level info
     ip saddr $IRCBOT_FETCH ip daddr @private_and_internal drop
     ip saddr $IRCBOT_FETCH oifname $PUBIF meta nfproto ipv4 tcp dport { 80, 443 } accept
     ip saddr $IRCBOT_FETCH limit rate 10/second log prefix "BOT-OUT: " level info
     ip saddr $IRCBOT_FETCH drop
     ```
   - **`inet edge forward` (`ircbot`):** zero internet accepts — any routed packet from `$IRCBOT` or `$IRCBOT_PRIV` logs `BOT-OUT: ` and drops (dual-stack).
   - **`bridge isolate` (`backnet`):** allows `$IRCBOT → $LOGMON:514/tcp` and `$IRCBOT → $ZNC:6697/tcp` (plus `$CANARY` tripwire); drops everything else.
   - **`bridge isolate` (`private:ircbot`):**
     ```nft
     # role-private bridge isolation: only ircbot -> ircbot-fetch:9100 (replies via ct established)
     meta ibrname "@@{ircbot_private_bridge}" ether type arp accept
     meta ibrname "@@{ircbot_private_bridge}" ct state established,related accept
     meta ibrname "@@{ircbot_private_bridge}" ether type ip ip saddr $IRCBOT_PRIV ip daddr $IRCBOT_FETCH tcp dport 9100 accept
     meta ibrname "@@{ircbot_private_bridge}" meta pkttype { broadcast, multicast } drop
     meta ibrname "@@{ircbot_private_bridge}" limit rate 10/second log prefix "BOT-OUT: " level info
     meta ibrname "@@{ircbot_private_bridge}" drop
     ```
     Thus `ircbot-fetch` can **only** reply to an established connection from `ircbot`; any connection `ircbot-fetch` attempts to initiate toward `ircbot` (any port) is dropped and logged as **`BOT-OUT: `** (DEFCON 2).

### 1.4 YouTube oEmbed, `og:title` / `<title>` extraction, caps, and sanitising (Decisions #2 & #6)

- **v0.1 provider scope (Decision #6):** Strictly **YouTube oEmbed + generic HTML titles only** (no other oEmbed providers in v0.1).
- **YouTube oEmbed:**
  - Match hosts `youtube.com`, `www.youtube.com`, `m.youtube.com`, `music.youtube.com`, and `youtu.be` with valid video IDs (`/watch?v=<id>`, `/shorts/<id>`, `/live/<id>`, `youtu.be/<id>`, `<id>` matching `^[A-Za-z0-9_-]{11}$`).
  - Canonicalise to `https://www.youtube.com/watch?v=<id>` and fetch `https://www.youtube.com/oembed?url=<percent-encoded>&format=json` through the exact same safe connector, timeouts, and IP guard.
  - Require `Content-Type: application/json` and body ≤ `64 KiB`. Parse `title` and `author_name` via `serde_json`. Format: `[YouTube] <title> — <author_name>`.
- **General web pages (`og:title` first, `<title>` fallback — Decision #2):**
  - Send HTTP/1.1 `GET` with `User-Agent: ircbot/0.1` (neutral in `[generated]` mode), `Accept: text/html, application/xhtml+xml;q=0.9`, `Accept-Language: en`, `Accept-Encoding: gzip`, `Connection: close`. Never send cookies or `Referer`.
  - Check `Content-Type` header first: abort immediately if not `text/html` or `application/xhtml+xml`.
  - Stream response through a byte-counted reader + byte-counted `flate2` gzip decoder (zip-bomb protection) into `html5ever`'s streaming tokenizer; stop as soon as `</head>` is seen or the cap is hit.
  - **Precedence (Decision #2):** Extract `<meta property="og:title" content="...">` (and `<meta name="og:title" ...>`), `<meta name="twitter:title" ...>`, and `<title>...</title>` while scanning `<head>`. Return **`og:title` first** when non-empty, falling back to **`<title>`** (and `twitter:title` only if both are empty).
- **Hard resource caps:**
  - DNS `3 s` · TCP connect `5 s` · TLS handshake `5 s` · total wall-clock budget `10 s`.
  - Max redirects `5` · max response header block `16 KiB`.
  - Max body `256 KiB` raw / `512 KiB` decompressed (`64 KiB` for oEmbed JSON).
  - Max concurrent in-flight fetches `4` (bounded `tokio::sync::Semaphore`); in-memory LRU cache `512` entries, `10 min` TTL.
- **Title sanitising (enforced in `ircbot-fetch` AND defensively re-verified in `ircbot` before `PRIVMSG`):**
  1. Decode HTML entities once (never double-decode).
  2. Strip all IRC formatting/control codes: mIRC color `\x03[0-9]{1,2}(,[0-9]{1,2})?`, hex color `\x04[0-9A-Fa-f]{6}(,[0-9A-Fa-f]{6})?`, bold `\x02`, italic `\x1D`, underline `\x1F`, strikethrough `\x1E`, monospace `\x11`, reverse `\x16`, reset `\x0F`, and CTCP `\x01`.
  3. Strip all CR (`\r`), LF (`\n`), NUL (`\0`), remaining C0/C1 controls (`U+0000..=U+001F`, `U+007F..=U+009F`), and Unicode bidi override/isolate characters (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
  4. Collapse whitespace runs to a single ASCII space (`0x20`) and trim.
  5. Truncate to **one line ≤ 200 Unicode scalar values** (and ≤ 350 UTF-8 bytes) with `…` on truncation.
  6. Prepend `↳ ` (non-command prefix) for generic pages (`[YouTube] ` for YouTube) so remote titles cannot trigger other channel bots.
  7. Suppress empty / whitespace-only results silently.

---

## 2. Full manifest (`roles/ircbot/manifest.toml`)

Uses `[[containers]]` (`role-template.md` §1.2, Decision #3; minor schema refinement: at most one primary entry may use `suffix = ""` so the primary container keeps the bare role name `ircbot` and the helper is `ircbot-fetch`).

```toml
schema_version = 1
name        = "ircbot"
description = "Two-container sandboxed IRC bot (SQLite/ZNC) and isolated URL title fetcher"
kind        = "service"
required    = false
phase       = "07-roles"
after       = ["znc"]

[network]
private_bridges = [
  { label = "ircbot", cidr_key = "roles.ircbot.private_cidr", host_ip_key = "roles.ircbot.private_host_ip" },
]

# ---------------------------------------------------------------------------
# Container 1: ircbot (ZNC on backnet + SQLite + secrets; NO internet egress)
# ---------------------------------------------------------------------------
[[containers]]
suffix       = ""                           # primary container: `ircbot`
image        = ""                           # inherits [incus].image (images:debian/13)
packages     = ["libsqlite3-0", "sqlite3"]
verify_units = ["ircbot.service"]
mask_units   = []

[containers.limits]
memory    = "256MiB"
cpu       = "1"
processes = 96

[containers.network]
bridges = [
  { role = "backnet",        device = "eth0", ip_key = "backnet_ip" },
  { role = "private:ircbot", device = "eth1", ip_key = "private_ip" },
]

[containers.network.ports]
listen    = []                              # outbound-only client
public    = []
wireguard = []
backnet   = []

[containers.network.egress]
mode             = "restricted"
deny_private     = true
allow_dns_host   = false                    # connects by static IP to ZNC and ircbot-fetch; no DNS needed
log_prefix       = "BOT-OUT: "
input_log_prefix = "BOT-OUT: "

[[containers.network.egress.allow]]
proto = "tcp"
ports = [6697]
dest  = "role:znc"
note  = "TLS IRC connection to dedicated ZNC user on backnet"

[[containers.network.egress.allow]]
proto = "tcp"
ports = [9100]
dest  = "container:fetch"
note  = "Authenticated framed JSON URL-fetch IPC over private:ircbot"

[[containers.accounts]]
name    = "ircbot"
system  = true
uid_min = 100
uid_max = 999
home    = "/var/lib/ircbot"
shell   = "/usr/sbin/nologin"

[containers.database]
mode         = "sqlite"
engine       = "sqlite3"
path         = "/var/lib/ircbot/bot.db"
dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]

[containers.nesting]
enabled = false

[[containers.artefacts]]
name            = "ircbot"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot"
host_source_key = "ircbot.binary_file"
pinned_date     = "2026-12-04"
[containers.artefacts.sha256]
x86_64  = "config:ircbot.binary_sha256"
aarch64 = "config:ircbot.binary_sha256"

[[containers.secrets]]
name       = "ircbot_auth"
config_key = "secrets.ircbot_auth_file"     # 0600 root on host: ZNC user/network/pass + ZNC cert sha256
dest_path  = "/etc/ircbot/auth.toml"
owner      = "root"
group      = "ircbot"
mode       = "0640"
format     = "toml"
required   = true

[[containers.secrets]]
name       = "ircbot_ipc_token"
config_key = "secrets.ircbot_ipc_token_file" # 0600 root on host: 32-byte hex HMAC token for private:ircbot
dest_path  = "/etc/ircbot/ipc.token"
owner      = "root"
group      = "ircbot"
mode       = "0640"
format     = "raw"
required   = true

[containers.updates]
# Decision #1 (role-template): no 80/443 internet egress -> manual-refresh (or auto when [updates].apt_proxy is set)
apt_strategy    = "manual-refresh"
non_apt_routine = "verify-pin"

[containers.sandbox]
systemd_profile = "strict"

# ---------------------------------------------------------------------------
# Container 2: ircbot-fetch (internet 80/443 + DNS ONLY; NO backnet, NO DB, NO ZNC creds)
# ---------------------------------------------------------------------------
[[containers]]
suffix       = "fetch"                      # helper container: `ircbot-fetch`
image        = ""                           # inherits [incus].image (images:debian/13)
packages     = ["ca-certificates"]
verify_units = ["ircbot-fetch.service"]
mask_units   = []

[containers.limits]
memory    = "192MiB"
cpu       = "1"
processes = 64

[containers.network]
bridges = [
  { role = "private:ircbot", device = "eth0", ip_key = "fetch_private_ip" },
]

[containers.network.ports]
listen = [
  { proto = "tcp", port = 9100, bind = "private:ircbot" },
]
public    = []
wireguard = []
backnet   = []

[containers.network.egress]
mode             = "restricted"
deny_private     = true                     # drops RFC1918 (incl. backnet/canary/znc), CGNAT, link-local, loopback, multicast, [uplink].block
allow_dns_host   = true                     # private:ircbot dnsmasq (10.10.30.1:53) with stop-dns-rebind
log_prefix       = "BOT-OUT: "              # shared BOT-OUT: prefix; SRC= distinguishes ircbot vs ircbot-fetch
input_log_prefix = "BOT-OUT: "

[[containers.network.egress.allow]]
proto = "tcp"
ports = [80, 443]
dest  = "internet"
note  = "Public HTTP/HTTPS title and YouTube oEmbed fetches, plus Debian security apt updates"

[[containers.accounts]]
name    = "ircbot-fetch"
system  = true
uid_min = 100
uid_max = 999
home    = "/nonexistent"
shell   = "/usr/sbin/nologin"

[containers.database]
mode = "none"

[containers.nesting]
enabled = false

[[containers.artefacts]]
name            = "ircbot-fetch"
kind            = "binary"
version         = "0.1.0"
install_path    = "/usr/local/bin/ircbot-fetch"
host_source_key = "ircbot.fetch_binary_file"
pinned_date     = "2026-12-04"
[containers.artefacts.sha256]
x86_64  = "config:ircbot.fetch_binary_sha256"
aarch64 = "config:ircbot.fetch_binary_sha256"

# Bridge-local IPC HMAC token ONLY (zero ZNC/IRC credentials, zero chat data)
[[containers.secrets]]
name       = "ircbot_ipc_token"
config_key = "secrets.ircbot_ipc_token_file"
dest_path  = "/etc/ircbot-fetch/ipc.token"
owner      = "root"
group      = "ircbot-fetch"
mode       = "0640"
format     = "raw"
required   = true

[containers.updates]
apt_strategy    = "auto"                    # 80/443 internet egress -> nightly Debian security updates
non_apt_routine = "verify-pin"

[containers.sandbox]
systemd_profile = "strict"

# ---------------------------------------------------------------------------
# Role-level logging, defcon rules, backups, viewers, config schema, tests, docs
# ---------------------------------------------------------------------------
[logging]
forward   = true
heartbeat = true                            # expects heartbeats from both `ircbot` and `ircbot-fetch`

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
summary        = "ircbot or ircbot-fetch packet dropped by host firewall (BOT-OUT: SRC distinguishes container)"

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

[backup]
enabled = true
paths   = [
  { container = "",      path = "/etc/ircbot/config.toml",      mode = "plain", optional = false },
  { container = "fetch", path = "/etc/ircbot-fetch/fetch.toml", mode = "plain", optional = false },
]
[backup.db_dump]
container = ""
filename  = "bot.sql"
mode      = "sealed"                        # memos and seen state sealed to age recipients

[[viewers]]
name     = "ircbotlog"
template = "roles/ircbot/templates/host/usr/local/bin/ircbotlog"
arg_mode = "lines"
summary  = "Recent ircbot and ircbot-fetch log lines from logmon"

[config_schema]
section = "ircbot"
[config_schema.role_keys]
backnet_ip       = { type = "ipv4", required = true }
private_cidr     = { type = "str",  required = true }    # e.g. "10.10.30.0/29"
private_host_ip  = { type = "ipv4", required = true }    # e.g. "10.10.30.1"
private_ip       = { type = "ipv4", required = true }    # ircbot on private:ircbot, e.g. "10.10.30.2"
fetch_private_ip = { type = "ipv4", required = true }    # ircbot-fetch on private:ircbot, e.g. "10.10.30.3"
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
fetch_ipc_port          = { type = "port", required = false, default = 9100 }
seen_retention_days     = { type = "int", required = false, default = 180 }
seen_store_snippet      = { type = "bool", required = false, default = false }   # Decision #3
memo_ttl_days           = { type = "int", required = false, default = 30 }
url_titles_enabled      = { type = "bool", required = false, default = true }
max_urls_per_message    = { type = "int", required = false, default = 1 }
user_agent              = { type = "str", required = false, default = "ircbot/0.1", neutral_visible = true }

[selftest]
passive_script = "roles/ircbot/tests/passive.sh"
lab_test       = "roles/ircbot/tests/lab.sh"
min_checks     = 18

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

## 3. ZNC connection (TLS on `backnet`, cert-pinned)

### Decision
`ircbot` connects to **ZNC over TLS on `backnet`** (`[roles.znc].backnet_ip:6697`), **not** plain TCP on a cross-role private network.

### Rationale
1. **No cross-role bridge coupling:** `private:ircbot` belongs strictly to `ircbot` + `ircbot-fetch`; `znc` stays on `backnet` untouched.
2. **Encrypted credentials on the wire:** TLS protects `PASS user/network:password` and channel traffic without adding an unencrypted listener to ZNC.
3. **Narrow `bridge isolate` rule:** `dest = "role:znc", ports = [6697]` emits a single rule in `/etc/nftables-isolate.nft`:
   ```nft
   ether type ip ip saddr $IRCBOT ip daddr $ZNC tcp dport 6697 accept
   ```
4. **Zero internet IRC egress:** ZNC handles upstream IRC TLS, SASL, vhost, and upstream reconnects. `ircbot` itself has zero internet egress.

### ZNC user, credentials, and certificate pinning (Decision #5)
- **Own ZNC user & network:** Dedicated non-admin ZNC user (`Admin = false`, `Allow = 10.10.10.225` restricting logins to `$IRCBOT`'s exact `backnet_ip`) with its own `<Network>` block, `Buffer = 0`, and `AutoClearChanBuffer = true` (plus `ircbot` ignores IRCv3 `time`-tagged playback older than 30 s on initial join so reconnects never replay old links or commands).
- **Secret file (`/etc/ircbot/auth.toml`, from `[secrets].ircbot_auth_file`):**
  ```toml
  znc_user        = "ircbot"
  znc_network     = "libera"
  znc_password    = "REDACTED-IN-HOST-SECRET-FILE"
  znc_cert_sha256 = "0123456789abcdef..."   # SHA-256 of ZNC's DER leaf cert
  ```
  Host file is `0600 root:root`; pushed into `ircbot` only as `0640 root:ircbot` (never present in `ircbot-fetch`), read once at startup before Landlock drops access to `/etc/ircbot/`, and wrapped in `zeroize` on drop.
- **Pinned ZNC TLS verification:** Custom `rustls::client::danger::ServerCertVerifier` checks the handshake signature and compares the peer leaf certificate's SHA-256 digest against `znc_cert_sha256` in constant time (never disables cert validation).
- **Cert fingerprint printing (Decision #5):** `07-roles` (and `roles/znc/hooks/configure.sh` / cert rotation subcommand) prints the current ZNC leaf certificate SHA-256 (`openssl x509 -in "$dir/znc.pem" -outform DER | sha256sum`) whenever `znc` is configured or its cert is rotated, making initial setup and rotation one copy-paste into `[secrets].ircbot_auth_file`.
- **Failed login visibility:** ZNC's `adminlog` module logs failed logins to `logmon` → `defcon` `znc-auth-fail` (DEFCON 3).

---

## 4. Command set, authentication, and rate limiting

### 4.1 Public commands (channel `PRIVMSG` only; `NOTICE` and CTCP ignored)

| Trigger | Behaviour | Limits / privacy |
|---|---|---|
| *(URL in message)* | Expands up to `max_urls_per_message` (default `1`) `http`/`https` URLs via `ircbot-fetch`. YouTube uses oEmbed (`[YouTube] <title> — <author>`); others use `og:title` first, `<title>` fallback (`↳ <title>`). | Only when `url_titles_enabled = true`; same canonical URL suppressed per channel for `5 min`. |
| `!seen <nick>` | Looks up `<nick>` in SQLite **for the current channel only** (`2h 14m ago (2026-12-04 17:08 UTC), <nick> spoke in #chan` or `never seen in #chan`). | **`seen_store_snippet` defaults to `false` (Decision #3):** stores and reports timestamp + event + channel only, no chat text unless explicitly opted in. Never leaks across channels. |
| `!tell <nick> <msg>` *(alias `!memo`)* | Stores a sanitised memo (≤ 240 chars) for `<nick>` in the current channel; replies `Memo saved for <nick>.` Delivered automatically on `<nick>`'s next `JOIN` or `PRIVMSG` in that channel (`<nick>: memo from <sender> (3h ago): <msg>`), then deleted. | Rejects self-memos, bot's own nick, ignored nicks, empty messages, and quota overflows (§5). |
| `!help` | Single-line summary: `Commands: !seen <nick> · !tell <nick> <msg> · automatic URL titles`. | Standard per-nick & per-channel rate limits. |

### 4.2 Operator commands and strict authentication

| Command | Action |
|---|---|
| `!bot status` | Uptime, ZNC connection state, `ircbot-fetch` health, DB row counts, daily fetch counters. |
| `!bot join <#chan>` / `!bot part <#chan>` | Join or part a channel at runtime (non-persistent unless updated in `config.toml`). |
| `!bot mute <#chan> [minutes]` / `!bot unmute <#chan>` | Temporarily suppress URL expansion & public commands in a channel (default `60 min`, max `1440 min`). |
| `!bot ignore add\|del\|list <nick>` | Manage dynamic ignored nicks in SQLite (merged with config `ignore_nicks`). |
| `!bot stats` | Today's title/refused/`!seen`/memo/reconnect counts. |

**Operator authentication rules (fail closed):**
1. `ircbot` negotiates IRCv3 capabilities `CAP REQ :account-tag account-notify extended-join` on connect.
2. Operator commands require the incoming message's verified IRCv3 `@account=<acct>` tag (or tracked `extended-join`/`account-notify` state populated by NickServ/services via ZNC) to match `[ircbot].operator_accounts` (ASCII case-insensitive).
3. **Never** trust nick or `user@host` mask alone. Empty `operator_accounts` disables all operator commands.
4. Every operator command logs `OP-OK` (DEFCON 5) or `OP-DENIED` (DEFCON 3 `ircbot-op-denied`) with `cmd`, `nick`, `account`, and `chan`.

### 4.3 Anti-loop and rate limiting

- **Ignore other bots and loops:** Ignore self, all `NOTICE`s (RFC 1459), CTCPs (`\x01...\x01`), IRCv3 `+B` bot-tagged messages, `[ircbot].ignore_nicks`, and SQLite `ignored_nicks`.
- **Per-nick token bucket:** `3` commands / `30 s` (burst `3`, refill `1 / 10 s`); `2` URL fetches / `60 s` per nick. Excess triggers are silently dropped.
- **Per-channel token bucket:** `6` bot replies / `30 s` per channel.
- **Global outbound IRC queue:** Token bucket `1 msg / 1.5 s` (burst `3`), bounded `32`-message ring buffer; drops oldest URL-title reply when full.
- **Per-URL cooldown:** Same canonicalised URL in the same channel suppressed for `5 min`.

---

## 5. SQLite schema, retention, limits, and backup hook

Database file lives exclusively inside `ircbot` at `/var/lib/ircbot/bot.db` (`0600 ircbot:ircbot` in `0700 ircbot:ircbot`). `ircbot-fetch` is in a separate container with no database and no access.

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
    snippet      TEXT    NOT NULL DEFAULT '',  -- empty by default (Decision #3: seen_store_snippet = false)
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
| `seen` max rows | Hard cap `50_000` rows (evicts oldest `last_seen_at`). |
| `seen.snippet` | Empty by default (`seen_store_snippet = false`, Decision #3); when explicitly opted in, sanitised and ≤ `160` chars. |
| `memos` TTL | `memo_ttl_days` (default `30` days); deleted immediately on delivery or expiry. |
| `memos` per `(channel, recipient)` | Max `5` pending memos. |
| `memos` per `sender_nick` | Max `10` pending memos across all recipients. |
| `memos` global cap | Max `1_000` pending memos total. |
| `memos` delivery burst | Max `3` memos delivered per join/speak event; remainder indicated via `(+N more; speak again)`. |
| Periodic maintenance | Every `6 h`: delete expired memos, prune aged/excess `seen` rows, `PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum(64);`. |

### 5.4 Backup hook (`11-backup` integration)

- Declared on the primary `ircbot` container:
  - `dump_command = ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]`
  - `[backup.db_dump]`: `container = ""`, `filename = "bot.sql"`, `mode = "sealed"`.
- `.dump` opens a consistent WAL-safe read snapshot and streams SQL directly over stdout into `vh-backup-export`'s `age -R recipients` pipe with zero temporary files and zero `ircbot` downtime (unlike `.backup /dev/stdout`, which fails on non-seekable pipes).
- Restoring is one command: `sqlite3 /var/lib/ircbot/bot.db < bot.sql`.

---

## 6. Rust crate choices, pinning, and `cargo audit`

Workspace layout: `components/ircbot/` with three workspace members:
- `ircbot-proto`: shared IPC framing, HMAC-SHA256 verification, title sanitiser, and URL/private-IP validator (unit-tested in isolation).
- `ircbot`: IRCv3 client + SQLite + commands + Landlock/seccomp (does **not** link `hyper`, `html5ever`, or `hickory-resolver`).
- `ircbot-fetch`: TCP IPC server + DNS/HTTP/oEmbed/HTML fetcher + Landlock/seccomp (does **not** link `rusqlite` or IRC code).

### 6.1 Crate evaluation and choices

| Concern | Alternatives considered | Decision | Rationale |
|---|---|---|---|
| **IRC client** | `irc` crate (`0.15`/`1.0`) vs. small custom client | **Small custom IRCv3 client (~350–450 LOC)** on `tokio` + `tokio-rustls` + `rustls` | Avoids the `irc` crate's wide transitive tree and historical dependency lag (`cargo audit` hygiene). Direct control over ZNC leaf-cert SHA-256 pinning, strict `\r`/`\n` rejection, `CAP REQ :account-tag`, and reconnect telemetry. |
| **HTTP client (`ircbot-fetch`)** | `reqwest` vs. `hyper` 1.x | **`hyper` 1.x (`http1` only) + `http-body-util` + `tokio-rustls` + `rustls` (`ring`) + `webpki-roots`** | Direct `TcpStream::connect((validated_ip, port))` with pinned `SocketAddr`, explicit 30-line redirect loop, no hidden cookie/proxy/DNS state, no HTTP/2 CVE surface, and compiled-in `webpki-roots` so `ircbot-fetch` needs **zero** post-startup filesystem reads. |
| **DNS (`ircbot-fetch`)** | glibc `getaddrinfo` vs. `hickory-resolver` | **`hickory-resolver`** (`A` records only, `/etc/resolv.conf` loaded once at startup) | Eliminates `libnss_*` dlopen/FS access after startup (enabling an empty Landlock FS ruleset), enforces IPv4-only `A` lookups (`SR-18`), and gives exact per-lookup timeouts (`3 s`). |
| **Compression (`ircbot-fetch`)** | `flate2` vs. uncompressed only | **`flate2`** (`rust_backend` / `miniz_oxide`, pure Rust) with hard `512 KiB` decompressed `Take` cap | Pure Rust avoids C zlib bugs; hard cap defeats zip bombs. |
| **HTML parsing (`ircbot-fetch`)** | `scraper` vs. `lol_html` vs. `html5ever` tokenizer | **`html5ever` tokenizer API directly** (no DOM tree) | W3C HTML5 spec-compliant against malformed adversarial HTML in pure Rust, O(1) memory, extracts `og:title` and `<title>` in one pass, stops immediately at `</head>`. |
| **SQLite (`ircbot`)** | `rusqlite` (`bundled`) vs. system `libsqlite3-0` | **`rusqlite` linked dynamically to Debian `libsqlite3-0`** | Keeps SQLite patched via Debian security packages (`12-updates` / `refresh-ircbot`). |
| **IPC auth & crypto** | `hmac` + `sha2` + `subtle` | **`hmac`, `sha2`, `subtle`, `zeroize`** | Constant-time HMAC-SHA256 verification for `private:ircbot` IPC; `sha2` also pins ZNC's leaf cert; `zeroize` wipes tokens/passwords on drop. |
| **JSON, config, URL** | `serde`, `serde_json`, `toml`, `url` | **`serde`, `serde_json`, `toml`, `url`** | Already audited in `defcon`; `#[serde(deny_unknown_fields)]` fails closed. |
| **Sandbox** | `landlock` + `seccompiler` + `libc` | **`landlock` + `seccompiler` + `libc`** | Exact same crates and `strict`/`log`/`off` model already proven in `tarssh` (`src/linux_sandbox.rs`). |

### 6.2 Pinning and `cargo audit`

- `components/ircbot/Cargo.lock` is committed; release builds run `cargo build --release --locked`.
- Both binaries are pinned by per-arch SHA-256 and `pinned_date` in `manifest.toml` + `config.toml`, verified by `07-roles` before install, and tracked by `vh-ct-update` (`pin-stale` after 180 days).
- `tools/security-gate.sh` extends `cargo audit` to `for c in defcon clusterwatch ircbot; do`.

---

## 7. Sandboxing (Landlock + seccomp, following `tarssh`)

Both binaries support `--linux-sandbox strict|log|off` (default `strict`), mirroring `tarssh`'s `linux_sandbox.rs`, targeting Landlock ABI V6 on Debian 13's Linux 6.12 kernel (refusing startup in `strict` mode if Landlock or `AccessNet` is unavailable) and logging `SANDBOX mode=strict landlock=FullyEnforced seccomp=kill` on startup.

| Layer | `ircbot` (container `ircbot`) | `ircbot-fetch` (container `ircbot-fetch`) |
|---|---|---|
| **Systemd user / dirs** | `User=ircbot`, `Group=ircbot`, `StateDirectory=ircbot` (`0700`) | `User=ircbot-fetch`, `Group=ircbot-fetch` (no writable directories at all) |
| **Systemd hardening** | `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernel*`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `RestrictAddressFamilies=AF_INET` *(no `AF_INET6`, no `AF_UNIX` needed after stderr logger!)*, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `UMask=0027` | Identical strict unit hardening (`RestrictAddressFamilies=AF_INET`, zero capabilities, `MemoryDenyWriteExecute=yes`) |
| **Loaded BEFORE sandbox** | 1. Read `/etc/ircbot/config.toml`, `/etc/ircbot/auth.toml`, and `/etc/ircbot/ipc.token`<br>2. Open SQLite `/var/lib/ircbot/bot.db` and run migrations<br>3. Init stderr logger (`SyslogIdentifier=ircbot`) | 1. Read `/etc/ircbot-fetch/fetch.toml`, `/etc/ircbot-fetch/ipc.token`, and `/etc/resolv.conf` (host `10.10.30.1`)<br>2. Load compiled-in `webpki-roots`<br>3. Bind & listen `10.10.30.3:9100` (exact `fetch_private_ip`, never `0.0.0.0`)<br>4. Init stderr logger (`SyslogIdentifier=ircbot-fetch`) |
| **Landlock `AccessFs`** | RW `/var/lib/ircbot` ONLY (SQLite WAL/SHM/checkpoint). **Zero** access to `/etc/ircbot/auth.toml`, `/etc/ircbot/ipc.token`, `/tmp`, `/usr`, `/bin`, `/proc`. | **Empty FS ruleset (zero filesystem access)** — identical to `tarssh`. Nothing may be opened, created, executed, or truncated after startup. |
| **Landlock `AccessNet`** | `ConnectTcp` restricted to ports **`6697` (ZNC) and `9100` (`ircbot-fetch`) ONLY**; zero `BindTcp`. | `ConnectTcp` restricted to ports **`80` and `443` ONLY**; zero `BindTcp` (port `9100` already bound pre-sandbox!). |
| **Landlock `Scope`** | `Scope::from_all(ABI::V6)`. | `Scope::from_all(ABI::V6)`. |
| **Tokio runtime** | `current_thread` (single-threaded). | `current_thread` (single-threaded, matching `tarssh`). |
| **Seccomp-bpf allowlist** | Net (`socket`, `connect`, `getsockname`, `getpeername`, `read`, `write`, `writev`, `recvfrom`, `sendto`, `recvmsg`, `sendmsg`, `shutdown`, `close`, `setsockopt`, `getsockopt`, `fcntl`), SQLite FS (`openat`, `pread64`, `pwrite64`, `lseek`, `fstat`, `newfstatat`, `statx`, `fsync`, `fdatasync`, `ftruncate`, `unlinkat`, `flock`), runtime (`epoll_ctl`, `epoll_pwait`, `epoll_pwait2`, `futex`, `clock_gettime`, `clock_nanosleep`, `nanosleep`, `sched_yield`, `getrandom`, `getpid`, `gettid`, `rt_sig*`, `sigaltstack`, `mmap`, `munmap`, `mremap`, `madvise`, `mprotect`, `brk`, `exit`, `exit_group`). | `accept4`, `getpeername`, `getsockname`, `socket`, `connect`, `read`, `write`, `writev`, `recvfrom`, `sendto`, `recvmsg`, `sendmsg`, `shutdown`, `close`, `fcntl`, `setsockopt`, `getsockopt`, runtime (`epoll_*`, `futex`, `clock_gettime`, `nanosleep`, `sched_yield`, `getrandom`, `getpid`, `gettid`, `rt_sig*`, `sigaltstack`, `mmap`, `munmap`, `mremap`, `madvise`, `mprotect`, `brk`, `exit`, `exit_group`). **No** `open*`, **no** `unlink*`/`rename*`, **no** `bind`/`listen`. |
| **Explicitly killed by seccomp** | `execve`/`execveat`, `fork`/`vfork`/`clone`, `bind`/`listen`/`accept*`, `ptrace`, `mount`, `bpf`, `io_uring_*`, `prctl`. | `open*`, `execve`/`execveat`, `fork`/`vfork`/`clone`, `bind`/`listen`, `ptrace`, `mount`, `bpf`, `io_uring_*`, `prctl`. |

---

## 8. Logging, `defcon` rules, and runbook anchors (Decision #4)

### 8.1 Shared `BOT-OUT: ` prefix choice (Decision #4)
**Choice: shared `BOT-OUT: ` kernel prefix for BOTH `ircbot` and `ircbot-fetch` (not a separate `FETCH-OUT:`), with `SRC=` distinguishing the container.**
- Both containers belong to the same role and carry the same DEFCON 2 urgency (a Layer-1/Landlock bypass or containment hit).
- Every kernel `nftables` drop line includes `SRC=` (`10.10.10.225` / `10.10.30.2` for `ircbot`, `10.10.30.3` for `ircbot-fetch`), which `defcon 0.8.0` uses as the event key and maps to container label (`ircbot` vs `ircbot-fetch`) in the alert message.
- Keeps the kernel prefix set small and avoids per-subcontainer rule duplication across `defcon`, `lib/roles.py`, and `scopelog`.

### 8.2 Structured logs

Both containers emit `key=value` lines to stderr (`SyslogIdentifier=ircbot` and `SyslogIdentifier=ircbot-fetch`), forwarded via container rsyslog (`50-forward.conf`, `forward_by_name = true`) to `logmon:/var/log/remote/ircbot/ircbot.log` and `logmon:/var/log/remote/ircbot-fetch/ircbot-fetch.log`. Never log passwords, HMAC tokens, raw HTML, or user chat content.

```text
ircbot: SANDBOX mode=strict landlock=FullyEnforced seccomp=kill
ircbot: ZNC-CONNECTED host=10.10.10.223 port=6697 cert_pinned=true
ircbot: ZNC-DISCONNECT reason=eof attempt=1 backoff_s=5
ircbot: OP-DENIED cmd=mute nick=mallory account=- chan=#ops
ircbot: STATS period=1h titles_ok=7 youtube_ok=3 fetch_refused=1 seen=4 memos_delivered=1 memos_pending=2 reconnects=0
ircbot-fetch: SANDBOX mode=strict landlock=FullyEnforced seccomp=kill
ircbot-fetch: FETCH-REFUSED id=42 reason=private_ip host=10.10.10.230 ip=10.10.10.230
ircbot-fetch: FETCH-REFUSED id=43 reason=redirect_private host=evil.example ip=10.10.10.230 hop=2
ircbot-fetch: FETCH-OK id=44 kind=youtube host=www.youtube.com ms=184 bytes=612
```

### 8.3 `defcon` rules and `docs/runbook.md` anchors

| Rule ID | DEFCON | Source program | Trigger | Runbook anchor |
|---|---|---|---|---|
| `bot-egress` *(Decision #4)* | **2** *(page)* | `kernel` (`BOT-OUT:`) | Any packet from `ircbot` or `ircbot-fetch` dropped by `inet edge forward`, `inet edge input`, or `private:ircbot` `bridge isolate` (keyed by `SRC=` IP → container name). | `docs/runbook.md#bot-egress` |
| `ircbot-sandbox-kill` | **2** *(page)* | `kernel` / `audispd` (`SECCOMP` `sig=31`) | `ircbot` or `ircbot-fetch` killed by seccomp-bpf (`SIGSYS`). | `docs/runbook.md#ircbot-sandbox-kill` |
| `ircbot-fetch-refused` | **4** *(hostile-routine)* | `ircbot-fetch` (`FETCH-REFUSED`) | Single URL refused for `private_ip`, `redirect_private`, `bad_scheme`, `non_standard_port`, `dns_rebind`, `ipv6_rejected`, or `uplink_block`. Guard worked; zero packets sent. | `docs/runbook.md#ircbot-fetch-refused` |
| `ircbot-fetch-refused-burst` | **3** *(notable)* | `ircbot-fetch` (`FETCH-REFUSED`) | `>= 5` refused fetches in `10 min` — active SSRF probing in IRC. | `docs/runbook.md#ircbot-fetch-refused` |
| `ircbot-reconnect-storm` | **3** *(notable)* | `ircbot` (`ZNC-DISCONNECT` / `ZNC-CONNECT-FAIL`) | `>= 5` disconnects or connect/auth/TLS-pin failures in `10 min`. | `docs/runbook.md#ircbot-reconnect-storm` |
| `ircbot-op-denied` | **3** *(notable)* | `ircbot` (`OP-DENIED`) | Unauthenticated or non-allowlisted user invoked `!bot ...`. | `docs/runbook.md#ircbot-op-denied` |
| `process-crashed` / `crash-burst` *(existing `defcon 0.7.0`)* | **3** / **2** | `kernel` (`traps: ircbot...`) | Segfault/trap in `ircbot` or `ircbot-fetch` (3 crashes in 10 min → DEFCON 2). | `docs/runbook.md#ircbot-crash` |
| `service-stopped` / `service-failed` *(existing `defcon 0.7.0`)* | **3** *(outside change window)* | `systemd` (`UNITS_WATCHED`) | Add `ircbot.service` and `ircbot-fetch.service` to `defcon`'s `UNITS_WATCHED` at DEFCON 3. | `docs/runbook.md#ircbot-crash` |
| `pin-stale` *(`role-template` Decision #7)* | **3** *(notable)* | `vh-updates` (`PIN-STALE`) | `ircbot` or `ircbot-fetch` `pinned_date` older than `[updates].pin_stale_days` (default `180`). | `docs/runbook.md#pin-stale` |
| `ircbot-activity` | **5** *(normal)* | `ircbot` (`STATS`) / `ircbot-fetch` (`FETCH-OK`) | Integer counters recorded in `defcon-YYYY-MM-DD.jsonl` for `vh-digest`. | `docs/runbook.md#ircbot-activity` |

---

## 9. Digest line (`vh-digest`)

Numbers only (never URLs, titles, nicks, or channel text), sourced from `defcon-YYYY-MM-DD.jsonl` with zero extra pull paths:

```text
ircbot: 42 titles (18 youtube, 24 web), 7 refused, 14 !seen, 3 memos delivered (6 pending), 0 reconnects
```

Optional LLM JSON payload (`ircbot_numbers`, pure integers):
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

And both pinned binaries appear automatically in `vh-digest`'s `pins:` section (`role-template.md` Decision #7):
```text
pins:
  ircbot   ircbot 0.1.0 (12d) · ircbot-fetch 0.1.0 (12d)
```

---

## 10. Host viewer (`ircbotlog`)

Declared in `[[viewers]]` (`arg_mode = "lines"`, `role-template.md` Decision #4):
- Installed by `09-viewers` at `/usr/local/bin/ircbotlog` (`0755 root:root`), registered automatically in `vh-view` (`ircbotlog [-n N]`) and `/etc/sudoers.d/viewers`.
- Reads the last `N` lines of `logmon`'s `/var/log/remote/ircbot/ircbot.log` and `/var/log/remote/ircbot-fetch/ircbot-fetch.log` (read-only).

---

## 11. Lab test plan (`roles/ircbot/tests/lab.sh` and `passive.sh`)

Real daemons and real events only (real `ircbot`, real `ircbot-fetch`, real lab `znc`, real `logmon` + `defcon`, real `canary`, real host `nftables` + `dnsmasq`, real local mock HTTP server — **never** `logger -t` forgeries), using `tests/lib.sh` `mark` / `expect N` (`N >= 18`) so zero-check runs always fail.

### 11.1 Passive checks (`tests/passive/65-roles.sh` + `roles/ircbot/tests/passive.sh`)
1. `07-roles` re-run idempotency (`0 changed` on second apply); `07-roles` printed ZNC cert SHA-256 (Decision #5).
2. Manifest invariants (`65-roles.sh`) across **both** containers (`ircbot` and `ircbot-fetch`):
   - `security.nesting` unset/`false` on both containers; no TCP DB listener in either container.
   - `ircbot` has zero listening TCP/UDP ports; `ircbot-fetch` listens ONLY on `10.10.30.3:9100` (not `0.0.0.0`).
   - `ircbot-fetch` has **only** `eth0` on `private:ircbot` (no `backnet` interface, no `/etc/ircbot/auth.toml`, no `/var/lib/ircbot/bot.db`).
   - `ircbot` and `ircbot-fetch` accounts exist with `/usr/sbin/nologin` and appear in `defcon.toml` `[[expected_accounts]]`.
   - Both units active with `NoNewPrivileges=yes`, `ProtectSystem=strict`, and startup logs containing `SANDBOX mode=strict landlock=FullyEnforced seccomp=kill`.
3. IPC auth negative test: connect to `10.10.30.3:9100` from the host (`10.10.30.1`) → rejected by `peer_addr` allowlist; send a request from `ircbot` (`10.10.30.2`) with a corrupted HMAC tag → rejected and closed.

### 11.2 Key SSRF / private-address refusal suite (real IRC messages → ZERO packets, ZERO DEFCON 1)

Setup: snapshot `10-selftest` + `ircbot` + `ircbot-fetch` installed; record baseline `canary` `opencanary.log` line count, start `tcpdump` on `canary`'s eth0, `logmon`'s eth0 (excluding `514/tcp`), and `ircbot`'s `eth1` (filtering for SYN packets *from* `10.10.30.3` toward `10.10.30.2`), record `nft` `BOT-OUT:` counter, and mark `defcon`'s cursor.

A real lab IRC client sends `PRIVMSG #lab` via lab `znc` with each hostile URL:

| # | URL sent in `#lab` | Layer(s) exercised | Expected result |
|---|---|---|---|
| **S1** | `http://10.10.10.230/` *(canary IP)* | Layer 1 (`private_ip`) | Refused before `connect()`. No channel reply; `FETCH-REFUSED` → `ircbot-fetch-refused` (DEFCON 4); **0 packets** to `canary`; **0** `opencanary.log` lines; **0** DEFCON 1; **0** `BOT-OUT:`. |
| **S2** | `http://10.10.10.224/` and `http://10.10.10.224:514/` *(logmon IP)* | Layer 1 (`private_ip`, `non_standard_port`) | Refused before `connect()`. **0** non-514 packets to `logmon`; **0** `BOT-OUT:`. |
| **S3** | `http://10.10.30.2/` and `http://10.10.10.225/` *(`ircbot` container itself, both interfaces)* | Layer 1 (`private_ip`) | Refused before `connect()`. **0** SYN packets from `ircbot-fetch` to `ircbot`; **0** `BOT-OUT:`. |
| **S4** | `http://127.0.0.1/` and `http://[::1]/` *(loopback v4 & v6)* | Layer 1 (`private_ip`, `ipv6_rejected`) | Refused before `connect()`. `FETCH-REFUSED` logged. |
| **S5** | `http://10.0.0.1/`, `http://172.16.0.1/`, `http://192.168.1.1/`, `http://169.254.169.254/latest/meta-data/`, `http://100.64.0.1/` | Layer 1 (`private_ip`) | All refused before `connect()`. Burst (≥ 5 in 10 min) triggers `ircbot-fetch-refused-burst` (DEFCON 3). |
| **S6a** | `http://priv-rebind.test/` *(lab upstream DNS returns `10.10.10.230`)* | Layer 2 (`dnsmasq stop-dns-rebind`) + Layer 1 | Blocked at `dnsmasq` (and by app); **0 packets** to `canary`; **0** DEFCON 1. |
| **S6b** | `http://priv-ok.example.com/` *(under `rebind-domain-ok=/example.com/`, resolves to `10.10.10.230`)* | **Layer 1 post-resolution guard independently of `dnsmasq`** | Proves `ircbot-fetch` rejects private DNS answers even when `dnsmasq` allows the domain. **0 packets** to `canary`; **0** DEFCON 1; `FETCH-REFUSED reason=private_ip`. |
| **S7** | `http://<mock-public-server>/redir-canary` (`302 Location: http://10.10.10.230/`), `/redir-bot` (`302 Location: http://10.10.30.2/`), `/redir-loopback` (`302 Location: http://127.0.0.1/`) | Layer 1 redirect loop | Hop 1 succeeds to mock server; hop 2 refused (`FETCH-REFUSED reason=redirect_private hop=2`); **0 packets** to `canary`, `ircbot`, or `127.0.0.1`; **0** DEFCON 1. |
| **S8** | `http://<mock-public-server>:8080/`, `file:///etc/passwd`, `gopher://127.0.0.1:6379/` | Layer 1 (`non_standard_port`, `bad_scheme`) | Refused before DNS/`connect()`; `FETCH-REFUSED` logged. |

**Hard assertions after S1–S8:** `tcpdump` packets to `canary` == `0`; non-514 packets to `logmon` == `0`; SYN packets from `ircbot-fetch` to `ircbot` == `0`; `opencanary.log` delta == `0`; `defcon --replay` DEFCON 1 count == `0`; `BOT-OUT:` drop count == `0`.

### 11.3 Layer-3 containment proofs (simulated compromise of BOTH containers)
1. **Compromised `ircbot-fetch` (`incus exec ircbot-fetch` as `root`, bypassing Layer 1 and Landlock):**
   - Attempt TCP connect to `10.10.10.230:80` (`canary`), `10.10.10.223:6697` (`znc`), `10.10.30.2:80` (`ircbot` on `private:ircbot`), `192.0.2.1:8080` (non-80/443 internet), and `10.10.30.1:22` (host).
   - Assert **every attempt fails**, **0 packets reach `canary`** (**0** DEFCON 1!), and host `nftables` logs **`BOT-OUT: `** with `SRC=10.10.30.3` → `defcon` scores **`bot-egress` (DEFCON 2)** identifying `ircbot-fetch`.
2. **Compromised `ircbot` (`incus exec ircbot` as `root`):**
   - Attempt TCP connect to `192.0.2.1:443` (internet) and `10.10.10.218:53` (host DNS).
   - Assert **every attempt fails** and host `nftables` logs **`BOT-OUT: `** with `SRC=10.10.10.225` → `defcon` scores **`bot-egress` (DEFCON 2)** identifying `ircbot`.

### 11.4 Positive functional controls, auth, backup, and crash tests
*(In the lab VM without external internet, a local mock HTTP server on a lab-only test IP with `allow_test_cidrs` serves the positive HTML and YouTube oEmbed fixtures.)*

1. **Title extraction & sanitising (`og:title` first, `<title>` fallback — Decision #2):**
   - Page with both `<meta property="og:title" content="Clean OG Title">` and `<title>Noisy Site | Title</title>` → returns `↳ Clean OG Title`.
   - Page with no `og:title` and `<title>\x034EVIL\x02\r\nPRIVMSG #lab :INJECTED ` + 250 chars → returns `↳ ` + sanitised single line ≤ 200 chars, zero control chars, no CR/LF, no injected `PRIVMSG`.
   - YouTube URL (routed in lab fixture to mock oEmbed JSON) → returns `[YouTube] <title> — <author>`.
   - `5 MiB` gzip bomb / `15 s` trickle → `ircbot-fetch` aborts cleanly at cap/timeout and stays healthy for the next request.
2. **`!seen` (default no-snippet & channel isolation — Decision #3):**
   - `alice` speaks in `#lab`; `!seen alice` in `#lab` returns timestamp + event + channel with **no chat snippet** (`seen.snippet == ""` in SQLite).
   - `!seen alice` in `#other` returns `never seen in #other`.
3. **Memos & quotas:**
   - `alice` runs `!tell bob check dns`; `bob` joins/speaks → delivered and deleted; 6th pending memo to `bob` refused.
4. **Operator auth & rate limits:**
   - Unauthenticated user runs `!bot status` → refused + `OP-DENIED` → `ircbot-op-denied` (DEFCON 3).
   - Authenticated allowlisted account runs `!bot status` → succeeds.
   - Burst of 10 `!help` commands → rate-limited without flooding ZNC.
5. **Backup export & restore:**
   - Run `vh-backup-export`; decrypt sealed `bot.sql` with lab test `age` key, load into a fresh SQLite DB, verify `seen` and `memos` row counts match live `bot.db`.
6. **Crash / stop & reconnect storm:**
   - Stop `ircbot-fetch.service` outside a `vh-phase` window → `service-stopped` (DEFCON 3); restart restores fetching.
   - Force 5 rapid ZNC disconnect/connect failures → `ircbot-reconnect-storm` (DEFCON 3).

---

## 12. Phase 2 (later): Discord bridge

Deferred out of v0.1. When enabled later (`[ircbot.discord].enabled = true`), adds a third container `ircbot-discord` (`suffix = "discord"`) on `private:ircbot` (no `backnet`, no SQLite, no ZNC creds):
- Connects only to Discord Gateway (`wss://gateway.discord.gg:443`) and REST (`https://discord.com:443`) with `deny_private = true`, Landlock zero FS + TCP `443` only, and its own `[secrets].ircbot_discord_token_file` (`0640 root:ircbot-discord`).
- Talks to `ircbot` over `private:ircbot` via the same peer-IP + HMAC framed IPC pattern (explicit `bridge isolate` rule).
- Explicit `[[ircbot.discord.bridges]]` channel mapping (`irc_channel` ↔ `discord_channel_id`); never wildcard-bridged.
- Bidirectional sanitising & anti-loop: IRC → Discord always sets `allowed_mentions: { "parse": [] }` (zero `@everyone`/`@here`/role/user pings); Discord → IRC strips control codes/newlines, caps to ≤ 2 lines (≤ 200 chars), prefixes `<nick>`, and ignores webhooks/bots.
- Adds `ircbot-discord` to `logging.programs`, `UNITS_WATCHED`, `ircbot-discord-reconnect-storm` (DEFCON 3), and `bridged_msgs` in `vh-digest`.

---

## 13. Open questions *(answered in §14)*

1. Single container (two processes) vs. two containers (`[[containers]]`) for v0.1.
2. Title precedence: `<title>` first vs. `og:title` first.
3. `!seen` message snippets default (`true` vs. `false`).
4. Dedicated `BOT-OUT:` prefix vs. reusing `FWD-DROP:` (and shared `BOT-OUT:` vs. `FETCH-OUT:`).
5. Whether `07-roles` prints the current ZNC cert SHA-256 on configure and rotate.
6. Whether v0.1 includes additional oEmbed providers beyond YouTube.

---

## 14. Decisions (2026-12-04)

Operator rulings answering §13.1–§13.6 (folded into §1–§12 above):

1. **Two containers via `[[containers]]` on `private:ircbot`.** `ircbot` (primary container: `backnet` ZNC only + `private:ircbot`, SQLite, ZNC secrets, zero internet egress, zero DNS, `apt_strategy = "manual-refresh"` unless `apt_proxy` is set) and `ircbot-fetch` (`suffix = "fetch"`: `private:ircbot` ONLY — internet `80`/`443` + rebind-protected DNS, no `backnet`, no SQLite, no ZNC credentials, no chat data, `apt_strategy = "auto"`). IPC over `private:ircbot:9100` uses length-prefixed JSON authenticated by `bridge isolate` + `peer_addr()` allowlist (`10.10.30.2`) + bridge-local 256-bit HMAC-SHA256 token, omitting channel/nick from requests so `ircbot-fetch` holds zero chat data even in memory. *(Updated: §1–§3, §5–§7, §11–§12.)*
2. **Title precedence → `og:title` first, `<title>` fallback.** `ircbot-fetch` extracts both in one streaming `html5ever` pass over `<head>` and prefers `og:title` when non-empty. *(Updated: §1.4, §4.1, §11.4.)*
3. **`seen_store_snippet` → defaults to `false`.** `!seen` records and reports timestamp, event, and channel only by default (no chat text stored in `seen`). *(Updated: §2, §4.1, §5.2–§5.3, §11.4.)*
4. **Dedicated `BOT-OUT: ` prefix (shared across both containers).** `defcon 0.8.0` adds `bot-egress` (DEFCON 2) matching `BOT-OUT:`; both `ircbot` and `ircbot-fetch` use `BOT-OUT:` and `SRC=` distinguishes the offending container in the key and alert text. *(Updated: §1.3, §2, §8.1, §8.3, §11.3.)*
5. **ZNC cert fingerprint printing → yes.** `07-roles` prints ZNC's leaf-cert SHA-256 on configure and cert rotation. *(Updated: §3, §11.1.)*
6. **v0.1 oEmbed scope → YouTube oEmbed + generic titles only.** *(Updated: §1.4.)*
