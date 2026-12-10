# Tarpit role (`roles/tarpit`)

## What the tarpit is for — and what it is not

*(Ready to include in `docs/security.md` once `neon/docs` is merged.)*

The tarpit (`roles/tarpit`, running `tarssh`) exists for two narrow purposes:

1. **Waste scanners' time.** Automated SSH scanners connecting to unused public addresses on
   ports `22`, `2222`, `22222`, and a weekly rotating set of unprivileged ports receive an
   endless trickle of randomized non-SSH banner lines (`--banner random`, one line every 10 s),
   tying up scanner workers at near-zero CPU and memory cost.
2. **Cheap ambient signal.** `tarssh` emits compact key-value `CLOSE` records (`host`, `port`,
   `laddr`, `lport`, `time`, `bytes`, `reason`) forwarded to `logmon` and summarized once a
   day in `vh-digest` (clients trapped, longest trapped time, and top source prefix or ASN
   when present in the data).

What the tarpit is **not**:

- **Not an intrusion detection system.** Hitting the tarpit proves only that an internet
  scanner probed a public address. High-confidence detection lives in the internal `canary`,
  AIDE/auditd (`14-integrity`), `HONEY-OUT`/`HONEY-IN` firewall drops, and `defcon`.
- **Never pages.** All `tarssh` traffic is **DEFCON 5**. A `tarpit.service` crash loop is
  **DEFCON 3** (notable, batched). Only a containment breach (`HONEY-OUT:` or `HONEY-IN:`
  from the host kernel) pages at **DEFCON 2**.
- **Not fingerprinted.** `tarssh --banner random` sends randomized printable ASCII lines
  never starting with `SSH-`, avoiding any static vanityhost banner fingerprint.

## Container isolation and sizing

- **Single container on `honeynet`** (`kind = "decoy"`): no NAT, `egress.mode = "none"`,
  `allow_dns_host = false` (`SR-16`), `backup.enabled = false`, `apt_strategy = "rebuild-only"`.
- **Sandboxing:** systemd `strict` profile (`zzzz-sandbox.conf` restores `NoNewPrivileges=yes`),
  unprivileged `tarpit` user with only `CAP_NET_BIND_SERVICE` (to bind TCP/22), plus `tarssh`
  `--linux-sandbox strict` (Landlock + seccomp applied right after opening listeners).
- **Resource caps (sized for an old Xeon):**
  - `max_clients = 1024`, `LimitNOFILE = 2048`
  - `limits.memory = "128MiB"`, `limits.cpu = "1"`, `limits.processes = 64`
  - Each `tarssh` connection uses ~80–120 B userspace plus tiny kernel socket buffers
    (`SO_RCVBUF=1`, `SO_SNDBUF=32`, ~8–16 KiB kernel memory), so 1,024 concurrent clients
    remain well under ~20–32 MiB total memory and negligible single-thread Tokio CPU.

## Port selection (`tools/tarpit-ports`)

- **Fixed ports:** `22`, `2222`, `22222`.
- **Rotating ports:** `8` ports drawn weekly (ISO week `YYYY-Www`) from `1024..32767`
  using deterministic SHA-256 rejection sampling keyed by `(install_seed, period_key)`.
- **Exclusions:** privileged ports (`< 1024`), Linux and IANA ephemeral ports (`32768..65535`),
  all TCP/UDP ports named in `/etc/services`, all database ports checked by `65-roles`
  (`5432, 3306, 6379, 27017, 11211, 9200, 5984, 1433, 1521, 9042`), fixed tarpit ports, and
  every port published or used by enabled roles in `config.toml`.
- **Outputs:** atomic JSON (`/var/lib/vanityhost/tarpit-ports.json` mirrored to container
  `/etc/tarpit/ports.json`) and optional nftables define snippet (`--nft-out`).
