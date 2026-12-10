# ircbot

Sandboxed two-container IRCv3 bot for vanityhost (`docs/design/ircbot.md`):

- **`ircbot`** (primary container on `backnet` + `private:ircbot`): connects over TLS
  with leaf-certificate SHA-256 pinning to ZNC (`6697/tcp`), stores channel-scoped
  `!seen`, `!tell` memos, and `ignored_nicks` in SQLite (`/var/lib/ircbot/bot.db`),
  enforces per-nick/per-channel/global rate limits and fail-closed IRCv3 `@account`
  operator auth, and talks to `ircbot-fetch` over `private:ircbot:9100`. Zero internet
  egress and zero DNS.
- **`ircbot-fetch`** (`suffix = "fetch"`, on `private:ircbot` only): stateless URL title
  (`og:title` first, `<title>` fallback) and YouTube oEmbed fetcher. Pure-Rust IPv4
  `A`-record stub resolver (`/etc/resolv.conf` loaded pre-sandbox), pinned-IP HTTP/1.1 +
  `rustls` (`webpki-roots`), multi-hop redirect re-validation, `512 KiB` decompression
  cap, and `5 s` timeout. Holds zero ZNC credentials, zero SQLite DB, and zero chat
  context.
- **`ircbot-proto`**: shared length-prefixed JSON IPC framing, SSRF IPv4/URL validator,
  IRC text sanitiser, and Linux Landlock ABI V6 + seccomp-bpf confinement
  (`--linux-sandbox strict|log|off`).

## Build (for Debian 13)

Requires Rust `1.89` or newer (`edition = "2024"`, `rusqlite 0.44` with bundled SQLite
fixing `RUSTSEC-2026-0459`):

```sh
cd components/ircbot
cargo test --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
cargo audit --no-fetch
cargo build --release --locked --offline
```

Output binaries:
- `target/release/ircbot`
- `target/release/ircbot-fetch`

**Debian 13 glibc compatibility:** build on a host with `glibc <= 2.41` (Debian 13
ships glibc 2.41; building on Ubuntu 23.10 links against glibc ≤ 2.38 and runs natively
on Debian 13). SQLite is compiled statically via `rusqlite` `bundled`, so no
`libsqlite3` ABI match is required across build and target hosts.

To install with the role framework, copy the built binaries to the host paths configured
in `[ircbot].binary_file` and `[ircbot].fetch_binary_file`, record their `sha256sum`
digests in `[ircbot].binary_sha256` and `[ircbot].fetch_binary_sha256`, and apply
`03-firewall`, `05-incus`, `06-logmon`, `07-roles`, and `08-defcon`. `07-roles` verifies
the SHA-256 digests on the host before pushing them into the containers, and
`vh-ct-update` tracks `pinned_date` in `roles/ircbot/manifest.toml`.
