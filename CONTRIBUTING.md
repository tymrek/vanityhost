# Contributing to vanityhost

## Pull requests and issues

*(Updated 2026-12-13T01:08-05:00, Decision 60.)*

Issues and bug reports are welcome. Pull requests are **not accepted "until we are into creating
containers"** — pull requests opened before then will be closed without review.

---

## Hard rule: no real infrastructure values

Tracked files, examples, tests, docs, and commit messages must **never** contain real IP
addresses, domains, hostnames, usernames, tunnel names, WireGuard public keys, or secrets.
Use the documentation placeholders everywhere:

- Public `/29` block: `198.51.100.216/29` (secondary example: `203.0.113.216/29`)
- Home IP: `203.0.113.10`
- Domain: `example.com`
- WireGuard interface: `wg0`

Enable the repository hooks immediately after cloning:

```sh
git config core.hooksPath .githooks
```

`.githooks/pre-commit`, `.githooks/commit-msg`, and `.githooks/pre-push` run
`tools/check-private.py` against your git-ignored `private.toml` and fail closed if a real
value appears or if `private.toml` is missing. Before proposing a branch, verify the whole
commit range:

```sh
python3 -I tools/check-private.py commits origin/v0.1..HEAD
```

Keep real configs in git-ignored `private.toml`, `config.toml`, `*.local.toml`, or
`docs/private/`.

---

## Building and testing

Run Python tools with `-I -B` (isolated mode, no `__pycache__` writes — avoids root-owned
bytecode directories when switching between workstation and `sudo` runs).

### Shell scripts

Every shell script must pass ShellCheck cleanly:

```sh
shellcheck -x install.sh preflight.sh phases/*.sh tests/passive/*.sh tests/active/*.sh roles/*/hooks/*.sh roles/*/tests/*.sh tools/*.sh
shellcheck -s sh preflight.sh   # POSIX sh bootstrap preamble
```

### Rust components (`components/defcon`, `components/ircbot`, and any role crate)

Always build and test with `--locked` and commit updated `Cargo.lock` files:

```sh
cd components/defcon
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo audit
```

Repeat for `components/ircbot` (and any new Rust component under `components/`; the desktop viewer moved to `tymrek/YaLt`).
Target binaries deployed to Debian 13 containers must remain compatible with Debian 13's
glibc (`2.41`); verify with `readelf -V target/release/<bin> | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -n1`.

### Offline Python & framework tests

```sh
python3 -I -B lib/config.py check config.example.toml
python3 -I -B lib/render.py config.example.toml /tmp/vh-render
python3 -I -B lib/roles.py check
python3 -I -B lib/roles.py check _template
python3 -I -B tools/test-render-variants.py
python3 -I -B tools/test-new-config.py
python3 -I -B tools/test-sshkeys.py
python3 -I -B tools/test-golden-diff-mask.py
python3 -I -B tools/test-backup-untar.py      # needs bubblewrap (bwrap): the fake container
python3 -I -B components/backup/test_backup.py
python3 -I -B components/digest/test_digest.py
VH_TEST_DEFCON_TOML=/tmp/vh-render/logmon/etc/defcon/defcon.toml python3 -I -B tools/test-roles.py
python3 -I -B tools/role-rule-samples.py components/defcon/target/release/defcon /tmp/vh-render/logmon/etc/defcon/defcon.toml
```

### Security gate

```sh
bash tools/security-gate.sh                    # workstation (pass --pip-audit-in-lab with lab VM)
```

---

## Documentation expectations

Documentation is part of done:

- New config keys go into `config.example.toml` and [docs/config-reference.md](docs/config-reference.md).
- New `defcon` rules or alerts get a matching `## <rule-id>` section in [docs/runbook.md](docs/runbook.md) and verbatim `samples` in the role manifest.
- New manifest roles follow [docs/role-developer-guide.md](docs/role-developer-guide.md) and pass `lib/roles.py check <role>` and `tools/role-rule-samples.py`.
- Keep changes small, atomic, and free of unrelated edits.

---

## Licensing of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in vanityhost by you shall be dual-licensed as described in the **License** section of
[README.md](README.md) (Apache-2.0 OR MIT), without any additional terms or conditions.
