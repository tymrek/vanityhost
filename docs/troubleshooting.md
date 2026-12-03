# Troubleshooting

Symptoms, causes, fixes. Grows with every phase (CLAUDE.md: docs are part of done).

## clusterwatch and the viewers (09-viewers)

**clusterwatch exits at once with `…/clusterwatch/config.toml: No such file or directory`**
— it has no settings and won't guess where to connect. Copy
`components/clusterwatch/clusterwatch.example.toml` (or your git-ignored
`clusterwatch.toml`) to `~/.config/clusterwatch/config.toml`, or pass `--config FILE`.
`tools/install-clusterwatch.sh` does the copy if the file is missing.

**`unknown field 'x', expected one of …`** — a typo or an old key in the config file; the
message lists the valid keys ([config-reference.md](config-reference.md#clusterwatch)).

**Every tab says `waiting for WireGuard`** — `wg_interface` is down. clusterwatch starts
`wg_unit` once at launch (polkit may ask for a password). Check `ip link show <wg_interface>`
and `wg show`; or set `wg_interface = ""` if the host is reached another way.

**Tabs show `failed: Permission denied (publickey)`** — the workstation's key isn't in the
viewer user's `authorized_keys`: add it to `[viewers].authorized_keys_file` on the host and
re-run 09; check `ssh_host`/`ssh_args` point at that key (`ssh -v viewer@<host> dnscheck`).

**A tab shows `vh-view: not allowed: …`** — the host's vh-view doesn't accept that request:
clusterwatch and the host are from different versions, or that viewer isn't installed on
that host (e.g. no honey role → no `honeylog`). See [runbook.md#vh-view-refused](runbook.md#vh-view-refused).

**`sudo: a password is required`** in a tab — sudoers.d/viewers is missing or doesn't list
that viewer: `sudo -l -U viewer`; re-run 09 (it validates the file with `visudo -cf`).

**The DNS tab takes minutes / shows UNREACHABLE lines** — dnscheck asks every published NS
(`[dns].ns_records`); unreachable secondaries make it slow. That is what it reports, not a
viewer fault.

**The status bar has no DEFCON level or disk** — `heartbeat_remote` is empty, or the rsync
with `heartbeat_key` fails: try the same `rsync -e "ssh -i <key>" <heartbeat_remote> /tmp/hb`
by hand.

**`clusterwatch --check` exits 1** — at least one tab FAILed; its `SUMMARY` line says why:
`ssh failed: …` or `no connection: ssh hadn't logged in by the end` (WireGuard down or
stalled, wrong `ssh_host`, key not accepted: see above), or `viewer error (exit status: N):
…` (`vh-view: not allowed` = version mismatch or viewer not installed; `sudo: a password is
required` = sudoers.d/viewers missing: re-run 09). `QUIET` tabs are not a failure: they
connected and had nothing new to show.

## The phases

**A phase stops with `FAIL …`** — it says what and why; nothing after that step ran, and
the steps that validate before they apply (sshd -t, visudo -cf, rsyslogd -N1,
named-checkconf, caddy validate, nft -c, defcon --replay) put the previous file back.
Fix the cause and run the phase again: every phase is idempotent.

**02/03/04: the change disappeared after two minutes** — no `confirm` from a new SSH
session (04: over the tunnel) within `[firewall].confirm_timeout_s`; the rollback timer
restored the previous state on purpose. Run `apply` again and confirm in time.
