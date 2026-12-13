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

## tools/new-config and neutral configs

**`… exists: a config is randomised once`** — by design: regenerating would change the host's
names, ranges, ports and decoys under a running install. Move the file away only for a host
that doesn't exist yet.

**`no free /24 in 10.0.0.0/8`** — `[admin].routed_networks` covers nearly all of 10/8; list
only what you really route.

**`… need N` (too few public addresses)** — www, ns, the honeypot and the WireGuard endpoint
each need a free address of `[uplink].block` besides the gateway and the host's own.

**check: `config.neutral … gives itself away` / `still the shipped default`** — a value of a
generated config was edited by hand to a role name, a giveaway word or an example default.
Put back a neutral value (any name without honey/canary/logmon/vanityhost).

**render: `neutral config: <role>:<path> … still says '<word>'`** — a template (or a value it
uses) puts a giveaway word into a container file. Fix the template or the value; comments are
already stripped.

**check: `config.routed`** — a drawn range overlaps a network you added to
`[admin].routed_networks` after generating. Generate the config anew only if the host isn't
installed yet; otherwise remove the overlap on your side.

## install.sh

**`the config has FAIL rows: nothing was run`** — `lib/config.py check` found a problem (the
FAIL rows name the key); nothing on the host was touched. Fix the config, run it again.

**`the config doesn't render`** — a template needs a key that's missing or malformed (the
message names it).

**`preflight reported a FAIL`** — only on a fresh host; the preflight table says what. Use
`--no-preflight` only if you know the FAIL doesn't matter.

**Exit 3, `… is applied but NOT confirmed`** — expected: keep that session open and run the same
command from a new SSH session within the timeout (04: over the tunnel). See
[install.md](install.md#run-installsh).

**`the SSH session that applied it is gone … NOT confirming`** — you closed the session that ran
the apply (or it dropped) before confirming. install.sh won't confirm without your way back
open; the rollback timer restores the previous state. Run install.sh again and keep the first
session open while you confirm from a second one.

**`confirm refused or failed`** — the phase's own check refused: not a new session, or (04) the
session didn't come over the tunnel. Nothing is confirmed; the timer still runs.

## The phases

**A phase stops with `FAIL …`** — it says what and why; nothing after that step ran, and
the steps that validate before they apply (sshd -t, visudo -cf, rsyslogd -N1,
named-checkconf, caddy validate, nft -c, defcon --replay) put the previous file back.
Fix the cause and run the phase again: every phase is idempotent.

**02/03/04: the change disappeared after two minutes** — no `confirm` from a new SSH
session (04: over the tunnel) within `[firewall].confirm_timeout_s`; the rollback timer
restored the previous state on purpose. Run `apply` again and confirm in time.

## digest pull

**`/usr/bin/rrsync: not found`** from `vh-digest` or `rsync --list-only`: rrsync is a Python
script, and Debian's rsync only suggests python3. 08-defcon installs python3 with rsync and
checks `rrsync -h` runs (since 2026-12-03); on an older install re-run
`sudo phases/08-defcon.sh -c config.toml apply`.

## selftest

**A FAIL about the test itself** — `<test>: no check ran`, `printed no result (exit N)`,
`the test stopped early (exit N) after K check(s)`, `ended without done_`, or
`<what>: K check(s) ran, expected N`: the test couldn't do its job (a command it relies on
failed, a list it loops over was empty), so it can't vouch for anything. That is never a
pass. Look at the lines before it, or run
`sudo phases/10-selftest.sh -c config.toml apply --report-only` and read the whole output.
`couldn't check` / `the scan didn't run` / `doesn't answer a command`: the container or the
VM didn't answer; `incus list` first.

10-selftest prints one line per check; a `FAIL` names the area (the test file in
`tests/passive` or `tests/active`) and what was wrong. The usual causes:

- **10-firewall** — a table missing or a rule gone: someone ran `nft flush ruleset` or
  edited the tables by hand. Re-run 03 (apply + confirm).
- **20-access** — sshd settings changed by another file in `sshd_config.d`, a peer count
  different from the config, or the viewer user changed: re-run 01, 04 or 09.
- **30-containers** — a container stopped (`incus start <c>`), or a bridge setting changed:
  re-run 05/07.
- **40-logging** — `no fresh heartbeat from <host>`: that host's rsyslog or forwarding is
  broken ([runbook.md#host-silence](runbook.md#host-silence)); `srchost.json lacks <host>`:
  re-run 06.
- **50-defcon** — `defcon binary isn't the pinned one`: someone replaced it, or the pin moved
  (`tools/build-defcon.sh`) without re-running 08; `rejects its configuration`: see
  `journalctl -u defcon` in logmon.
- **60-services** — a service down: its container's journal (`incus exec <c> -- journalctl -u
  <unit>`).
- **redteam** refuses to start — defcon isn't in `--dry-run` (the alerts would be real); set
  `VH_SELFTEST_PAGES_OK=1` only if you mean it. A case that says "didn't raise <rule>" right
  after another run: the incident from the previous run is still open (not acknowledged), so
  the new event was folded into it — acknowledge it, or in the lab restore the snapshot.

## The digest

See [digest.md](digest.md) for how it works; `journalctl --user -u vh-digest-NAME` has the
messages of the timer runs.

- **`rsync failed (255): … Permission denied (publickey)`** — the key in `ssh_key` isn't in
  `[defcon].pull_authorized_keys_file` on the host, or 08 hasn't run since you added it
  (`sudo ./install.sh -c config.toml --only 08`). `incus exec <logmon> -- cat
  /etc/ssh/authorized_keys/spool` shows what logmon has.
- **`rsync failed (255): … Host key verification failed`** — logmon's host key isn't in your
  known_hosts (step 4 in digest.md), or it changed: the logmon container was rebuilt (its new
  key is expected then) — or something else answers at that address. Check before you accept.
- **`rsync failed (255): … Connection timed out`** — the tunnel is down
  (`wg show`), or `[wireguard.forward].logmon_ssh` is false, or the peer's `forward` list
  doesn't include logmon_ssh.
- **`no summary file`, exit 1** — nothing for that day in the spool: defcon wasn't running,
  or the day isn't over in UTC yet (the default is yesterday). `ls ~/vh-digest/spool`.
- **`(The anthropic summary failed: HTTP 401.)`** in the digest — the key in `api_key_file` is
  wrong or revoked. HTTP 404 from openai-compatible: `endpoint` must end in `/v1`. `Ollama not
  reachable`: the server is down; `wait_hours` makes it wait. The digest still went out with
  the template prose.
- **`unknown key(s) …`, exit 2** — a typo in the config; the message names the key.
- **08 says `no pull access`** — `[defcon].pull_authorized_keys_file` is empty: on purpose
  if you don't run the digest.

## OpenCanary (honey, canary)

- **07 says `<container>: not listening on … after 30 s`** and `journalctl -u opencanary` in
  that container shows `<svc>.port: More than one service uses this port` — two modules in
  `opencanary.conf` share a port. The renderer prevents this since 2026-12-03 (a disabled
  module is moved off a port in use); if you see it, the file was edited by hand or rendered
  by an older checkout: re-run 07 from a current checkout.
- **70-fingerprint: `<decoy> gives itself away: /root/.cache/pip/…`** — pip's download cache
  holds OpenCanary's package description. 07 removes it since 2026-12-03; re-run 07.

---

## Quick reference: symptoms learned since 2026-12-03

| Symptom | Check | Fix |
|---|---|---|
| Canary HTTP page returns `500` (`FileNotFoundError` in `_get_redirect_file_content`) | `incus exec canary -- journalctl -u opencanary -n 20` and `grep skin /etc/opencanaryd/opencanary.conf` inside `canary` | OpenCanary 0.9.10's `basicLogin` skin ships without `redirect.html`. Set `skin = "nasLogin"` under `[canary.services.http]` (and `[honey.services.http]` if affected) and re-run `07-roles` (or restart `opencanary`). |
| `defconlog` hangs when piped (e.g. `defconlog \| tail` or `grep`) | `head -n 8 /usr/local/bin/defconlog` | `defconlog` invokes `journalctl -f` (live follow) by default. Use `defconlog -N` (`--no-follow`, when available) or read directly without follow: `incus exec logmon -- journalctl -u defcon -n 50 --no-pager`. Note also that defcon's journal records level changes and `counted` repeats, not routine DEFCON 5 events — grep `/var/log/remote/<host>/<prog>.log` for DEFCON 5 lines. |
| Fix-set `--confirm` says no rollback timer is pending | Check whether you ran `--confirm` on the right machine (the host, not the workstation) and whether the live file hash already matches the new file vs the pre-fix backup (`sha256sum <target>`) | If `--confirm` ran before the apply step, run the apply step first on the host. If the rollback timer already expired, inspect `journalctl -t vh-fix` ([runbook.md#fix-rollback](runbook.md#fix-rollback)), verify the file reverted cleanly, fix the cause, and re-run apply + confirm. |
| `rsync` / copy of a repo or fix-set folder fails with permission error on `__pycache__` | `find <dir> -name '__pycache__' -ls` | Running Python tools under `sudo` creates root-owned `__pycache__/` directories. Remove them (`sudo rm -rf`), run scripts with `python3 -I -B` (or `PYTHONDONTWRITEBYTECODE=1`), and pass `--exclude '__pycache__/'` to `rsync`. |
| `make-hashes.py --check` reports `differs` after a new snapshot | `diff` the new snapshot's file against the previous snapshot to see what changed live on the host | A fix set's hash check refuses on purpose when live files changed after the set was generated. Confirm the live change is expected (e.g. an earlier part or live fix), update the baseline to the new snapshot, and regenerate the hash file — never bypass the check blindly. |
| `incus snapshot` (or container stop/restore) fails with `busy` / `Only running operations` | `incus operation list` and `incus info <container>` | Another Incus operation (scheduled midnight snapshot, backup, or just-restored boot) holds the container lock. Wait for `incus operation list` to clear and retry. |
| A role fails `python3 -I lib/roles.py check <role>` | Read the line format `FAIL <role>: <dotted.path>: <reason>` | `lib/roles.py` fails closed on unknown keys, missing required fields, bad types, missing doc anchors, or cross-field policy violations (e.g. secrets not `0600` to the service account without a `reason`, missing `pinned_date`, or `[[containers]]` fields placed at top level). Match the exact schema in [role-developer-guide.md](role-developer-guide.md). |
| Egress refused for a role (`lib/roles.py check` or live `BOT-OUT:` / `FWD-DROP:`) | Check `network.egress` in `roles/<role>/manifest.toml` and `journalctl -k -g 'BOT-OUT\|FWD-DROP' -n 20` | Manifest roles default to `egress.mode = "none"`. For specific destinations use `mode = "restricted"` with `[[network.egress.allow]]`; for arbitrary public destinations use `mode = "internet"` with a written `reason` (private ranges remain blocked, `deny_private = true`, and private bridges never NAT). Live drops page [runbook.md#bot-egress](runbook.md#bot-egress) or [runbook.md#internal-blocked](runbook.md#internal-blocked). |
| `unknown-log-program` alert (DEFCON 3) after enabling a new service or role | `incus exec logmon -- defcon --programs` and `grep <prog> /var/log/remote/*/*.log` | `defcon` (`0.8.6`; source bindings introduced in `0.8.1`, per-container manifest bindings in `0.8.3`) binds trusted program names (`[program_sources]`) to their declared sender containers and flags any unhandled program or wrong sender ([runbook.md#unknown-log-program](runbook.md#unknown-log-program)). Declare the program in `[[logging.programs]]` (handled + defcon rule, or `ignored` with a reason) and verify `[program_sources]` matches the container's real source name on `logmon`. |
