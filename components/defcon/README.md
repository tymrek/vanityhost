# defcon

Deterministic log monitor for the example.com cluster. Tails `/var/log/remote/<host>/*.log`
on logmon, scores events with regex/JSON rules, and alerts:

| Level | Meaning | Delivery |
|---|---|---|
| 5 | normal (web hits, crawlers, telescope noise, your logins) | hourly summary file only |
| 4 | hostile but routine (probes, honeypot logins, scanners) | hourly summary file only |
| 3 | notable (bursts, multi-vector IPs, sudo failures, lateral blocks from WireGuard sources) | one Discord summary every 15 min |
| 2 | investigate now: ssh reaching sshd from outside, a container-sourced unicast block on the backnet (`internal-blocked`), honeypot or canary egress (HONEY-OUT / CANARY-OUT), a new account, log silence (a watched host silent 15 min) | Discord @you + ntfy p4, repeat 30 min, p5 after 1 h, until ✅ |
| 1 | confirmed compromise — the response is a full rebuild on a clean server: a successful ssh login from an untrusted IP, any hit on the internal canary (host `canary`), a container touching the public honeypot (`honey-internal`) | Discord @everyone + ntfy p5, repeat 5 min until ✅ |

Acknowledge by tapping the ✅ the bot puts under its own message. Acked items stay quiet
for 6 h unless they get worse.

    defcon --replay /var/log/remote/irc/kernel.log   # test rules on old logs, sends nothing
    defcon --dry-run --test 2                        # print alerts instead of sending
    defcon --test 2                                  # real test page, ack it in Discord
    cat /var/lib/defcon/level                        # current DEFCON

## 0.4.1

- No built-in `trusted` list any more (it held a real address): nothing is trusted unless
  `defcon.toml` lists it.
- New keys `internal` (backnet, honeynet, WireGuard ranges) and `containers` (backnet,
  honeynet), both empty by default; the old hard-coded internal ranges are gone.
- The DEFCON doctrine: DEFCON 1 = confirmed compromise (untrusted ssh login; any hit on
  the internal canary, rule `canary-hit`; a container touching the public honeypot, rule
  `honey-internal`); DEFCON 2 = investigate now (container-sourced unicast
  `internal-blocked`, `canary-egress` / `honeypot-egress`, `user-added`, log silence).
  Multicast and broadcast drops never count as a container block.

## 0.4.2

- Every alert names its runbook entry: pages (Discord and ntfy) carry
  `Runbook: docs/runbook.md#<rule>`, and each line of the DEFCON 3 summary ends with it.
  The rule name is the anchor; vanityhost's docs/runbook.md has a section per rule.
- `user-added` is keyed per host and account (it was keyless): a second new account is its
  own incident and pages, instead of being folded into an earlier one still open.

## 0.4.3

- A repeat that pages nobody is still written down. When a DEFCON 1-2 rule and key fire again
  while their incident is open (unacknowledged), or a rule and key fire while suppressed
  (acknowledged, or reported in a DEFCON 3 summary, for `suppress_hours`), defcon writes
  `defcon: counted DEFCON <level> <rule> key <key> (xN, incident open, unacknowledged |
  suppressed until <t:…>): see docs/runbook.md#counted` to its journal. N is the running
  total. Rate-limited per rule and key: the first repeat at once, then at most one line a
  minute carrying the total so far (a flood from one scanner writes one line a minute, not one
  per hit). Suppression, paging, reminders and escalation are unchanged.
- defcon never reads its own lines: a line from program `defcon` matches no rule and doesn't
  count as log traffic (log-silence) or as a sign of life from its host.

## 0.4.4

- Backup rules (vanityhost 11-backup): `vh-backup-export: FAILED <part>: …` is
  **`backup-export-failed`** (DEFCON 2, keyed per host); `vh-backup-export: ok …` is
  `backup-export-ok` (5). With `backup_pull_user` set, every `Disconnected from user <it>`
  from sshd is a completed pull (`backup-pull`, 5); none for `backup_overdue_hours` (default
  36, fractions allowed) is **`backup-overdue`** at DEFCON 3, at twice that DEFCON 2, each
  once until the next pull. `backup_pull_user = ""` (the default): no pull rule.

## 0.4.5

- **Debian 13 (OpenSSH 10) fix:** sessions and authentication are logged by `sshd-session`
  (and `sshd-auth`), only the listener by `sshd`. Before 0.4.5 every sshd rule matched `sshd`
  only, so on Debian 13 **real logins and failures raised nothing**: `ssh-login-untrusted`
  (DEFCON 1), `ssh-fail-untrusted`, `ssh-login`, `ssh-fail-trusted` and `backup-pull`. All
  three names are now the same sshd. A test uses verbatim OpenSSH 10.0p1 lines.
- `User <u> from <ip> not allowed because not listed in AllowUsers` (e.g. root) is an auth
  failure (`ssh-fail-untrusted` / `ssh-fail-trusted`); it matched nothing before.
- Every backup pull logs `defcon: backup pull seen: …` (once a day; DEFCON 5 events print
  nothing otherwise), so a red-team round can prove the rule.

## 0.5.0

- **Persistent tail positions:** `<state_dir>/offsets.json` holds each log's path, inode and
  offset (always the start of a line), written atomically at most once a second. A restart
  resumes there: lines logged while defcon was stopped are scored, lines already handled are
  not scored again. A log rotated while stopped (inode changed): the rest of `<log>.1` from
  the saved offset, then the new file from its start. No offsets file (first start, or
  deleted): every log from its end, as before. `defcon: resuming N log(s)` at the start.
  A stop (SIGTERM/SIGINT) saves the positions before exiting (`defcon: stopping: positions
  saved`), and a DEFCON 1-3 event or a clear saves them at once: a restart never pages twice
  (found in the lab: a restart inside the 1 s save interval re-scored a DEFCON 3 line).
- **Expected accounts:** `[[expected_accounts]]` (host, name, uid_min/uid_max, home, shell)
  and `[[expected_groups]]` (host, name, group), generated by vanityhost's render from its
  config, never hand-kept. Real Debian 13 shadow lines (`useradd`/`adduser`, `usermod`,
  `userdel`/`deluser`): a creation matching an entry in every attribute is
  `user-added-expected` (DEFCON 4), the same within `suppress_hours` DEFCON 3; anything else
  stays `user-added` DEFCON 2 (another host: "expected only on X"; wrong UID, home or shell:
  "attribute mismatch"). `user-modified` (2): an expected account renamed, or its
  shell/home/UID changed to a value its entry doesn't allow, or any account added to a
  `privileged_groups` group (default sudo, root, shadow, adm, incus, incus-admin, lxd,
  docker, disk, wheel) not in `expected_groups`. `user-deleted`: an expected account 2,
  any other 3.
- **Disk alerting** (vanityhost 13-disk, program `vh-disk`): `WARN`/`CRIT` lines are
  `disk-space`, `disk-inodes`, `disk-projected`, `disk-steady-state`, `disk-container`
  (CRIT 2, WARN 3, keyed by mountpoint or role). **A disk incident clears itself:** a `CLEAR`
  closes only its own rule and key (incident, suppression, DEFCON 3 batch), posts
  "🟢 recovered" without a ping, and **recomputes** the level from what is still open (never
  sets it to 5: an open security incident keeps its level). Forgery guard: a CLEAR counts
  only from `host_name` (the host's source-IP-named log source, never a container), for a
  disk rule, with a `MEAS` of the same `run=` and target in the last 60 s; anything else
  logs `defcon: ignored forged CLEAR from <host>: <why>` and changes nothing.
  `disk-check-overdue`: no `vh-disk` line from `host_name` for `disk_overdue_minutes`
  (DEFCON 3), three times that (2); 0 (the default) turns it off.
- `--replay` prints accepted clears as `CLEAR <rule> <key>`.
- New keys: `expected_accounts`, `expected_groups`, `privileged_groups`, `host_name`,
  `disk_overdue_minutes`; all default to off/empty, so a 0.4 config loads unchanged.

## 0.6.0

Security review 2026-12 (vanityhost docs/security-review.md, -results.md), every rule tested
with real events in the lab:

- **Groups, passwords, su, sudo** (SR-06): `gpasswd`/`groupadd`/`groupmod`/`groupdel` are
  **`group-modified`** (DEFCON 2 for a privileged group not in `expected_groups`, GID 0, or a
  rename to or from a privileged name; else 4); `passwd`/`chpasswd`/`usermod -p` are
  **`password-changed`** (2 for root or an expected account, else 3); `su` sessions are
  **`su-session`** (2 to root, else 3; a failed su 3); sudo by a non-sudoer is
  **`sudo-denied`** (2); a sudo that ran and isn't in the new `[[expected_sudo]]` list
  (`host`, `user`, `commands`; empty = any) is **`sudo-unexpected`** (2). root's own sudo is
  never scored.
- **usermod of any account** (SR-07): a login shell, a home under `/root` or UID 0 is
  `user-modified` 2; other changes to a non-expected account 4.
- **vh-view** (SR-01): **`vh-view-refused`**: 4 for a plain mismatch from a trusted address,
  2 for probing (empty request, refused characters, a shell tool) or an untrusted source.
- **HONEY-IN** (SR-14): the honeypot sending the host anything is **`honeypot-to-host`** (2).
- **FWD-DROP** with an IPv6 link-local source is a container (SR-18): `internal-blocked` 2.
- **The rename guard** (SR-15): a program no rule handles and `ignore_programs` doesn't list
  is **`unknown-log-program`** (3, keyed `host:program`). `--programs` prints the handled
  list and the ignore list (vanityhost's self-test compares them with what logs).

## 0.5.1

- **Container updates** (vanityhost 12-updates, program `vh-updates`, accepted only from
  `host_name`; a container's forged line is ignored): `BEHIND` is
  **`container-updates-behind`** (DEFCON 3 at its `threshold_days`, 2 at `escalate_days`;
  keyed by role); `FAILED` is **`container-update-failed`** (DEFCON 2 for `stage=verify`, a
  service down after its upgrade; else 3); `REBOOT-PENDING` is **`host-reboot-pending`** (3);
  `APPLIED`/`OK`/`SKIPPED` are `container-updates-ok` (5). `updates-check-overdue`: no
  `vh-updates` line from `host_name` for `updates_overdue_hours` (DEFCON 3), twice that (2);
  0 (the default) turns it off.

## 0.7.0, 0.7.1

File integrity and SR-08 (auditd records, change windows, AIDE, systemd/Incus/WireGuard/
segfault/clock rules, backup-pull exit status), then the 2026-12-09 verification fixes:
vanityhost `docs/security-review.md` §7 and `docs/security-fix-verification.md`.

## 0.8.0

The vanityhost role framework (`docs/design/role-template.md`, `role-framework-changes.md`):

- **`pin-stale`** (DEFCON 3, keyed `role/pin`): vh-ct-update's `PIN-STALE role=R pin=P
  version=V pinned=DATE age_days=N threshold_days=T` with `N >= T > 0`; **`pin-ok`** (5)
  records `PIN-OK`. Like every `vh-updates` line, only from `host_name`.
- **`bot-egress`** (DEFCON 2, keyed by source address): a kernel `BOT-OUT:` line, a role
  container's packet its egress rules dropped (a private or internal destination, or anything
  outside its allow list): a bypassed URL fetcher or a compromised container.
- **Kernel lines only from the host.** Every firewall line (`FWD-DROP`, `BOT-OUT`,
  `CANARY-OUT`, `HONEY-OUT`, `TELESCOPE`, ...) is accepted only from `host_name`; a
  container that logs as `kernel` (`logger -t kernel …`) could otherwise raise them with any
  `SRC` it writes. Logged as `defcon: ignored forged kernel line from <host>: …` and dropped.
  With `host_name` unset (a pre-0.5 config) kernel lines are taken from any source, as before.

## 0.8.1

**Trusted program names bound to their senders** (the class of 0.8.0's kernel fix). logmon
names every line by its sender's address; a rule that trusted the program name alone could
be raised by any container logging under that name (`logger -t named …`). Now:

| program | accepted only from |
|---|---|
| `kernel`, `vh-view`, `vh-disk`, `vh-updates`, `dnscheck`, `vh-backup-export`, `audispd`, `vh-phase`, `vh-aide`, `vh-incus`, `vh-wg`, `vh-backup-pull`, `vh-fix` | `host_name` |
| `opencanary` | honey, canary |
| `named` | ns |
| `caddy-access` | www |
| `znc` | znc |

`[program_sources]` (program → sender names, `"@host"` = `host_name`, `[]` = nobody: the
role is off) overrides the defaults above; vanityhost renders it from the config's container
names. A line under a bound name from any other sender raises none of that program's rules:
it is `unknown-log-program` (DEFCON 3, "a forged line?"), and `ignore_programs` doesn't hide it.
Programs whose sender is the subject of its own line (`sshd*`, `sudo`, `su`, `passwd`,
`chpasswd`, the group and account tools, `chsh`, `systemd`, `heartbeat`) stay unbound: a line
from www raises its event about www. With `host_name` unset the host programs are not bound
(pre-0.5 configs), as in 0.8.0.
`defcon --programs` also prints `bound PROGRAM SENDER…` (`-`: nobody); vanityhost's 50-defcon
self-test FAILs on a log file of a bound program from any other sender.

## 0.8.2

- **`log-forgery`** (DEFCON 2, keyed `sender:program`): a trusted program name from a sender
  it isn't bound to (0.8.1 made these `unknown-log-program`, DEFCON 3: a forged line is an
  attack, not a renamed daemon), and every line logmon quarantined from the honeypot
  (`honey-untrusted`: `[claimed-program] message`; before, vanityhost ignored it).
  `honey-untrusted` itself is bound to honey.
- **`canary_name`** (default `"canary"`): the internal canary's source name. 0.8.1 and earlier
  compared with the literal "canary", so a renamed canary (vanityhost's tools/new-config)
  scored its hits as honeypot touches (DEFCON 4) instead of canary-hit (DEFCON 1).
