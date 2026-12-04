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
