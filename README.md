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
