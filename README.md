# defcon

Deterministic log monitor for the example.com cluster. Tails `/var/log/remote/<host>/*.log`
on logmon, scores events with regex/JSON rules, and alerts:

| Level | Meaning | Delivery |
|---|---|---|
| 5 | normal (web hits, crawlers, telescope noise, your logins) | hourly summary file only |
| 4 | hostile but routine (probes, honeypot logins, scanners) | hourly summary file only |
| 3 | notable (bursts, multi-vector IPs, sudo failures, lateral blocks) | one Discord summary every 15 min |
| 2 | serious (ssh reaching sshd from outside, honeypot egress, new account, log silence, a watched host silent 15 min) | Discord @you + ntfy p4, repeat 30 min, p5 after 1 h, until ✅ |
| 1 | critical (successful ssh from an untrusted IP) | Discord @everyone + ntfy p5, repeat 5 min until ✅ |

Acknowledge by tapping the ✅ the bot puts under its own message. Acked items stay quiet
for 6 h unless they get worse.

    defcon --replay /var/log/remote/irc/kernel.log   # test rules on old logs, sends nothing
    defcon --dry-run --test 2                        # print alerts instead of sending
    defcon --test 2                                  # real test page, ack it in Discord
    cat /var/lib/defcon/level                        # current DEFCON
