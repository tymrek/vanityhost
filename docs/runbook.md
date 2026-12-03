# Runbook

What to do when an alert, page or lockdown event fires. Every alert names its entry here
(`see docs/runbook.md#<event>`): an event without an entry is a documentation bug (CLAUDE.md:
docs are part of done).

The DEFCON doctrine (defcon 0.4.1): **DEFCON 1 = confirmed compromise; the response is a full
rebuild on a clean server**, not a cleanup in place (the DEFCON 1 runbook is planned, see
docs/ROADMAP.md). **DEFCON 2 = investigate now.**

---

## vh-view-refused

**Event:** `vh-view: refused for <user> from <address>: <request> (see docs/runbook.md#vh-view-refused)`
in the host's auth log (`journalctl -t vh-view`, auth.warning), forwarded to logmon. The
viewer user (09-viewers) asked for something other than one of the six viewers with their
own arguments.

**Severity:** none by itself (no page). It means one of:

1. **A client mismatch** (most common): a clusterwatch version that sends a command or flag
   this host's vh-view doesn't know, or a typo in a manual `ssh viewer@… <command>`.
2. **A viewer that isn't installed here**: e.g. `honeylog` on a host without the honey role.
3. **Someone with a viewer key probing the account**: shell syntax (`;`, `|`, `$`, paths),
   `id`, `bash`, an empty command (an interactive login attempt).

**Do:**

1. `sudo journalctl -t vh-view --since -1h` — what was asked, from which address.
2. If it's from your own workstation and a plain viewer request: update clusterwatch or the
   host (both sides from the same repository version) and move on.
3. If the address isn't yours, or the requests look like probing: the viewer key is
   compromised. Remove it from `[viewers].authorized_keys_file`, run
   `sudo phases/09-viewers.sh -c config.toml apply`, rotate the key on the workstation, and
   check the auth log for successful `viewer` logins from that address
   (`sudo journalctl -u ssh -g 'Accepted .* for viewer'`). A key that was used from an
   unknown address is an incident: treat the workstation it came from as suspect.

The account can't do more than this: no shell, no pty, no forwarding, root-owned files, and
sudo only for the six read-only viewers ([sysop.md](sysop.md#the-viewer-user-and-vh-view)).

---

## To write (existing alerts without an entry yet)

These events exist and don't name a runbook entry yet; each gets one, and its alert text
gets the anchor, the next time its phase or component changes: defcon's rules
(`canary-hit`, `honey-internal`, `ssh-login-untrusted`, `internal-blocked`, `canary-egress`,
`honeypot-egress`, `user-added`, `host-silence`, `log-silence`, `ssh-fail-untrusted`,
`dns-*`, the DEFCON 3/4 batch rules), the rollback-timer events of 02/03/04
(`vanityhost-uplink`, `vanityhost-firewall`, `vanityhost-wireguard`), and the dead-man switch on
crash.
