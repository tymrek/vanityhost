# Operating a vanityhost host

Day-to-day operation after [install.md](install.md). Commands are summarised in
[cheatsheet.md](cheatsheet.md); what to do when something fires is in
[runbook.md](runbook.md).

## clusterwatch

clusterwatch is the desktop log viewer for the operator's workstation
(`components/clusterwatch`, Rust/egui). One tab per source, each fed by a read-only
viewer on the host over SSH:

| Tab | Command on the host | Runs |
|---|---|---|
| Web · www | `weblog -w` | streams (200 lines, then live) |
| Telescope · host | `scopelog` | streams |
| Honeypot · honey | `honeylog` | streams |
| defcon · logmon | `defconlog` | streams |
| Attack check | `attackcheck 10` | every 60 s |
| DNS · ns | `dnscheck` | every 300 s |

Tabs light up on new activity (red for problems, cleared once viewed). The status bar
shows WireGuard, the DEFCON level and disk use from logmon's heartbeat. Lines can be
selected (shift-click for ranges, sweep with the mouse) and go to the clipboard and X
PRIMARY; URLs are underlined (right-click opens or copies); each tab follows new lines
until you scroll away (Home/End/PgUp/PgDn/arrows).

**Settings** come from a config file read at startup: `--config FILE`, else
`~/.config/clusterwatch/config.toml`. Every key is in
[config-reference.md](config-reference.md#clusterwatch). Without a config file clusterwatch
exits (it never guesses where to connect). The repository has
`components/clusterwatch/clusterwatch.example.toml`; keep your real values in the
git-ignored `components/clusterwatch/clusterwatch.toml`.

**Install** on the workstation: `tools/install-clusterwatch.sh` builds from
`components/clusterwatch`, puts `clusterwatch.toml` in `~/.config/clusterwatch/config.toml`
if that file doesn't exist yet (never overwriting it), checks the build with
`clusterwatch --check 10` and installs `/usr/local/bin/clusterwatch` (sudo; `.new` then
`mv`).

**Check a config** without opening a window:

    clusterwatch --check 10        # runs every tab once (streams for 10 s)

It prints each line as `<tab>⇥<line>`, then one `SUMMARY` line per tab:
`SUMMARY⇥<tab>⇥<lines>⇥<state>⇥<detail>`, where state is

- `OK` — lines arrived;
- `QUIET` — connected (ssh logged in), nothing to show: a stream with no recent activity,
  or a command that exited cleanly without output. Fine.
- `FAIL` — no connection (ssh exited 255, or hadn't logged in by the end: tunnel down or
  stalled), or the viewer failed (non-zero exit: `vh-view: not allowed`, a sudo error, a
  script error). The detail shows the error.

Exit 0 when no tab FAILed, 1 otherwise. A tab with no lines is given at least 12 s.
`tools/install-clusterwatch.sh` refuses to install only on FAIL.

**Source of truth:** `components/clusterwatch` in this repository (imported with its
history, scrubbed of production values). `~/Rust/clusterwatch` on crash is an older copy.

## The viewer user and vh-view

clusterwatch logs in as the restricted **viewer user** (`[viewers].user`, default
`viewer`), not as the admin. That account:

- logs in with SSH keys only (no password: `*` in shadow), over WireGuard or break-glass
  like any SSH login (sshd `AllowUsers` lists it next to the admin user);
- has no groups and a home (`/home/viewer`, `.ssh`, `authorized_keys`) owned by root: it
  can't change its own keys or leave files behind;
- can only run `/usr/local/bin/vh-view`: every key in its `authorized_keys` carries
  `restrict,command="/usr/local/bin/vh-view"`, so there is no shell, no pty, no port
  forwarding, and the command the client sends is only a request.

`vh-view` accepts exactly:

    weblog [-w] [-n N]    scopelog [-n N]    honeylog [-n N]    defconlog [-n N]
    attackcheck [N]       dnscheck

(N up to 6 digits; only the viewers installed on that host; only letters, digits, spaces
and `-`), and runs it as root through `sudo -n` (sudoers.d/viewers lists the same six).
Anything else is refused with `vh-view: not allowed: …` and logged at `auth.warning`
with tag `vh-view` — see [runbook.md#vh-view-refused](runbook.md#vh-view-refused).

**Adding or removing a key:** edit `[viewers].authorized_keys_file` on the host (one bare
public key per line; no options: the phase adds them and refuses lines that carry their
own), then `sudo phases/09-viewers.sh -c config.toml apply`.

**Who did what:** refusals are in the host journal and forwarded to logmon
(`journalctl -t vh-view`); every viewer run is an `sshd` login of `viewer` in the auth log.

## Health check: 10-selftest --report-only

    sudo phases/10-selftest.sh -c config.toml apply --report-only

Runs the passive self-test (`tests/passive`: firewall, access, containers, the log pipeline,
defcon, services) and **writes nothing**: no state line, no results file. Safe to run on a
production host any time, e.g. after maintenance or before a change. It ends with
`report only: healthy; nothing recorded` (exit 0) or the FAIL lines (exit 1; see
[troubleshooting.md#selftest](troubleshooting.md#selftest)). The checks themselves log a
heartbeat from every host, one refused vh-view request (auth log) and refresh defcon's
heartbeat file, as the timers would. On a host installed before a check's feature existed
(e.g. production before the canary fix set), that check reports FAIL: a difference from
the vanityhost config, not necessarily a fault.
