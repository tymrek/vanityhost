#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Golden test: render a config and diff it against an as-built snapshot.

usage: python3 -I tools/golden-diff.py [--serial YYYYMMDDNN] [-q] CONFIG SNAPDIR [OUTDIR]
  --serial N   zone serial to render (default: read from the snapshot's ns/db.* SOA)
  CONFIG   normally private.toml (the production values)
  SNAPDIR  ~/cluster_docs/configs/<date>/configs (clustersnap / collect-remote.sh layout)
  OUTDIR   render target, replaced on every run (default: build/golden; git-ignored)
  -q       summary only, no diff text

The snapshot stores files by basename under <target>[/bin|/logging|/viewers]/, where
target is host or a container name. Each snapshot file is compared with the rendered file
of the same target and basename. STATE.txt and MISSING.txt are not config files.

Differences listed in ACCEPTED below are reported as accepted, not as failures. Each
entry matches one changed hunk exactly (the snapshot's lines and the rendered lines).
Entries must not contain real values: this file is tracked.

Both the rendered files and the diff contain real values: never paste them into tracked files.
Secret values (honeycreds, passwords, password hashes, keys, tokens, webhooks) are masked in
all output (mask(); tools/test-golden-diff-mask.py).
Exit: 0 identical or accepted only · 1 other differences · 2 usage or render error.
"""
import difflib
import glob
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# Secret masking: every diff line printed goes through mask(). The snapshot holds real
# secrets (OpenCanary honeycreds, ZNC hashes, WireGuard keys, alert tokens and webhooks);
# none may reach the terminal. Over-masking is fine; leaking is not.
# ---------------------------------------------------------------------------
MASK = "<masked>"
_SECRET_WORD = (r"(?:password|passwd|pass|secret|token|webhook|api[_-]?key|private[_-]?key|"
                r"preshared[_-]?key|public[_-]?key|privatekey|presharedkey|publickey|hash|salt|"
                r"username|honeycreds|discord_[a-z_]+|ntfy_url|credential[s]?)")
_JSON_KV = re.compile(r'("[^"]*' + _SECRET_WORD + r'[^"]*"\s*:\s*)("(?:[^"\\]|\\.)*"|[^,}\[\]\s]+)', re.I)
_JSON_LIST = re.compile(r'("[^"]*' + _SECRET_WORD + r'[^"]*"\s*:\s*)\[.*\]', re.I)
_ASSIGN = re.compile(r'^(\s*[\w.\-]*' + _SECRET_WORD + r'[\w.\-]*\s*[=:]\s*)(\S.*?)(\s+#.*)?$', re.I)
_TOKENS = [
    re.compile(r"\$(?:pbkdf2[-\w]*|2[abxy]|argon2\w*|[156]|y|scrypt)\$[^\s\"',]+"),     # password hashes
    re.compile(r"https?://(?:[\w.-]*discord(?:app)?\.com/api/webhooks|ntfy\.[\w.-]+)/\S+"),  # webhooks, ntfy topics
    re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"),               # WireGuard keys
]


def mask(line):
    """A diff line with every secret-looking value replaced by <masked>."""
    line = _JSON_LIST.sub(lambda m: m.group(1) + "[ " + MASK + " ]", line)
    line = _JSON_KV.sub(lambda m: m.group(1) + ('"' + MASK + '"' if m.group(2).startswith('"') else MASK), line)
    m = _ASSIGN.match(line)
    if m and MASK not in m.group(2):
        line = m.group(1) + MASK + (m.group(3) or "")
    for t in _TOKENS:
        line = t.sub(MASK, line)
    return line
SKIP = {"STATE.txt", "MISSING.txt"}

# Accepted differences: (snapshot file, snapshot lines, rendered lines, reason).
ACCEPTED = [
    ("host/nftables.conf",
     ["  # Hurricane Electric's transfer server (from the BIND logs)"],
     ["  # DNS secondaries: [dns] transfer_from + notify_to (Hurricane Electric by default)"],
     "comment reworded: the set holds the NOTIFY target too (decision 3)"),
    # Caddy: the security headers in a snippet, imported by the site and by handle_errors,
    # so Caddy's own error responses carry them too (2026-12-01; production fix set, planned)
    ("www/Caddyfile",
     [],
     ["}", "",
      "# The security headers, for normal responses and for Caddy's own error responses (a 404",
      "# would otherwise go out without them, and with a Server header).",
      "(security_headers) {", "\theader {",
      '\t\tStrict-Transport-Security "max-age=31536000"',
      '\t\tX-Content-Type-Options "nosniff"',
      '\t\tReferrer-Policy "strict-origin-when-cross-origin"',
      "\t\t-Server", "\t}"],
     "security headers moved into the (security_headers) snippet"),
    ("www/Caddyfile",
     ["\theader {",
      '\t\tStrict-Transport-Security "max-age=31536000"',
      '\t\tX-Content-Type-Options "nosniff"',
      '\t\tReferrer-Policy "strict-origin-when-cross-origin"',
      "\t\t-Server", "\t}"],
     ["\timport security_headers"],
     "the site imports the snippet"),
    ("www/Caddyfile",
     [],
     ["\thandle_errors {", "\t\timport security_headers", "\t}"],
     "handle_errors imports the snippet: 404s carry HSTS and no Server header"),
    # the restricted viewer user (09-viewers; not on production yet)
    ("host/10-hardening.conf", ["AllowUsers @@{admin_user}"], ["AllowUsers @@{admin_user} @@{viewer_user}"],
     "sshd admits the restricted viewer user (09-viewers)"),
    ("host/viewers/viewers", [],
     ["# the restricted viewer user: its only command is /usr/local/bin/vh-view (forced in",
      "# authorized_keys), which validates the request and runs one of these (09-viewers)",
      "@@{viewer_user} ALL=(root) NOPASSWD: /usr/local/bin/weblog, /usr/local/bin/scopelog, "
      "/usr/local/bin/honeylog, /usr/local/bin/attackcheck, /usr/local/bin/defconlog, /usr/local/bin/dnscheck"],
     "sudoers: the viewer user may run exactly the viewers (09-viewers)"),
    ("host/nftables-isolate.nft",
     [],
     ["    ether type ip ip daddr 10.10.10.230 accept   # any backnet source may reach the canary",
      "    meta pkttype { broadcast, multicast } drop   # link noise (IGMP, MLD, RS, DHCP): not an attack, not logged"],
     "the internal canary reachable from the backnet; broadcast/multicast dropped unlogged "
     "before the FWD-DROP log (2026-12-01; production fix set, planned)"),
    # the internal canary (2026-12-01; production fix set, planned)
    ("host/nftables.conf", [], ["define CANARY = 10.10.10.230"], "the canary's address"),
    ("host/nftables.conf", [],
     ["    ip saddr $CANARY udp dport 67 accept                     # the canary's DHCP renewals",
      '    ip saddr $CANARY limit rate 5/second log prefix "CANARY-OUT: " level info',
      "    ip saddr $CANARY drop"],
     "input: the canary may only renew DHCP; anything else is CANARY-OUT"),
    ("host/nftables.conf", [],
     ["    ip saddr $CANARY tcp flags & (syn|ack) != syn drop    # canary stale TCP replies: no page",
      '    ip saddr $CANARY limit rate 5/second log prefix "CANARY-OUT: " level info',
      "    ip saddr $CANARY drop"],
     "forward: canary egress is CANARY-OUT"),
    ("host/nftables.conf", [],
     ['    iifname "wg0" ip daddr $CANARY accept     # any WireGuard source may reach the canary'],
     "WireGuard -> canary"),
    ("logmon/srchost.json", [], ['    { "index": "10.10.10.230", "value": "canary" },'], "srchost: the canary"),
] + [
    (rel,
     ["# /etc/systemd/system/heartbeat.service — installed on irc and in www, ns, znc, honey."],
     ["# /etc/systemd/system/heartbeat.service — installed on irc and in www, ns, canary, znc, honey."],
     "heartbeat comment lists the canary")
    for rel in ("host/logging/heartbeat.service", "www/logging/heartbeat.service", "ns/logging/heartbeat.service",
                "znc/logging/heartbeat.service", "honey/logging/heartbeat.service")
] + [
    (rel,
     ['input(type="imtcp" address="10.10.10.224" port="514" ruleset="remote")'],
     ["# No address=: bound on every address in the container (eth0 and lo only), so the listener",
      "# can't be lost to a boot race with eth0 (rsyslog.service.d/vanityhost.conf orders it too).",
      'input(type="imtcp" port="514" ruleset="remote")'],
     "listener without address= (2026-12-01); production fix set "
     "~/cluster_docs/fixes/2026-12-01-logmon-listener makes it identical")
    for rel in ("logmon/10-receive.conf", "logmon/logging/10-receive.conf")  # the snapshot has both
]


# Accepted rendered-only files: the snapshot doesn't have them (new in the installer, or
# collect-remote.sh never copied them). Reported as accepted, not as a failure.
# Paths are <target>/<install path>.
RENDER_ONLY = {
    "host/etc/apt/apt.conf.d/20auto-upgrades": "new in 01-base: unattended-upgrades (ROADMAP 1b)",
    "host/etc/modules-load.d/vanityhost.conf": "new in 03-firewall: bridge conntrack for the isolate table",
    "host/etc/systemd/system/nftables.service.d/vanityhost.conf":
        "new in 03-firewall: no `flush ruleset` when nftables.service stops",
    "host/etc/systemd/system/wg-quick@wg0.service.d/vanityhost.conf":
        "new in 04-wireguard: no reload (wg syncconf + wg-quick strip drops the PostUp key)",
    "logmon/etc/systemd/system/rsyslog.service.d/vanityhost.conf":
        "new in 06-logmon: rsyslog after network-online (else no listener after a reboot)",
    "host/usr/local/bin/vh-view": "new in 09-viewers: the viewer user's forced command",
    **{f"canary{p}": "the internal canary (production fix set, planned)" for p in (
        "/etc/opencanaryd/opencanary.conf", "/etc/systemd/system/opencanary.service",
        "/etc/rsyslog.d/40-opencanary.conf", "/etc/rsyslog.d/30-samba-audit.conf", "/etc/samba/smb.conf",
        "/etc/rsyslog.d/50-forward.conf", "/etc/systemd/system/heartbeat.service",
        "/etc/systemd/system/heartbeat.timer", "/etc/systemd/journald.conf.d/size.conf",
        "/etc/logrotate.d/rsyslog", "/etc/systemd/system/logrotate.timer.d/hourly.conf")},
    **{f"{c}/etc/systemd/resolved.conf.d/50-local.conf":
       "new in every container's baseline: LLMNR=no, MulticastDNS=no (FWD-DROP DPT=5355 noise)"
       for c in ("www", "ns", "logmon", "canary", "znc", "honey")},
    **{f"host{p}": "new in 14-integrity: auditd watches, AIDE, SR-08 event sources (defcon 0.7.0; no production fix set yet)" for p in (
        "/etc/aide/vh-aide.conf", "/etc/apt/apt.conf.d/50vh-phase", "/etc/audit/plugins.d/syslog.conf",
        "/etc/audit/rules.d/50-vanityhost.rules", "/etc/rsyslog.d/40-audit.conf",
        "/etc/systemd/system/vh-aide.service", "/etc/systemd/system/vh-aide.timer",
        "/etc/systemd/system/vh-incus-events.service", "/etc/systemd/system/vh-wgcheck.service",
        "/etc/systemd/system/vh-wgcheck.timer", "/etc/vanityhost/aide.json", "/etc/vanityhost/wgcheck.json",
        "/usr/local/sbin/vh-aide", "/usr/local/sbin/vh-incus-events", "/usr/local/sbin/vh-wgcheck")},
    "logmon/etc/rsyslog.d/20-local.conf":
        "new in 06-logmon: logmon's own events reach defcon (SR-02); production fix set ~/cluster_docs/fixes/2026-12-04-security part 1",
    **{f"host{p}": "new in 13-disk: the disk check (defcon 0.5.0; production fix-set plan step 4)" for p in (
        "/usr/local/sbin/vh-diskcheck", "/etc/vanityhost/disk.json",
        "/etc/systemd/system/vh-diskcheck.service", "/etc/systemd/system/vh-diskcheck.timer")},
    **{f"host{p}": "new in 12-updates: the host-driven container updates (defcon 0.5.1)" for p in (
        "/usr/local/sbin/vh-ct-update", "/etc/vanityhost/ct-update.json",
        "/etc/systemd/system/vh-ct-update.service", "/etc/systemd/system/vh-ct-update.timer")},
    **{f"{c}{p}": "new in 12-updates: Debian-security only, never a reboot; needrestart"
       for c in ("www", "ns", "logmon", "znc")
       for p in ("/etc/apt/apt.conf.d/52security-only", "/etc/needrestart/conf.d/50-auto.conf")},
}


# Accepted differences in Incus state (STATE.txt), not in config files. golden-diff
# doesn't compare STATE.txt yet; this records the decisions for when 07-roles creates the
# containers and the state comparison is added. Printed with every run.
STATE_ACCEPTED = {
    "snapshots.schedule / snapshots.expiry on the default profile":
        "05-incus sets them (and boot.autostart) on the default profile; production has "
        "them in each container's own config. Same effective schedule; a container's "
        "`incus config show` won't list them, `--expanded` does",
}


def snapshot_serial(snapdir):
    for zf in sorted(glob.glob(os.path.join(snapdir, "ns", "db.*"))):
        m = re.search(r"^\s*(\d{10})\s*;\s*serial", open(zf, encoding="utf-8").read(), re.M)
        if m:
            return m.group(1)
    return None


# Accepted lines may name config values as @@{admin_user} / @@{viewer_user}: this file is
# tracked, so real values never appear in it; they are filled in from CONFIG at run time.
PLACEHOLDERS = {}


def fill_placeholders(lines):
    out = []
    for line in lines:
        for k, v in PLACEHOLDERS.items():
            line = line.replace("@@{" + k + "}", v)
        out.append(line)
    return out


def hunks(rel, a, b):
    """Changed hunks of a vs b as (accepted_reason_or_None, i1, i2, j1, j2)."""
    al, bl = a.splitlines(), b.splitlines()
    out = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, al, bl, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        why = next((w for f, old, new, w in ACCEPTED
                    if f == rel and al[i1:i2] == fill_placeholders(old) and bl[j1:j2] == fill_placeholders(new)), None)
        out.append((why, i1, i2, j1, j2))
    return out, al, bl


def main(argv):
    args, quiet, serial = argv[1:], False, []
    while args and args[0].startswith("-"):
        if args[0] == "-q":
            quiet, args = True, args[1:]
        elif args[0] == "--serial" and len(args) > 1:
            serial, args = ["--serial", args[1]], args[2:]
        else:
            sys.exit(__doc__)
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    cfg, snapdir = args[0], args[1]
    import tomllib
    with open(cfg, "rb") as f:
        c = tomllib.load(f)
    import ipaddress
    wgnet = ""
    if c.get("wireguard", {}).get("address"):
        wgnet = str(ipaddress.ip_interface(c["wireguard"]["address"]).network)
    vu = c.get("viewers", {}).get("user", "") or ""
    if vu and c.get("host", {}).get("sshd", {}).get("service_users_wireguard_only", True) and wgnet:
        vu += "@" + wgnet                    # SR-21: the render admits it from WireGuard only
    PLACEHOLDERS.update(admin_user=c.get("host", {}).get("admin_user", ""), viewer_user=vu)
    out = args[2] if len(args) == 3 else os.path.join(ROOT, "build", "golden")
    if not serial:
        sn = snapshot_serial(snapdir)
        if sn:
            serial = ["--serial", sn]
            print(f"golden-diff: zone serial {sn} (from the snapshot)")
    if os.path.exists(out):
        shutil.rmtree(out)
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "lib", "render.py"), *serial, cfg, out])
    if r.returncode:
        sys.exit(2)

    rendered = {}  # (target, basename) -> [paths]
    for target in os.listdir(out):
        tdir = os.path.join(out, target)
        if not os.path.isdir(tdir):
            continue
        for d, _, fs in os.walk(tdir):
            for f in fs:
                rendered.setdefault((target, f), []).append(os.path.join(d, f))

    same, accepted, differ, missing, used = [], [], [], [], set()
    for d, _, fs in sorted(os.walk(snapdir)):
        for f in sorted(fs):
            if f in SKIP:
                continue
            sp = os.path.join(d, f)
            rel = os.path.relpath(sp, snapdir)
            target = rel.split(os.sep)[0]
            cands = rendered.get((target, f), [])
            if len(cands) != 1:
                missing.append((rel, f"{len(cands)} rendered candidates"))
                continue
            rp = cands[0]
            used.add(rp)
            a = open(sp, encoding="utf-8", errors="replace").read()
            b = open(rp, encoding="utf-8", errors="replace").read()
            if a == b:
                same.append(rel)
                continue
            hs, al, bl = hunks(rel, a, b)
            if a.endswith("\n") != b.endswith("\n"):
                hs.append((None, len(al), len(al), len(bl), len(bl)))
            if all(w for w, *_ in hs):
                accepted.append((rel, [w for w, *_ in hs]))
            else:
                differ.append((rel, os.path.relpath(rp, out), hs, al, bl, a, b))
    extra = sorted(os.path.relpath(p, out) for ps in rendered.values() for p in ps if p not in used)
    new = [p for p in extra if p in RENDER_ONLY]
    extra = [p for p in extra if p not in RENDER_ONLY]

    for rel, whys in accepted:
        print(f"OK     {rel}: accepted only ({'; '.join(whys)})")
    for rel, rp, hs, al, bl, a, b in differ:
        print(f"DIFF   {rel}  <->  {rp}")
        for why, i1, i2, j1, j2 in hs:
            if why:
                print(f"  accepted (snapshot line {i1 + 1}): {why}")
            elif not quiet:
                print(f"@@ snapshot {i1 + 1}-{i2}, rendered {j1 + 1}-{j2}")
                for line in al[i1:i2]:
                    print(f"-{mask(line)}")
                for line in bl[j1:j2]:
                    print(f"+{mask(line)}")
        if not quiet and a.endswith("\n") != b.endswith("\n"):
            print(f"  (final newline: snapshot {a.endswith(chr(10))}, rendered {b.endswith(chr(10))})")
        if not quiet:
            print()
    for rel, why in missing:
        print(f"MISS   {rel}: {why}")
    for p in new:
        print(f"OK     {p}: accepted, rendered only ({RENDER_ONLY[p]})")
    for p in extra:
        print(f"EXTRA  {p} (rendered, not in the snapshot)")
    for what, why in STATE_ACCEPTED.items():
        print(f"NOTE   STATE.txt (not compared yet): accepted: {what} ({why})")
    print(f"\ngolden-diff: {len(same)} identical, {len(accepted) + len(new)} accepted "
          f"({len(new)} rendered only), {len(differ)} differ, {len(missing)} not rendered, "
          f"{len(extra)} rendered but not in the snapshot")
    return 1 if differ or missing or extra else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
