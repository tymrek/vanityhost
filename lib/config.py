#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""vanityhost config reader. Read-only; never writes anything.

usage:
  python3 -I lib/config.py check CONFIG   # consistency checks, one row per line:
                                          #   LEVEL<TAB>CHECK<TAB>DETAIL
                                          #   LEVEL is PASS, WARN, FAIL or INFO
  python3 -I lib/config.py env CONFIG     # shell assignments (VH_*), safe to eval

Exit status: 0 on success (check: even if rows FAIL), 2 if the file can't be read or
parsed, or a required key is missing.
"""
import base64
import ipaddress
import re
import shlex
import sys
import tomllib
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ROLES = ("www", "ns", "logmon", "canary", "znc", "honey")
# [updates] (12-updates): the defaults when a key (or the whole table) is absent
UPDATES_DEFAULTS = {"enabled": True, "schedule": "03:30", "needrestart": True, "stale_days": 7, "escalate_days": 14,
                    "decoy_stale_days": 35, "decoy_escalate_days": 60, "host_reboot_days": 14, "overdue_hours": 36,
                    "apt_proxy": "", "pin_stale_days": 180}
# [disk] (13-disk): the defaults when a key (or the whole table) is absent
DISK_DEFAULTS = {"enabled": True, "interval": "15min", "du_interval_minutes": 60, "warn_pct": 80, "crit_pct": 90,
                 "inode_warn_pct": 80, "inode_crit_pct": 90, "clear_hysteresis_pct": 5,
                 "projected_crit_days": 7, "projected_clear_days": 14, "trend_window_days": 14,
                 "fast_fill_min_mb": 256, "extra_mounts": [], "overdue_minutes": 60, "container_warn_mb": {}}
# SR-18: the canary's fixed MAC address (Incus's 10:66:6a prefix): the firewall knows its IPv6
# by it (an address it may give itself), so the canary rules hold for both families
CANARY_HWADDR = "10:66:6a:76:63:01"
REQUIRED_ROLES = ("logmon", "canary")   # can't be disabled: logging/alerting, the internal canary
PUBLIC_ROLES = ("www", "ns", "honey")
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

PREFLIGHT_DEFAULTS = {
    "min_disk_free_gb": 10,
    "warn_disk_free_gb": 20,
    "min_ram_mb": 1024,
    "warn_ram_mb": 2048,
    "warn_clock_skew_s": 5,
    "max_clock_skew_s": 60,
    "net_timeout_s": 5,
    "reachability_urls": [
        "https://deb.debian.org/",
        "https://images.linuxcontainers.org/",
        "https://acme-v02.api.letsencrypt.org/directory",
    ],
}


class Missing(Exception):
    pass


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except OSError as e:
        sys.exit(f"config: cannot read {path}: {e.strerror}")
    except tomllib.TOMLDecodeError as e:
        sys.exit(f"config: {path} is not valid TOML: {e}")


def req(cfg, dotted):
    d = cfg
    for k in dotted.split("."):
        if not isinstance(d, dict) or k not in d:
            raise Missing(dotted)
        d = d[k]
    return d


def opt(cfg, dotted, default=None):
    try:
        return req(cfg, dotted)
    except Missing:
        return default


def enabled_roles(cfg):
    return [r for r in ROLES if opt(cfg, f"roles.{r}.enabled", False)]


def dhcp_range(cidr, explicit=None):
    """(first, last) of a bridge's dynamic DHCP pool (Incus ipv4.dhcp.ranges). Every container
    has a fixed address (a dnsmasq dhcp-host: it needs the subnet, not the pool), so the pool
    only serves a container launched without one, and must hold no reserved address.
    Default: offsets .100-.199 in a /24 or larger; in a smaller net its last usable address.
    EXPLICIT "A-B" overrides. ValueError if it's not inside the net's usable addresses."""
    n = ipaddress.ip_network(cidr)
    hosts = list(n.hosts()) if n.num_addresses <= 256 else None
    if explicit:
        a, _, b = str(explicit).partition("-")
        lo, hi = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
    elif n.num_addresses >= 256:
        lo, hi = n.network_address + 100, n.network_address + 199
    else:
        lo = hi = hosts[-1]
    if not (lo <= hi and lo in n and hi in n and lo != n.network_address and hi != n.broadcast_address):
        raise ValueError(f"dhcp range {lo}-{hi}: not inside {n}'s usable addresses")
    return lo, hi


def ct_name(cfg, role):
    """The role's Incus container name, also its hostname (default: the role name)."""
    return opt(cfg, f"roles.{role}.name", role)


# OpenCanary 0.9.10's HTTP skins that serve a page (production, 2026-12-10: "basicLogin" has no
# redirect.html, so every GET / was a 500 and the decoy page looked broken)
HTTP_SKINS = ("nasLogin",)


def bad_skins(cfg):
    """[canary|honey].services.http(s).skin values that don't serve a page"""
    out = []
    for sec in ("canary", "honey"):
        for n in ("http", "https"):
            sk = opt(cfg, f"{sec}.services.{n}.skin", None)
            if sk is not None and sk not in HTTP_SKINS:
                out.append(f"[{sec}.services.{n}].skin {sk!r}: one of {', '.join(HTTP_SKINS)} "
                           "(OpenCanary 0.9.10's basicLogin has no redirect.html: every GET / is a 500)")
    return out


def canary_ports(cfg):
    """The canary's listening TCP ports: every listed [canary.services] entry (smb is Samba, 445)."""
    return sorted(445 if n == "smb" else v.get("port") for n, v in opt(cfg, "canary.services", {}).items())


def minutes(spec):
    """systemd-style '5min', '2min', '90s', '1h' -> minutes (float)."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(s|sec|min|m|h)?\s*", str(spec))
    if not m:
        raise ValueError(spec)
    n, unit = float(m.group(1)), (m.group(2) or "s")
    return {"s": n / 60, "sec": n / 60, "min": n, "m": n, "h": n * 60}[unit]


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------
def check(cfg):
    rows = []

    def row(level, name, detail):
        rows.append((level, name, detail))

    def ip(dotted):
        v = req(cfg, dotted)
        try:
            return ipaddress.ip_address(v)
        except ValueError:
            row("FAIL", "config.ip", f"{dotted} = {v!r} is not an IP address")
            return None

    def net(dotted, value=None):
        v = value if value is not None else req(cfg, dotted)
        try:
            return ipaddress.ip_network(v, strict=True)
        except ValueError as e:
            row("FAIL", "config.cidr", f"{dotted} = {v!r}: {e}")
            return None

    def iface(dotted):
        """'10.20.0.1/24' -> (address, network)"""
        v = req(cfg, dotted)
        try:
            i = ipaddress.ip_interface(v)
            return i.ip, i.network
        except ValueError as e:
            row("FAIL", "config.cidr", f"{dotted} = {v!r}: {e}")
            return None, None

    # schema
    sv = opt(cfg, "schema_version")
    if sv == 1:
        row("PASS", "config.schema", "schema_version = 1")
    else:
        row("FAIL", "config.schema", f"schema_version = {sv!r}, expected 1")

    roles = enabled_roles(cfg)
    why = {"logmon": "all logging and alerting run there",
           "canary": "the internal canary is mandatory: it is how lateral movement shows"}
    missing = [r for r in REQUIRED_ROLES if r not in roles]
    if not missing:
        row("PASS", "config.roles", "enabled: " + ", ".join(roles))
    for r in missing:
        row("FAIL", "config.roles", f"roles.{r} must be enabled ({why[r]})")

    user = req(cfg, "host.admin_user")
    if re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) and user != "root":
        row("PASS", "config.admin_user", user)
    else:
        row("FAIL", "config.admin_user", f"{user!r} is not a valid non-root user name")

    # ---- names: container names (= their hostnames) and the host name
    hostname = req(cfg, "host.hostname")
    names = {r: ct_name(cfg, r) for r in roles}
    badn = [f"roles.{r}.name = {n!r}" for r, n in names.items()
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}[a-z0-9]", str(n))]
    if not re.fullmatch(r"[a-z]([a-z0-9-]{0,61}[a-z0-9])?", str(hostname)):
        badn.append(f"host.hostname = {hostname!r}")
    allnames = list(names.values()) + [hostname]
    if badn:
        row("FAIL", "config.names", "not a valid host/container name: " + "; ".join(badn))
    elif len(set(allnames)) != len(allnames):
        row("FAIL", "config.names", "two containers (or a container and the host) share a name")
    else:
        row("PASS", "config.names", ", ".join(f"{r}={n}" for r, n in names.items()))

    # ---- public block
    block = net("uplink.block")
    if block:
        usable = set(block.hosts())
        public = {"uplink.gateway": ip("uplink.gateway"),
                  "uplink.host_ip": ip("uplink.host_ip"),
                  "wireguard.endpoint_ip": ip("wireguard.endpoint_ip")}
        for r in PUBLIC_ROLES:
            if r in roles:
                public[f"roles.{r}.public_ip"] = ip(f"roles.{r}.public_ip")
        bad = [f"{k} = {v}" for k, v in public.items() if v is not None and v not in usable]
        if bad:
            row("FAIL", "config.block", f"outside the usable range of {block}: " + "; ".join(bad))
        else:
            row("PASS", "config.block", f"{len(public)} addresses inside {block}")
        seen = {}
        for k, v in public.items():
            if v is not None:
                seen.setdefault(v, []).append(k)
        dup = [f"{a}: {', '.join(ks)}" for a, ks in seen.items() if len(ks) > 1]
        if dup:
            row("FAIL", "config.block.unique", "address used twice: " + "; ".join(dup))
        else:
            row("PASS", "config.block.unique", "no public address reused")
        spare = sorted(usable - {v for v in public.values() if v is not None})
        if spare:
            row("INFO", "config.block.spare", "unassigned: " + ", ".join(map(str, spare)))
        if any(block.subnet_of(d) for d in DOC_NETS):
            row("WARN", "config.placeholder", f"uplink.block {block} is a documentation range (fine for the lab only)")

    # ---- bridges
    nets = {}
    for b in ("backnet", "honeynet"):
        if b == "honeynet" and "honey" not in roles:
            continue
        n = net(f"{b}.cidr")
        if not n:
            continue
        nets[b] = n
        members = {f"{b}.host_ip": ip(f"{b}.host_ip")}
        if b == "backnet":
            for r in roles:
                if r != "honey":
                    members[f"roles.{r}.backnet_ip"] = ip(f"roles.{r}.backnet_ip")
        else:
            members["roles.honey.honeynet_ip"] = ip("roles.honey.honeynet_ip")
        hosts = set(n.hosts())
        bad = [f"{k} = {v}" for k, v in members.items() if v is not None and v not in hosts]
        # addendum 7: the dynamic pool holds no fixed address (built-in roles, the host, and any
        # other [roles.*] address in this net: manifest roles too; lib/mroles.py checks theirs)
        try:
            lo, hi = dhcp_range(n, opt(cfg, f"{b}.dhcp_range"))
            fixed = dict(members)
            for rn, rt in (opt(cfg, "roles", {}) or {}).items():
                for k, v in (rt.items() if isinstance(rt, dict) else []):
                    try:
                        a = ipaddress.ip_address(v) if isinstance(v, str) and k.endswith("_ip") else None
                    except ValueError:
                        a = None
                    if a is not None and a in n:
                        fixed.setdefault(f"roles.{rn}.{k}", a)
            inside = [f"{k} = {v}" for k, v in fixed.items() if v is not None and lo <= v <= hi]
            if inside:
                row("FAIL", f"config.{b}.dhcp", f"fixed address(es) inside the DHCP pool {lo}-{hi}: " + "; ".join(inside)
                    + f" (set [{b}].dhcp_range, or move them)")
            else:
                row("PASS", f"config.{b}.dhcp", f"DHCP pool {lo}-{hi}: none of {len(fixed)} fixed addresses inside")
        except ValueError as e:
            row("FAIL", f"config.{b}.dhcp", f"[{b}].dhcp_range: {e}")
        vals = [v for v in members.values() if v is not None]
        if bad:
            row("FAIL", f"config.{b}", f"outside {n}: " + "; ".join(bad))
        elif len(set(vals)) != len(vals):
            row("FAIL", f"config.{b}", "an address is used twice")
        else:
            row("PASS", f"config.{b}", f"{len(members)} addresses inside {n}, all distinct")
        if not n.is_private:
            row("WARN", f"config.{b}", f"{n} is not a private range")

    # ---- WireGuard
    wg_ip, wg_net = iface("wireguard.address")
    if wg_net:
        nets["wireguard"] = wg_net
    port = req(cfg, "wireguard.listen_port")
    if not (isinstance(port, int) and 1 <= port <= 65535):
        row("FAIL", "config.wireguard.port", f"listen_port = {port!r}")
    peers = opt(cfg, "wireguard.peers", [])
    if not peers:
        row("FAIL", "config.wireguard.peers", "no peers: nobody could log in after lockdown")
    peer_ips, problems = [], []
    for i, p in enumerate(peers):
        name = p.get("name", f"#{i}")
        key = p.get("public_key", "")
        try:
            ok = len(base64.b64decode(key, validate=True)) == 32
        except ValueError:
            ok = False
        if "REPLACE" in key or not ok:
            problems.append(f"{name}: public_key is not a WireGuard key")
        try:
            a = ipaddress.ip_interface(p.get("address", ""))
            if a.network.prefixlen != 32:
                problems.append(f"{name}: address should be a /32")
            if wg_net and a.ip not in wg_net:
                problems.append(f"{name}: {a.ip} outside {wg_net}")
            if a.ip == wg_ip:
                problems.append(f"{name}: {a.ip} is the host's tunnel address")
            peer_ips.append(a.ip)
        except ValueError:
            problems.append(f"{name}: bad address {p.get('address')!r}")
    if len(set(peer_ips)) != len(peer_ips):
        problems.append("two peers share an address")
    names = [p.get("name") for p in peers]
    if len(set(names)) != len(names):
        problems.append("two peers share a name")
    if problems:
        row("FAIL", "config.wireguard.peers", "; ".join(problems))
    elif peers:
        row("PASS", "config.wireguard.peers", f"{len(peers)} peers: " + ", ".join(names))

    # ---- overlaps between the address plans
    allnets = dict(nets)
    if block:
        allnets["uplink"] = block
    keys = list(allnets)
    over = [f"{a} {allnets[a]} / {b} {allnets[b]}"
            for i, a in enumerate(keys) for b in keys[i + 1:]
            if allnets[a].overlaps(allnets[b])]
    if over:
        row("FAIL", "config.overlap", "; ".join(over))
    else:
        row("PASS", "config.overlap", "uplink, bridges and WireGuard ranges are disjoint")
    routed = []
    for v in opt(cfg, "admin.routed_networks", []):
        n = net("admin.routed_networks", v)
        if n:
            routed.append(n)
    hit = [f"{k} {n} / {r}" for k, n in nets.items() for r in routed if n.overlaps(r)]
    if hit:
        row("FAIL", "config.routed", "overlaps a network the operator already routes: " + "; ".join(hit))
    elif routed:
        row("PASS", "config.routed", f"clear of [admin].routed_networks ({len(routed)})")

    # ---- admin access
    home = opt(cfg, "admin.home_ip", "")
    fallback = opt(cfg, "admin.home_ssh_fallback", False)
    if home:
        try:
            h = ipaddress.ip_address(home)
            inside = [k for k, n in allnets.items() if h in n]
            gw = opt(cfg, "uplink.gateway")
            if gw and str(h) == gw:
                row("INFO", "config.home_ip",
                    f"{h} is the uplink gateway (lab: the operator sits on the gateway side)")
            elif inside:
                row("FAIL", "config.home_ip", f"{h} is inside {', '.join(inside)}")
            elif any(h in d for d in DOC_NETS):
                row("WARN", "config.placeholder", f"admin.home_ip {h} is a documentation address")
            else:
                row("PASS", "config.home_ip", str(h))
        except ValueError:
            row("FAIL", "config.home_ip", f"{home!r} is not an IP address")
    if fallback and not home:
        row("FAIL", "config.break_glass", "home_ssh_fallback = true but admin.home_ip is empty")
    else:
        row("INFO", "config.break_glass",
            f"direct SSH from {home} to {opt(cfg, 'uplink.host_ip')}:22 enabled" if fallback
            else "off: SSH only over WireGuard")

    # ---- site / DNS
    domain = req(cfg, "site.domain")
    if domain.endswith("example.com") or domain.endswith(".example"):
        row("WARN", "config.placeholder", f"site.domain = {domain}")
    if "ns" in roles:
        tf, nt = opt(cfg, "dns.transfer_from", []), opt(cfg, "dns.notify_to", [])
        nsr = opt(cfg, "dns.ns_records", [])
        bad = []
        for a in tf + nt:
            try:
                ipaddress.ip_address(a)
            except ValueError:
                bad.append(a)
        if not tf or not nt or not nsr:
            row("FAIL", "config.dns", "ns enabled but transfer_from, notify_to or ns_records is empty")
        elif bad:
            row("FAIL", "config.dns", "not IP addresses: " + ", ".join(bad))
        else:
            row("PASS", "config.dns", f"{len(nsr)} NS, transfer from {', '.join(tf)}, notify {', '.join(nt)}")

    # ---- ports: honeypot services must not collide
    if "honey" in roles:
        svc = opt(cfg, "honey.services", {})
        ports = [(n, s.get("port")) for n, s in svc.items() if s.get("enabled")]
        seen = {}
        for n, p in ports:
            seen.setdefault(p, []).append(n)
        dup = [f"{p}: {', '.join(ns)}" for p, ns in seen.items() if len(ns) > 1]
        badp = [n for n, p in ports if not (isinstance(p, int) and 1 <= p <= 65535)]
        if dup or badp:
            row("FAIL", "config.honey.ports", "; ".join(dup + [f"{n}: bad port" for n in badp]))
        else:
            row("PASS", "config.honey.ports", " ".join(str(p) for _, p in sorted(ports, key=lambda x: x[1])))

    hw = opt(cfg, "roles.canary.hwaddr", CANARY_HWADDR)
    if not (isinstance(hw, str) and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", hw) and int(hw[:2], 16) & 1 == 0):
        row("FAIL", "config.canary", f"[roles.canary].hwaddr {hw!r}: a unicast MAC address, lowercase (e.g. {CANARY_HWADDR})")
    # ---- the canary: Samba (the share) and an HTTP login page are what it is built around
    cs = opt(cfg, "canary.services", {})
    miss = [x for x in ("smb", "http") if x not in cs]
    if miss:
        row("FAIL", "config.canary", "[canary.services] must list " + " and ".join(miss))
    elif bad_skins(cfg):
        row("FAIL", "config.canary", "; ".join(bad_skins(cfg)))
    else:
        row("PASS", "config.canary", "services " + ", ".join(cs) + f"; ports {' '.join(map(str, canary_ports(cfg)))}")

    # ---- fingerprint: what an attacker inside a container or outside could read
    neutral_rows(cfg, roles, row)

    # ---- heartbeat vs dead-man
    try:
        hb = minutes(req(cfg, "logging.heartbeat.interval"))
        expect = opt(cfg, "defcon.expect_hosts", {})
        want = {req(cfg, "host.hostname")} | {r for r in roles if r != "logmon"}
        missing = sorted(want - set(expect))
        extra = sorted(set(expect) - want)
        tight = [f"{h}={m}" for h, m in expect.items() if m <= hb * 2]
        if tight:
            row("FAIL", "config.heartbeat",
                f"interval {hb:g} min is too close to expect_hosts ({', '.join(tight)}); need < half")
        else:
            row("PASS", "config.heartbeat", f"{hb:g} min heartbeat, silence limits {sorted(set(expect.values()))} min")
        if missing:
            row("INFO", "config.expect_hosts", "not listed, installer adds at 15 min: " + ", ".join(missing))
        if extra:
            row("WARN", "config.expect_hosts", "listed but not enabled (would page as silent): " + ", ".join(extra))
    except ValueError as e:
        row("FAIL", "config.heartbeat", f"bad duration {e}")

    # ---- updates (12-updates)
    if opt(cfg, "updates.enabled", True):
        bad = []
        uv = lambda k: opt(cfg, f"updates.{k}", UPDATES_DEFAULTS[k])  # noqa: E731
        ints = {k: uv(k) for k in ("stale_days", "escalate_days", "decoy_stale_days", "decoy_escalate_days",
                                   "host_reboot_days", "overdue_hours")}
        for k, v in ints.items():
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                bad.append(f"updates.{k} must be an integer >= 1 (is {v!r})")
        if not bad:
            if ints["escalate_days"] < ints["stale_days"]:
                bad.append("updates: need escalate_days >= stale_days")
            if ints["decoy_escalate_days"] < ints["decoy_stale_days"]:
                bad.append("updates: need decoy_escalate_days >= decoy_stale_days")
        psd = uv("pin_stale_days")
        if not isinstance(psd, int) or isinstance(psd, bool) or psd < 0:
            bad.append(f"updates.pin_stale_days must be an integer >= 0 (0: off; is {psd!r})")
        sched = str(uv("schedule"))
        if not re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", sched):
            bad.append(f"updates.schedule {sched!r}: HH:MM")
        proxy = str(uv("apt_proxy"))
        if proxy and not re.fullmatch(r"https?://[^\s\"]+", proxy):
            bad.append(f"updates.apt_proxy {proxy!r}: an http(s):// URL")
        if bad:
            row("FAIL", "config.updates", "; ".join(bad))
        else:
            mins = lambda t: int(t[:2]) * 60 + int(t[3:])  # noqa: E731
            near = [what for what, t in (("the 00:00 snapshots", "00:00"),
                                         ("the backup export", str(opt(cfg, "backup.schedule", "02:30"))))
                    if re.fullmatch(r"\d\d:\d\d", t) and min(abs(mins(sched) - mins(t)), 1440 - abs(mins(sched) - mins(t))) < 30]
            if near:
                row("WARN", "config.updates", f"schedule {sched} is within 30 min of {' and '.join(near)}")
            else:
                row("PASS", "config.updates", f"daily at {sched}: behind after {ints['stale_days']}/{ints['escalate_days']} d "
                    f"(decoys {ints['decoy_stale_days']}/{ints['decoy_escalate_days']} d)")

    # ---- sshd service users (SR-21)
    for k in ("host.sshd.service_users_wireguard_only", "host.sshd.allow_tcp_forwarding"):
        v = opt(cfg, k, None)
        if v is not None and not isinstance(v, bool):
            row("FAIL", f"config.{k}", f"must be true or false (is {v!r})")

    # ---- logging.forward resume backoff (50-forward.conf)
    ri = opt(cfg, "logging.forward.resume_interval_s", 2)
    rim = opt(cfg, "logging.forward.resume_interval_max_s", 30)
    fbad = []
    if not isinstance(ri, int) or isinstance(ri, bool) or not (1 <= ri <= 300):
        fbad.append(f"logging.forward.resume_interval_s must be an integer 1..300 (is {ri!r})")
    if not isinstance(rim, int) or isinstance(rim, bool) or not (1 <= rim <= 3600):
        fbad.append(f"logging.forward.resume_interval_max_s must be an integer 1..3600 (is {rim!r})")
    if not fbad and rim < ri:
        fbad.append(f"logging.forward: resume_interval_max_s ({rim}) must be >= resume_interval_s ({ri})")
    if fbad:
        row("FAIL", "config.logging.forward", "; ".join(fbad))
    else:
        row("PASS", "config.logging.forward", f"resumeInterval={ri}s, resumeIntervalMax={rim}s")

    # ---- integrity (14-integrity)
    if opt(cfg, "integrity.enabled", True):
        bad = []
        at = str(opt(cfg, "integrity.aide_time", "04:30"))
        if not re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", at):
            bad.append(f"integrity.aide_time {at!r}: HH:MM")
        oh = opt(cfg, "integrity.overdue_hours", 26)
        if not isinstance(oh, int) or isinstance(oh, bool) or oh < 25:
            bad.append(f"integrity.overdue_hours must be an integer >= 25 (a daily run; is {oh!r})")
        if bad:
            row("FAIL", "config.integrity", "; ".join(bad))
        else:
            row("PASS", "config.integrity", f"auditd watches locked until reboot; AIDE daily at {at}, overdue after {oh} h")

    # ---- disk (13-disk)
    if opt(cfg, "disk.enabled", True):
        bad = []
        dv = lambda k, d: opt(cfg, f"disk.{k}", d)  # noqa: E731
        ints = {k: dv(k, d) for k, d in DISK_DEFAULTS.items() if isinstance(d, int) and not isinstance(d, bool)}
        for k, v in ints.items():
            if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
                bad.append(f"disk.{k} must be a positive integer (is {v!r})")
        if not bad:
            if not (ints["warn_pct"] < ints["crit_pct"] <= 100):
                bad.append("disk: need warn_pct < crit_pct <= 100")
            if not (ints["inode_warn_pct"] < ints["inode_crit_pct"] <= 100):
                bad.append("disk: need inode_warn_pct < inode_crit_pct <= 100")
            if not (ints["clear_hysteresis_pct"] < min(ints["warn_pct"], ints["inode_warn_pct"])):
                bad.append("disk: need clear_hysteresis_pct below warn_pct and inode_warn_pct")
            if not (ints["projected_crit_days"] < ints["projected_clear_days"]):
                bad.append("disk: need projected_crit_days < projected_clear_days")
        if not re.fullmatch(r"[1-9][0-9]*(s|min|h)", str(dv("interval", "15min"))):
            bad.append(f"disk.interval {dv('interval', '15min')!r}: a systemd time like 15min")
        mounts = dv("extra_mounts", [])
        if not isinstance(mounts, list) or any(not str(m).startswith("/") for m in mounts):
            bad.append("disk.extra_mounts: a list of absolute paths")
        caps = dv("container_warn_mb", {})
        if not isinstance(caps, dict):
            bad.append("disk.container_warn_mb: a table role = MB")
        else:
            for r, mb in caps.items():
                if r not in ROLES:
                    bad.append(f"disk.container_warn_mb: {r!r} is not a role")
                elif not isinstance(mb, int) or isinstance(mb, bool) or mb <= 0:
                    bad.append(f"disk.container_warn_mb.{r} must be a positive integer (MB)")
        if bad:
            row("FAIL", "config.disk", "; ".join(bad))
        else:
            row("PASS", "config.disk", f"every {dv('interval', '15min')}: warn {ints['warn_pct']}%, crit {ints['crit_pct']}%, "
                f"projected < {ints['projected_crit_days']} d")

    # ---- manifest roles (roles/<name>/manifest.toml): the manifests, then joined with this config
    try:
        import mroles
        import roles as R
        ms, merrs = R.discover()
        want = [m for m in ms if opt(cfg, f"roles.{m['name']}.enabled", False) is True]
        if merrs:
            row("FAIL", "config.roles-manifest", "; ".join(merrs[:4]))
        elif want:
            _, perrs = mroles.plan(cfg, ms)
            if perrs:
                row("FAIL", "config.roles-manifest", "; ".join(perrs[:6]))
            else:
                row("PASS", "config.roles-manifest", "enabled: " + ", ".join(m["name"] for m in want))
    except Exception as e:   # a broken manifest module must not pass by being skipped
        row("FAIL", "config.roles-manifest", f"lib/roles.py/mroles.py: {type(e).__name__}: {e}")

    # ---- backup (11-backup)
    if opt(cfg, "backup.enabled", False):
        bad = []
        dflt = {"outbox_dir": "/var/backups/vanityhost", "recipients_file": "/etc/vanityhost/backup_recipients",
                "pull_authorized_keys_file": "/etc/vanityhost/backup_authorized_keys"}
        for k in ("outbox_dir", "recipients_file", "pull_authorized_keys_file"):
            v = str(opt(cfg, f"backup.{k}", dflt[k]))
            if not v.startswith("/"):
                bad.append(f"backup.{k} must be an absolute path (is {v!r})")
        pu = str(opt(cfg, "backup.pull_user", "vhbackup"))
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", pu):
            bad.append(f"backup.pull_user {pu!r} is not a valid user name")
        elif pu in (opt(cfg, "host.admin_user"), opt(cfg, "viewers.user"), "root"):
            bad.append(f"backup.pull_user {pu!r} is another account: it must be its own")
        sched = str(opt(cfg, "backup.schedule", "02:30"))
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", sched):
            bad.append(f"backup.schedule {sched!r}: HH:MM")
        oh = opt(cfg, "backup.overdue_hours", 36)
        if not isinstance(oh, (int, float)) or isinstance(oh, bool) or oh <= 0:
            bad.append(f"backup.overdue_hours {oh!r}: a positive number of hours")
        ms = opt(cfg, "backup.max_stream_mib", 1024)
        if not isinstance(ms, int) or isinstance(ms, bool) or not 16 <= ms <= 1048576:
            bad.append(f"backup.max_stream_mib {ms!r}: an integer, 16 to 1048576 (MiB)")
        if bad:
            row("FAIL", "config.backup", "; ".join(bad))
        else:
            row("PASS", "config.backup", f"nightly at {sched}, pulled by "
                f"{pu}, overdue after {oh} h")

    # ---- secrets paths
    sec = opt(cfg, "secrets", {})
    rel = [f"{k} = {v}" for k, v in sec.items() if not str(v).startswith("/")]
    if rel:
        row("FAIL", "config.secrets", "paths must be absolute: " + "; ".join(rel))

    return rows


# ---------------------------------------------------------------------------
# neutral: a config made by tools/new-config ([generated]) must not give itself away
# ---------------------------------------------------------------------------
GIVEAWAY = re.compile(r"honey|canary|logmon|vanityhost|opencanary|honeypot", re.I)
# values that every install would share if left as shipped (config.example.toml)
SHIPPED = {
    "backnet.cidr": "10.10.10.0/24", "honeynet.cidr": "10.10.20.0/24",
    "wireguard.address": "10.20.0.1/24", "wireguard.listen_port": 51820,
    "honey.node_id": "sql01", "canary.node_id": "fs01", "canary.smb_netbios_name": "FILESRV01",
    "roles.canary.backnet_ip": "10.10.10.230",
}


def visible(cfg, roles):
    """(key, value) pairs an attacker can read: names, decoy identities, banners, headers"""
    out = [("host.hostname", opt(cfg, "host.hostname"))]
    out += [(f"roles.{r}.name", ct_name(cfg, r)) for r in roles]
    for k in ("honey.node_id", "canary.node_id", "canary.smb_share", "canary.smb_workgroup",
              "canary.smb_netbios_name", "canary.smb_server_string", "roles.honey.dns_name", "dns.host_name"):
        if opt(cfg, k) not in (None, ""):
            out.append((k, opt(cfg, k)))
    for k in ("canary.decoy_files", "honey.cred_usernames"):
        out += [(k, v) for v in opt(cfg, k, [])]
    for sec in ("honey", "canary"):
        for n, sv in opt(cfg, f"{sec}.services", {}).items():
            out += [(f"{sec}.services.{n}.{k}", sv[k]) for k in ("banner", "version", "skin") if k in sv]
    out += [(f"site.headers.{k}", v) for k, v in opt(cfg, "site.headers", {}).items()]
    return out


def neutral_rows(cfg, roles, row):
    gen = opt(cfg, "generated")
    words = [f"{k} = {v!r}" for k, v in visible(cfg, roles) if GIVEAWAY.search(str(v))]
    if not isinstance(gen, dict):
        named = [r for r in roles if ct_name(cfg, r) == r]
        row("WARN", "config.neutral", "not made by tools/new-config: "
            + (f"containers named after their roles ({', '.join(named)}), " if named else "")
            + "shipped defaults and fixed decoys can identify the install (fine for an as-built "
            "config; a new host starts from tools/new-config)")
        return
    if opt(cfg, "generated.by") != "tools/new-config":
        row("FAIL", "config.neutral", "[generated] is present but not from tools/new-config")
    if words:
        row("FAIL", "config.neutral", "gives itself away where an attacker can read it: " + "; ".join(words))
    same = [f"{k} = {v!r}" for k, v in SHIPPED.items() if opt(cfg, k) == v]
    same += [f"roles.{r}.name = {r!r}" for r in roles if ct_name(cfg, r) == r]
    if same:
        row("FAIL", "config.neutral", "still the shipped default (identical on every install): " + "; ".join(same))
    if not words and not same:
        row("PASS", "config.neutral", f"generated {opt(cfg, 'generated.date', '?')}: no giveaway word, "
            "no shipped default in what an attacker can read")


# ---------------------------------------------------------------------------
# env
# ---------------------------------------------------------------------------
def env(cfg):
    out = {}

    def flat(d, prefix):
        for k, v in d.items():
            name = f"{prefix}_{re.sub(r'[^A-Za-z0-9]', '_', k)}".upper()
            if isinstance(v, dict):
                flat(v, name)
            elif isinstance(v, list):
                if all(not isinstance(x, (dict, list)) for x in v):
                    out[name] = " ".join(str(x) for x in v)
            elif isinstance(v, bool):
                out[name] = "1" if v else "0"
            else:
                out[name] = str(v)

    flat(cfg, "VH")
    pf = dict(PREFLIGHT_DEFAULTS)
    pf.update(opt(cfg, "preflight", {}))
    flat({"preflight": pf}, "VH")

    roles = enabled_roles(cfg)
    out["VH_ROLES"] = " ".join(roles)
    for b in ("backnet", "honeynet"):
        try:
            lo, hi = dhcp_range(opt(cfg, f"{b}.cidr"), opt(cfg, f"{b}.dhcp_range"))
            out[f"VH_{b.upper()}_DHCP_RANGE"] = f"{lo}-{hi}"
        except (ValueError, TypeError):
            out[f"VH_{b.upper()}_DHCP_RANGE"] = ""
    for r in ROLES:
        out[f"VH_CT_{r.upper()}"] = ct_name(cfg, r)
    # keys added for tools/new-config; a hand-written config gets the values that were fixed before
    for k, d in (("honey.cred_usernames", ["admin"]),
                 ("canary.decoy_files", ["payroll-2026.xlsx", "vpn-accounts.kdbx", "README.txt"])):
        out["VH_" + k.replace(".", "_").upper()] = " ".join(opt(cfg, k, d))
    hs = opt(cfg, "honey.services", {})
    out["VH_HONEY_PORTS"] = " ".join(str(p) for p in sorted(v["port"] for v in hs.values() if v.get("enabled")))
    out["VH_CANARY_PORTS"] = " ".join(str(p) for p in canary_ports(cfg))
    out["VH_ROLES_CANARY_HWADDR"] = opt(cfg, "roles.canary.hwaddr", CANARY_HWADDR)
    pub = [opt(cfg, "uplink.host_ip"), opt(cfg, "wireguard.endpoint_ip")]
    pub += [opt(cfg, f"roles.{r}.public_ip") for r in PUBLIC_ROLES if r in roles]
    out["VH_PUBLIC_IPS"] = " ".join(p for p in pub if p)
    wg = opt(cfg, "wireguard.address", "")
    out["VH_WG_NET"] = str(ipaddress.ip_interface(wg).network) if wg else ""
    out["VH_PEER_NAMES"] = " ".join(p.get("name", "") for p in opt(cfg, "wireguard.peers", []))
    out["VH_PEER_ADDRS"] = " ".join(p.get("address", "").split("/")[0]
                                    for p in opt(cfg, "wireguard.peers", []))
    for k in sorted(out):
        print(f"{k}={shlex.quote(out[k])}")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("check", "env"):
        sys.exit(__doc__.strip().split("\n\n")[1])
    cfg = load(sys.argv[2])
    try:
        if sys.argv[1] == "check":
            for level, name, detail in check(cfg):
                print(f"{level}\t{name}\t{detail.replace(chr(9), ' ')}")
        else:
            env(cfg)
    except Missing as e:
        print(f"config: required key {e} is missing", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
            sys.exit(2)
        raise
