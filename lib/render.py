#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Render every file the install phases will put on the host and in the containers.

usage: python3 -I lib/render.py [--serial YYYYMMDDNN] CONFIG OUTDIR

Writes OUTDIR/<target>/<absolute install path> for target = host or a role name, and
OUTDIR/MANIFEST.tsv (target, path, mode, template) and OUTDIR/roles-check.json (the enabled roles' validated
manifests, lib/roles.py; tests/passive/65-roles.sh reads it). OUTDIR must be empty or absent.
The output contains the config's real values: keep it out of git (build/ is ignored).

Templates (templates/) use Python's stdlib string.Template with the delimiter `@@`, so the
`$` of shell, rsyslog, nft and zone files needs no escaping:
  @@{name}   inline value
  a line holding only @@{name} (plus indentation) is a block: the value's lines are
             indented to match, and an empty value removes the line
  @@@@       a literal @@
Every decision (which files, which rules, which lines) is made here. Templates hold
text only.

Secrets are never read: OpenCanary's telnet.honeycreds is a placeholder, filled in at
install time from [secrets].honey_creds_file.

Exit: 0 ok · 1 render or validation error · 2 usage or unreadable config.
"""
import datetime
import ipaddress
import json
import os
import re
import shlex
import string
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import config as C  # noqa: E402  (lib/config.py)
import roles as R
import mroles  # noqa: E402  (lib/roles.py)

TEMPLATES = os.path.join(os.path.dirname(HERE), "templates")
HONEYCREDS_PLACEHOLDER = '[ { "username": "REPLACED_AT_INSTALL", "password": "REPLACED_AT_INSTALL" } ]'


class T(string.Template):
    delimiter = "@@"
    # braces required: @@{name}; @@@@ is a literal @@
    pattern = r"""
        @@(?:
          (?P<escaped>@@) |
          \{(?P<braced>[a-z_][a-z0-9_]*)\} |
          (?P<named>(?!)) |
          (?P<invalid>)
        )"""


BLOCK = re.compile(r"^([ \t]*)@@\{([a-z_][a-z0-9_]*)\}[ \t]*$")


class RenderError(Exception):
    pass


def fill(text, ctx, name="template"):
    """Expand block lines, then substitute inline placeholders."""
    out = []
    for line in text.split("\n"):
        m = BLOCK.match(line)
        if m:
            indent, key = m.groups()
            if key not in ctx:
                raise RenderError(f"{name}: no value for block @@{{{key}}}")
            v = ctx[key]
            if isinstance(v, (list, tuple)):
                v = "\n".join(v)
            v = str(v)
            if v == "":
                continue
            out += [(indent + l) if l else "" for l in v.split("\n")]
        else:
            out.append(line)
    try:
        return T("\n".join(out)).substitute({k: str(v) for k, v in ctx.items()
                                             if not isinstance(v, (list, tuple))})
    except KeyError as e:
        raise RenderError(f"{name}: no value for @@{{{e.args[0]}}}") from None
    except ValueError as e:
        raise RenderError(f"{name}: {e}") from None


def tpl(rel):
    with open(os.path.join(TEMPLATES, rel), encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------------------
# small formatters
# ---------------------------------------------------------------------------
def nft_set(items):
    items = [str(i) for i in items]
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def bind_list(items):
    return "{ " + "".join(f"{i}; " for i in items) + "}"


# [defcon].ignore_programs when the config has none: the same list, with its reasons, as
# config.example.toml (SR-15)
DEFCON_IGNORE_PROGRAMS = ["runuser", "systemd-logind", "(systemd)", "(sd-pam)", "unix_chkpwd",
                          "CRON", "polkitd", "addgroup"]   # addgroup: adduser's wrapper; the groupadd lines it runs are scored   # polkitd: its start-up lines (an authorization goes through pkexec, not ignored); CRON: cron's own session lines (pam_unix(cron:session)); cron job changes are audit watches (14-integrity)


def toml_value(v):
    """A role key as a TOML value for @@{key}: bool true/false, int as is, a list an inline array.
    A str stays raw (the template quotes it, and may not be TOML: a unit file, a script)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return toml_list(v)
    return str(v)


def toml_list(items):
    return "[" + ", ".join(json.dumps(i) if isinstance(i, str) else str(i) for i in items) + "]"


def toml_wrapped(items, indent="  ", width=88):
    """Multi-line TOML array of strings, wrapped like the hand-written config."""
    lines, cur = [], indent
    for s in (json.dumps(i) for i in items):
        piece = s + ", "
        if len(cur) + len(piece.rstrip()) > width and cur.strip():
            lines.append(cur.rstrip())
            cur = indent
        cur += piece
    if cur.strip():
        lines.append(cur.rstrip())
    return "[\n" + "\n".join(lines) + "\n]"


def last_octet(ip):
    return str(ip).rsplit(".", 1)[-1]


def minutes_int(spec):
    m = C.minutes(spec)
    if m != int(m):
        raise RenderError(f"duration {spec!r} is not a whole number of minutes")
    return int(m)


def words_list(names):
    names = list(names)
    return names[0] if len(names) == 1 else ", ".join(names)


def rname(email):
    """SOA RNAME: local part dots escaped, @ -> ., trailing dot."""
    local, _, dom = email.partition("@")
    if not dom:
        raise RenderError(f"dns.soa_contact {email!r} is not an email address")
    return local.replace(".", "\\.") + "." + dom.rstrip(".") + "."


# ---------------------------------------------------------------------------
# context
# ---------------------------------------------------------------------------
# 12-updates: the containers vh-ct-update upgrades, in this order (logmon last: its own
# rsyslog/defcon restarts can't drop the lines about the others)
UPDATE_ROLES = ("www", "ns", "znc", "logmon")



# defcon 0.8.1: the programs only one service, or only the host, runs (components/defcon
# rules::HOST_PROGRAMS / SERVICE_PROGRAMS), bound to their senders' names
DEFCON_HOST_PROGRAMS = ["kernel", "vh-view", "vh-disk", "vh-updates", "dnscheck", "vh-backup-export", "audispd",
                        "vh-phase", "vh-aide", "vh-incus", "vh-wg", "vh-backup-pull", "vh-fix"]


TARPIT_NFT = "/etc/nftables.d/tarpit-ports.nft"
TARPIT_FIXED = (22, 2222, 22222)


def tarpit_env(cfg, g):
    """/etc/vanityhost/tarpit-ports.env: vh-tarpit-rotate's settings; the excluded ports are
    every enabled role's (tools/tarpit-ports' own ports_from_config, at render time)"""
    import importlib.machinery
    import importlib.util
    path = os.path.join(os.path.dirname(HERE), "tools", "tarpit-ports")
    loader = importlib.machinery.SourceFileLoader("tarpit_ports", path)
    spec = importlib.util.spec_from_loader("tarpit_ports", loader)
    tpm = importlib.util.module_from_spec(spec)
    loader.exec_module(tpm)
    excl = sorted(tpm.ports_from_config(cfg, repo_root=os.path.dirname(HERE)))
    q = lambda k, v: f"{k}={shlex.quote(str(v))}"   # noqa: E731
    return [q("CT", g("roles.tarpit.name", "tarpit")), q("PERIOD", g("roles.tarpit.rotation_period", "weekly")),
            q("COUNT", g("roles.tarpit.rotating_count", 8)), q("FIXED", ",".join(map(str, TARPIT_FIXED))),
            q("EXCLUDE", ",".join(map(str, excl)))]


def tarpit_fw(mp, g, r, on, pub_defs, host_ip):
    """the tarpit's nat rules (addendum 8 §1), or None when the role is off"""
    if not any(x["name"] == "tarpit" for x in mp["roles"]):
        return None
    ip = r("roles.tarpit.honeynet_ip")
    block = ipaddress.ip_network(r("uplink.block"), strict=False)
    honey = g("roles.honey.public_ip", "") if on("honey") else ""
    addrs = {a for a in [host_ip] + [a for _, a, _ in pub_defs] if a and a != honey and ipaddress.ip_address(a) in block}
    addrs = sorted(addrs, key=ipaddress.ip_address)
    if not addrs:
        raise RenderError("roles.tarpit: no public address of the host is left to tarpit ([uplink].block minus honey's)")
    # TCP ports other roles own on those addresses: never DNAT'd there (the rotating ports
    # already avoid every role's port: tools/tarpit-ports)
    owned = {}
    if on("www"):
        owned.setdefault(r("roles.www.public_ip"), set()).update(int(x) for x in r("roles.www.tcp_ports"))
    if on("ns"):
        owned.setdefault(r("roles.ns.public_ip"), set()).add(53)
    nat = ["set tarpit_addrs { type ipv4_addr; elements = { " + ", ".join(addrs) + " } }",
           "set tarpit_ports { type inet_service; elements = $TARPIT_ALL_PORTS }",
           "chain prerouting {",
           "  type nat hook prerouting priority dstnat - 1;"]
    if g("admin.home_ssh_fallback", False):
        nat.append(f"  iifname $PUBIF ip saddr {r('admin.home_ip')} ip daddr {host_ip} tcp dport 22 return   # break-glass SSH: the host's sshd")
    for a in addrs:
        for prt in sorted(owned.get(a, set()) & set(TARPIT_FIXED)):
            nat.append(f"  iifname $PUBIF ip daddr {a} tcp dport {prt} return   # owned by another role")
    nat += [f"  iifname $PUBIF ip daddr @tarpit_addrs tcp dport @tarpit_ports dnat to {ip}",
            "}"]
    return {"ip": ip, "nat": nat, "addrs": addrs}


def program_sources(cfg, on, mp=None):
    """[(program, [sender names])] for defcon's [program_sources]: [] when the role is off.
    0.8.3: a manifest role's handled programs, bound to the containers that log them
    (logging.programs[].containers, default all of the role's)."""
    ct = lambda r: [C.ct_name(cfg, r)] if on(r) else []   # noqa: E731
    out = [("opencanary", ct("honey") + ct("canary")), ("named", ct("ns")), ("caddy-access", ct("www")), ("znc", ct("znc")),
           ("honey-untrusted", ct("honey"))]
    out += [(p, ["@host"]) for p in DEFCON_HOST_PROGRAMS]
    taken = {p for p, _ in out}
    man = {}
    for r_ in (mp or {}).get("roles", []):
        for pr in r_["manifest"]["logging"]["programs"]:
            if pr["disposition"] != "handled" or pr["name"] in taken:
                continue
            man.setdefault(pr["name"], [])
            man[pr["name"]] += [x["name"] for x in r_["units"]
                                if (not pr.get("containers") or x["suffix"] in pr["containers"]) and x["name"] not in man[pr["name"]]]
    return out + sorted(man.items())

def build(cfg, serial):
    g = lambda k, d=None: C.opt(cfg, k, d)  # noqa: E731
    r = lambda k: C.req(cfg, k)             # noqa: E731
    roles = C.enabled_roles(cfg)
    on = lambda role: role in roles         # noqa: E731
    for req_role in C.REQUIRED_ROLES:
        if not on(req_role):
            raise RenderError(f"roles.{req_role} must be enabled: it can't be removed")
    hostname = r("host.hostname")
    domain = r("site.domain")
    wg_if = r("wireguard.interface")
    pubif = r("uplink.interface")
    backnet_bridge = r("backnet.bridge")
    honey_bridge = r("honeynet.bridge")
    block = ipaddress.ip_network(r("uplink.block"))
    pool = r("incus.storage_pool")
    logmon_ip = r("roles.logmon.backnet_ip")
    log_port = r("logging.port")
    remote_dir = r("logging.remote_dir").rstrip("/")
    viewers = g("viewers.install", True)
    vw = lambda k: r(f"viewers.{k}")        # noqa: E731
    # the enabled manifest roles (roles/<name>/manifest.toml), resolved against this config
    # (lib/mroles.py); every addition below is empty when none is enabled
    ms_all, merrs = R.discover()
    if merrs:
        raise RenderError("role manifests: " + "; ".join(merrs))
    mp, perrs = mroles.plan(cfg, ms_all)
    if perrs:
        raise RenderError("manifest roles: " + "; ".join(perrs))
    munits = [(r_, x) for r_ in mp["roles"] for x in r_["units"]]

    ctx = {
        "hostname": hostname, "domain": domain, "admin_user": r("host.admin_user"),
        **{f"ct_{x}": g(f"roles.{x}.name", x) for x in ("www", "ns", "logmon", "canary", "znc", "honey")},
        # a config made by tools/new-config is "neutral": nothing an attacker can read names a role
        "oc_description": "OpenCanary" if neutral(cfg) else "OpenCanary honeypot",
        "wg_if": wg_if, "uplink_if": pubif, "pool": pool,
        "logmon_ip": logmon_ip, "log_port": log_port, "remote_dir": remote_dir,
        "max_message_size": r("logging.max_message_size"),
    }

    # ---- sshd, sysctl
    yn = lambda b: "yes" if b else "no"     # noqa: E731
    ctx.update(
        sshd_password=yn(r("host.sshd.password_authentication")),
        sshd_kbd=yn(r("host.sshd.kbd_interactive_authentication")),
        sshd_root=yn(r("host.sshd.permit_root_login")),
        sshd_x11=yn(r("host.sshd.x11_forwarding")),
        sshd_tcp_fwd=yn(g("host.sshd.allow_tcp_forwarding", False)),
        sshd_auth_methods=("AuthenticationMethods publickey"
                           if not r("host.sshd.password_authentication") and not r("host.sshd.kbd_interactive_authentication")
                           else "# AuthenticationMethods: passwords are enabled ([host.sshd])"),
        # the restricted viewer user (09-viewers) and the backup pull user (11-backup) log in
        # too, by default only from the WireGuard network (SR-21: AllowUsers user@cidr); the
        # admin from anywhere sshd is reachable (the firewall decides: WireGuard, home_ip)
        sshd_allow_users=" ".join([r("host.admin_user")] + [
            u + (("@" + str(ipaddress.ip_interface(r("wireguard.address")).network))
                 if g("host.sshd.service_users_wireguard_only", True) else "")
            for u in ([g("viewers.user")] if g("viewers.install", True) and g("viewers.user") else []) + (
                [g("backup.pull_user", "vhbackup")] if g("backup.enabled", False) else [])]),
        sysctl_lines=[f"{k}={v}" for k, v in g("host.sysctl", {}).items()],
        uu_enabled="1" if g("host.unattended_upgrades", True) else "0",
    )

    # ---- interfaces
    host_ip = r("uplink.host_ip")
    secondaries = sorted({ipaddress.ip_address(a) for a in
                          [g(f"roles.{x}.public_ip") for x in C.PUBLIC_ROLES if on(x)]
                          + [r("wireguard.endpoint_ip")]} - {ipaddress.ip_address(host_ip)})
    ctx.update(
        host_ip=host_ip, gateway=r("uplink.gateway"), prefixlen=block.prefixlen,
        resolvers=" ".join(r("uplink.resolvers")),
        dns_search=g("uplink.dns_search") or domain,
        secondary_ifaces=[l for a in secondaries for l in
                          (f"iface {pubif} inet static", f"    address {a}/{block.prefixlen}")],
    )

    # ---- wireguard
    peers = []
    for p in r("wireguard.peers"):
        peers += ["", "[Peer]", f"# {p['name']}", f"PublicKey  = {p['public_key']}",
                  f"AllowedIPs = {p['address']}"]
    ctx.update(wg_address=r("wireguard.address"), wg_port=r("wireguard.listen_port"),
               wg_key_file=r("wireguard.private_key_file"), wg_peers=peers)

    # ---- nftables
    fw = lambda k: r(f"firewall.{k}")       # noqa: E731
    wgf = lambda k: g(f"wireguard.forward.{k}", True)  # noqa: E731
    pub_defs = []
    if on("ns"):
        pub_defs.append(("IP_NS", r("roles.ns.public_ip"), "ns: hidden primary"))
    if on("www"):
        pub_defs.append(("IP_WWW", r("roles.www.public_ip"), "www: Caddy"))
    pub_defs.append(("IP_WG", r("wireguard.endpoint_ip"), "WireGuard endpoint"))
    back_defs = [(n.upper(), r(f"roles.{n}.backnet_ip")) for n in ("www", "ns", "znc", "logmon", "canary") if on(n)]
    back_defs.append(("CANARY_MAC", g("roles.canary.hwaddr", C.CANARY_HWADDR)))   # SR-18
    if on("honey"):
        back_defs.append(("HONEY", r("roles.honey.honeynet_ip")))
    secondaries_dns = list(dict.fromkeys(r("dns.transfer_from") + r("dns.notify_to"))) if on("ns") else []
    honey_ports = sorted(s["port"] for s in g("honey.services", {}).values() if s.get("enabled")) if on("honey") else []

    inp_honey, fwd_honey, dnat, fwd_wg, nat = [], [], [], [], []
    # backnet egress (Decision #1). [backnet].nat = true: Incus's bridge-wide masquerade (the
    # 2026-11-29 shape, byte for byte). false: no bridge NAT; only the containers that need the
    # internet (www, ns, znc, logmon) and the DHCP pool (07-roles provisions canary and honey from
    # a dynamic address) are forwarded to the uplink, each SNAT'd to the host's uplink address
    # there and only there: nothing toward the tunnel or another bridge is ever translated.
    bb = r("backnet.bridge")
    if g("backnet.nat", True):
        fwd_backnet = [f'iifname "{bb}" oifname $PUBIF meta nfproto ipv4 accept   '
                       f'# containers -> internet (IPv4: SR-18); never -> {r("wireguard.interface")}']
        nat_backnet = []
    else:
        lo, hi = C.dhcp_range(r("backnet.cidr"), g("backnet.dhcp_range"))
        src = "{ " + ", ".join([f"${n.upper()}" for n in ("www", "ns", "znc", "logmon") if on(n)] + [f"{lo}-{hi}"]) + " }"
        fwd_backnet = [f'iifname "{bb}" oifname $PUBIF meta nfproto ipv4 ip saddr {src} accept   '
                       f'# these -> internet (SR-18: IPv4); never -> {r("wireguard.interface")}']
        nat_backnet = [f'iifname "{bb}" oifname $PUBIF ip saddr {src} snat to {r("uplink.host_ip")}   '
                       f'# [backnet].nat = false: per address, the uplink only']
    # the internal canary may reach logmon:514 (bridged, `bridge isolate`) and DHCP on the
    # host; anything else it sends is CANARY-OUT (defcon: canary-egress) and dropped
    canary_out = f'limit rate {fw("honey_out_log_per_sec")}/second log prefix "CANARY-OUT: " level info'
    # SR-18: and over IPv6, known by its fixed MAC (the bridges have no IPv6, so any address it
    # has it gave itself); its link-local neighbour discovery and MLD dropped unlogged
    c6 = f'iifname "{backnet_bridge}" ether saddr $CANARY_MAC meta nfproto ipv6'
    inp_canary = ["ip saddr $CANARY udp dport 67 accept                     # the canary's DHCP renewals",
                  f"ip saddr $CANARY {canary_out}",
                  "ip saddr $CANARY drop",
                  f"{c6} meta pkttype != unicast drop",
                  f"{c6} {canary_out}",
                  f"{c6} drop"]
    fwd_canary = ["ip saddr $CANARY tcp flags & (syn|ack) != syn drop    # canary stale TCP replies: no page",
                  f"ip saddr $CANARY {canary_out}",
                  "ip saddr $CANARY drop",
                  f"{c6} tcp flags & (syn|ack) != syn drop",
                  f"{c6} {canary_out}",
                  f"{c6} drop"]
    if on("honey"):
        # the honeypot gets DHCP from the host (its fixed lease) and nothing else: no DNS
        # (the honeynet has dns.mode=none: SR-16), and every other packet to the host is
        # HONEY-IN (defcon: honeypot-to-host, DEFCON 2) and dropped (SR-14)
        inp_honey = [f'iifname "{honey_bridge}" meta nfproto ipv4 udp dport 67 accept   # the honeypot\'s DHCP (its fixed lease)',
                     f'iifname "{honey_bridge}" meta pkttype != unicast drop',
                     f'iifname "{honey_bridge}" limit rate {fw("honey_out_log_per_sec")}/second '
                     f'log prefix "HONEY-IN: " level info',
                     f'iifname "{honey_bridge}" drop']
        fwd_honey = [f'iifname "{honey_bridge}" ip daddr $LOGMON tcp dport {log_port} accept',
                     # stale honeypot replies (no SYN, or SYN+ACK to a gone session) are not
                     # egress attempts: drop them unlogged so they don't page honeypot-egress
                     f'iifname "{honey_bridge}" tcp flags & (syn|ack) != syn drop   # honeypot stale TCP replies: no page',
                     f'iifname "{honey_bridge}" limit rate {fw("honey_out_log_per_sec")}/second '
                     f'log prefix "HONEY-OUT: " level info',
                     f'iifname "{honey_bridge}" drop']
    if on("www"):
        if r("roles.www.tcp_ports"):
            dnat.append(f"ct status dnat ip daddr $WWW tcp dport {nft_set(r('roles.www.tcp_ports'))} accept")
        if g("roles.www.udp_ports"):
            dnat.append(f"ct status dnat ip daddr $WWW udp dport {nft_set(r('roles.www.udp_ports'))} accept")
    if honey_ports:
        dnat.append(f"ct status dnat ip daddr $HONEY tcp dport {nft_set(honey_ports)} accept")
    if on("ns"):
        dnat.append("ct status dnat ip daddr $NS ip saddr @dns_secondaries "
                    "meta l4proto { tcp, udp } th dport 53 accept")
        nat.append(f"ip saddr $NS oifname $PUBIF snat to $IP_NS       "
                   f"# NOTIFYs leave from .{last_octet(r('roles.ns.public_ip'))}, as HE expects")
    if on("znc") and wgf("znc"):
        fwd_wg.append(f'iifname "{wg_if}" ip daddr $ZNC tcp dport {r("roles.znc.port")} accept      '
                      f'# IRC client -> ZNC')
    fwd_wg.append(f'iifname "{wg_if}" ip daddr $CANARY accept     # any WireGuard source may reach the canary')
    if wgf("logmon_ssh"):
        fwd_wg.append(f'iifname "{wg_if}" ip daddr $LOGMON tcp dport 22 accept     # crash pulls the log spool')
    if wgf("ping"):
        # SR-27: the containers on the backnet only (not the honeypot, not the internet)
        fwd_wg.append(f'iifname "{wg_if}" ip daddr {r("backnet.cidr")} icmp type echo-request accept')
    # the tarpit (addendum 8 §1): TCP 22, 2222, 22222 and the period's rotating ports on every
    # public address the host carries, minus honey's, DNAT'd to the tarpit on the honeynet
    # (the port kept: tarssh logs which one was probed); never host:22 from the break-glass
    # source, never a port another role owns there. The ports live in a set, refilled in one
    # transaction by vh-tarpit-rotate (/etc/nftables.d/tarpit-ports.nft, included).
    tp = tarpit_fw(mp, g, r, on, pub_defs, host_ip)
    if tp:
        dnat.append(f"ct status dnat ip daddr {tp['ip']} meta l4proto tcp accept   # the tarpit: only what edge_nat DNATs to it")
    ping = g("roles.www.ping_limit_per_sec", 0) if on("www") else 0
    # a manifest role on the honeynet (addendum 8 bug 2): the bridge's DHCP accept comes first,
    # before the roles' per-address drops (their DHCP renewals are unicast from their address),
    # and the bridge-wide HONEY-IN drop is there with or without honey. No such role: unchanged.
    mrules = mroles.nft(cfg, mp, fw("fwd_drop_log_per_sec"))
    hn_roles = any(nic["bridge_role"] == "honeynet" for r_ in mp["roles"] for x in r_["units"] for nic in x["nics"])
    if hn_roles:
        dhcp = f'iifname "{honey_bridge}" meta nfproto ipv4 udp dport 67 accept   # honeynet: DHCP (fixed leases)'
        mrules["input_roles"] = [dhcp] + mrules["input_roles"]
        inp_honey = [f'iifname "{honey_bridge}" meta pkttype != unicast drop',
                     f'iifname "{honey_bridge}" limit rate {fw("honey_out_log_per_sec")}/second '
                     f'log prefix "HONEY-IN: " level info',
                     f'iifname "{honey_bridge}" drop']
    ctx.update(
        tarpit_include=[f'include "{TARPIT_NFT}"   # vh-tarpit-rotate: TARPIT_ALL_PORTS, this period\'s'] if tp else [],
        tarpit_on=bool(tp), tarpit_fixed=", ".join(map(str, TARPIT_FIXED)),
        tarpit_ct=g("roles.tarpit.name", "tarpit"),
        tarpit_spool_group=g("defcon.pull_user", "spool"), tarpit_spool_dir=g("defcon.out_dir", "/var/spool/logmon/defcon").rstrip("/"),
        tarpit_env=tarpit_env(cfg, g) if tp else [],
        nat_tarpit=tp["nat"] if tp else [],
        public_defines=[f"define {n:<6} = {a:<18} # {c}" for n, a, c in pub_defs],
        backnet_defines=[f"define {n:<6} = {a}" for n, a in back_defs],
        backnet_bridge=backnet_bridge, backnet_cidr=r("backnet.cidr"),
        backnet_host_octet=last_octet(r("backnet.host_ip")),
        dns_secondaries_set=([
            "# DNS secondaries: [dns] transfer_from + notify_to (Hurricane Electric by default)",
            f"set dns_secondaries {{ type ipv4_addr; flags interval; elements = "
            f"{{ {', '.join(secondaries_dns)} }} }}"] if secondaries_dns else []),
        input_honeynet=inp_honey,
        input_wg_ssh=(f'iifname "{wg_if}" tcp dport 22 accept                    # SSH over WireGuard'
                      if wgf("ssh_to_host") else ""),
        input_wg_ping=(f'iifname "{wg_if}" icmp type echo-request accept         # ping the host over WireGuard'
                       if wgf("ping") else ""),
        input_break_glass=(f"iifname $PUBIF ip saddr {r('admin.home_ip')} ip daddr {host_ip} tcp dport 22 accept"
                           if g("admin.home_ssh_fallback", False) else ""),
        input_ping=(f"iifname $PUBIF ip daddr $IP_WWW icmp type echo-request limit rate {ping}/second accept" if ping else ""),
        telescope_rate=fw("telescope_log_per_sec"), fwd_drop_rate=fw("fwd_drop_log_per_sec"),
        isolate_rate=fw("isolate_log_per_sec"),
        forward_honeynet=fwd_honey, forward_dnat=dnat, forward_wg=fwd_wg, nat_rules=nat + nat_backnet,
        forward_backnet=fwd_backnet,
        input_canary=inp_canary, forward_canary=fwd_canary, canary_ip=r("roles.canary.backnet_ip"),
        **mrules,
    )

    # ---- logging: forward, caps, heartbeat
    fac = [f'$syslogfacility-text == "{f}"' for f in r("logging.forward.facilities")]
    progs = list(g("logging.forward.programs", []))
    progs += [pr["name"] for r_ in mp["roles"] for pr in r_["manifest"]["logging"]["programs"]
              if pr["forward_by_name"] and pr["name"] not in progs]
    if "sshd" in progs:   # SR-04: OpenSSH 10 (Debian 13) logs logins as these, not sshd
        progs += [p for p in ("sshd-session", "sshd-auth") if p not in progs]
    prog = [f'$programname == "{p}"' for p in progs]
    # SR-08: a unit stopped or failed (defcon service-stopped / service-failed); only these two
    # forms of systemd's lines, never its per-minute timer chatter
    prog.append('($programname == "systemd" and (re_match($msg, "^ ?Stopped ") or re_match($msg, ": Failed with result ")))')
    terms = fac + prog
    if not terms:
        raise RenderError("logging.forward: no facilities or programs to forward")
    pairs = [terms[i:i + 2] for i in range(0, len(terms), 2)]
    w = max((len(p[0]) for p in pairs if len(p) == 2), default=0)
    cond = []
    for i, p in enumerate(pairs):
        lead = "if ( " if i == 0 else "  or "
        cond.append(lead + (p[0].ljust(w) + " or " + p[1] if len(p) == 2 else p[0]))
    cond[-1] += " ) then {"
    loc = lambda k: r(f"logging.local.{k}")  # noqa: E731
    hb_hosts = [hostname] + [x for x in roles if x != "logmon"] + \
        [x["name"] for r_, x in munits if r_["manifest"]["logging"]["heartbeat"]]
    expect = dict(g("defcon.expect_hosts", {}))
    for h in hb_hosts:
        expect.setdefault(h, 15)
    silences = sorted(set(expect.values()))
    ri = g("logging.forward.resume_interval_s", 2)
    rim = g("logging.forward.resume_interval_max_s", 30)
    if not isinstance(ri, int) or isinstance(ri, bool) or not (1 <= ri <= 300):
        raise RenderError(f"logging.forward.resume_interval_s must be an integer 1..300 (is {ri!r})")
    if not isinstance(rim, int) or isinstance(rim, bool) or not (1 <= rim <= 3600):
        raise RenderError(f"logging.forward.resume_interval_max_s must be an integer 1..3600 (is {rim!r})")
    if rim < ri:
        raise RenderError(f"logging.forward.resume_interval_max_s ({rim}) must be >= resume_interval_s ({ri})")
    ctx.update(
        forward_condition=cond, queue_max_disk=r("logging.forward.queue_max_disk"),
        resume_interval_s=ri, resume_interval_max_s=rim,
        journal_max_use=loc("journal_max_use"), rotate_files=loc("rotate_files"),
        rotate=loc("rotate"), frequency=loc("frequency"), maxsize=loc("maxsize"),
        compress=["compress", "delaycompress"] if loc("compress") else [],
        logrotate_timer=loc("logrotate_timer"),
        hb_where=f"{hostname} and in {', '.join(hb_hosts[1:])}" if len(hb_hosts) > 1 else hostname,
        hb_silence=f"{silences[0]} min" if len(silences) == 1 else "the per-host limit",
        hb_interval=r("logging.heartbeat.interval"), hb_on_boot=r("logging.heartbeat.on_boot"),
        hb_accuracy=r("logging.heartbeat.accuracy"), hb_message=r("logging.heartbeat.message"),
        hb_minutes=minutes_int(r("logging.heartbeat.interval")),
    )

    # ---- logmon
    srch = [(r("backnet.host_ip"), hostname)]
    srch += sorted(((r(f"roles.{x}.backnet_ip"), x) for x in roles if x != "honey"),
                   key=lambda t: ipaddress.ip_address(t[0]))
    if on("honey"):
        srch.append((r("roles.honey.honeynet_ip"), "honey"))
    srch += sorted(mroles.srchost(mp).items(), key=lambda t: ipaddress.ip_address(t[0]))   # every NIC (question 6)
    srch_lines = [f'    {{ "index": "{a}", "value": "{n}" }}' + ("," if i < len(srch) - 1 else "")
                  for i, (a, n) in enumerate(srch)]
    rr = lambda k: r(f"logging.receive_rotate.{k}")  # noqa: E731
    ctx.update(
        srchost_entries=srch_lines, logmon_src_name="logmon",   # srchost's name for logmon's address
        remote_frequency=rr("frequency"), remote_maxsize=rr("maxsize"), remote_rotate=rr("rotate"),
        remote_compress=["compress", "delaycompress"] if rr("compress") else [],
    )

    # ---- 12-updates: vh-ct-update's settings (docs/design/container-updates.md)
    if g("updates.enabled", True):
        uk = {k: g(f"updates.{k}", v) for k, v in C.UPDATES_DEFAULTS.items()}
        verify = {"www": ["caddy.service", "rsyslog.service", "heartbeat.timer"],
                  "ns": ["named.service", "rsyslog.service", "heartbeat.timer"],
                  "znc": ["znc.service", "rsyslog.service", "heartbeat.timer"],
                  "logmon": ["rsyslog.service", "defcon.service", "defcon-heartbeat.timer"]}
        usettings = {
            # updated in this order, logmon last (decision 9); the decoys are only counted
            "auto": [[x, C.ct_name(cfg, x)] for x in UPDATE_ROLES if x in roles and x != "logmon"] +
                    [[x["name"], x["name"]] for r_, x in munits if x["u"]["updates"]["apt_strategy"] == "auto"] +
                    [[x, C.ct_name(cfg, x)] for x in ("logmon",) if x in roles],
            "decoys": [[x, C.ct_name(cfg, x), rem] for x, rem in (("canary", "manual-refresh"), ("honey", "rebuild-only"))
                       if x in roles] +
                      [[x["name"], x["name"], x["u"]["updates"]["apt_strategy"]] for r_, x in munits
                       if x["u"]["updates"]["apt_strategy"] != "auto"],
            "verify": {**{x: verify[x] for x in UPDATE_ROLES if x in roles},
                       **{x["name"]: x["u"]["verify_units"] + ["rsyslog.service", "heartbeat.timer"]
                          for r_, x in munits if x["u"]["updates"]["apt_strategy"] == "auto"}},
            "caddy_series": "2.6.",   # as 07-roles: www stays on Debian trixie's 2.6
            "logmon": C.ct_name(cfg, "logmon"), "out_dir": r("defcon.out_dir").rstrip("/"),
            **{k: uk[k] for k in ("stale_days", "escalate_days", "decoy_stale_days", "decoy_escalate_days",
                                  "host_reboot_days")},
            # pins outside apt (role manifests, Decision #7): their age is checked every run
            "pin_stale_days": uk["pin_stale_days"],
            "pins": [{"role": u["name"], "pin": a["name"], "version": a["version"], "pinned": a["pinned_date"]}
                     for m in R.discover()[0] if m["name"] in roles or g(f"roles.{m['name']}.enabled", False)
                     for u in R.units(m) for a in u["artefacts"]] +
                    [{"role": u["name"], "pin": i["name"], "version": i["ref"].rsplit("@", 1)[1][:19], "pinned": i["pinned_date"]}
                     for m in R.discover()[0] if m["name"] in roles or g(f"roles.{m['name']}.enabled", False)
                     for u in R.units(m) for i in u["nesting"]["images"]],
        }
        ctx.update(updates_schedule=uk["schedule"], ct_update_settings_json=json.dumps(usettings, sort_keys=True),
                   updates_proxy_line=f'Acquire::http::Proxy "{uk["apt_proxy"]}";' if uk["apt_proxy"] else "")

    # ---- 13-disk: vh-diskcheck's settings (docs/design/disk-alerting.md)
    if g("disk.enabled", True):
        dk = {k: g(f"disk.{k}", v) for k, v in C.DISK_DEFAULTS.items()}
        unit = {"s": 1, "min": 60, "h": 3600, "d": 86400, "w": 604800, "M": 60, "H": 3600, "m": 2592000, "y": 31536000}
        def secs(v, what):
            m = re.fullmatch(r"([0-9]+)\s*([a-zA-Z]+)", str(v).strip())
            if not m or m.group(2) not in unit:
                raise RenderError(f"{what} {v!r}: can't read it as a duration")
            return int(m.group(1)) * unit[m.group(2)]
        sched = str(r("incus.snapshot_schedule")).strip()
        period = {"@hourly": 3600, "@daily": 86400, "@midnight": 86400, "@weekly": 604800}.get(sched, 86400)
        expiry = secs(r("incus.snapshot_expiry"), "incus.snapshot_expiry")
        settings = {k: dk[k] for k in dk if k not in ("enabled", "interval", "overdue_minutes")}
        settings.update(
            pool_dir=f"/var/lib/incus/storage-pools/{pool}", steady_snapshots=max(1, expiry // period),
            snapshot_expiry_days=max(1, expiry // 86400),
            containers={**{x: C.ct_name(cfg, x) for x in roles}, **{x["name"]: x["name"] for r_, x in munits}},
            logmon=C.ct_name(cfg, "logmon"), out_dir=r("defcon.out_dir").rstrip("/"))
        ctx.update(disk_interval=dk["interval"], disk_settings_json=json.dumps(settings, sort_keys=True))

    # ---- 14-integrity: host auditd watches and the nightly AIDE run (security-review.md §2b).
    # Host only: every container's files are watched through its rootfs path (the lab proof:
    # a write from inside an unprivileged container is a host audit record). The key names
    # the tree ("vh-<group>:<where>"), because the record's path is the one the writer saw.
    if g("integrity.enabled", True):
        admin = r("host.admin_user")
        trees = {"host": "/"}
        trees.update({C.ct_name(cfg, x): f"/var/lib/incus/storage-pools/{pool}/containers/{C.ct_name(cfg, x)}/rootfs"
                      for x in ["www", "ns", "znc", "logmon", "canary", "honey"] if x in roles or x in ("logmon", "canary")})
        everywhere = [
            ("keys", ["/root/.ssh", "/etc/ssh"]),
            ("accounts", ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"]),
            ("sudo", ["/etc/sudoers", "/etc/sudoers.d"]),
            ("pam", ["/etc/pam.d", "/etc/security", "/etc/ld.so.preload"]),
            ("units", ["/etc/systemd/system"]),
            ("cron", ["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/var/spool/cron"]),
            ("bin", ["/usr/local/bin", "/usr/local/sbin"]),
            ("rsyslog", ["/etc/rsyslog.conf", "/etc/rsyslog.d"]),
            ("pkg", ["/var/lib/dpkg/status"]),      # SR-08: a package installed or removed
        ]
        host_keys = [f"/home/{admin}/.ssh"] + ([f"/home/{g('viewers.user')}/.ssh"] if g("viewers.user", "") else []) + \
            ([f"/var/lib/{g('backup.pull_user', 'vhbackup')}/.ssh"] if g("backup.enabled", False) else [])
        only = {
            "host": [("keys", host_keys), ("fw", ["/etc/nftables.conf", "/etc/nftables-isolate.nft", "/etc/wireguard"]),
                     ("audit", ["/etc/audit"])],
            C.ct_name(cfg, "logmon"): [("defcon", ["/etc/defcon"])],
        }
        if on("ns"):
            only[C.ct_name(cfg, "ns")] = [("zones", ["/var/lib/bind", "/etc/bind"])]
        rules, watched = [], {}
        for where, root in trees.items():
            pre = "" if root == "/" else root
            for group, paths in everywhere + only.get(where, []):
                key = f"vh-{group}:{where}"
                if len(key) > 31:
                    raise RenderError(f"audit key {key!r} is longer than 31 characters: shorten the container name")
                for path in paths:
                    rules.append(f"-w {pre}{path} -p wa -k {key}")
                    watched.setdefault(where, []).append(path)
        aide_lines = []
        rx = lambda path: re.escape(path).replace("\\/", "/")  # noqa: E731
        for where, root in trees.items():
            pre = "" if root == "/" else root
            for path in watched[where] + ["/usr/bin", "/usr/sbin", "/etc/systemd", "/etc/rsyslog.d"]:
                kind = "VHP" if path == "/etc/wireguard" else "VH"
                aide_lines.append(f"{rx(pre + path)}(/|$) {kind}")
        wgpeers = {p["public_key"]: p["address"] for p in r("wireguard.peers")}
        ctx.update(wgcheck_settings_json=json.dumps({"interface": wg_if, "peers": wgpeers}, sort_keys=True))
        isettings = {"trees": trees, "logmon": C.ct_name(cfg, "logmon"), "out_dir": r("defcon.out_dir").rstrip("/"),
                     "conf": "/etc/aide/vh-aide.conf", "db": "/var/lib/aide/vh-aide.db"}
        # SR-08: the clock set (clock_settime(CLOCK_REALTIME), settimeofday); adjtimex (the time
        # daemons' slewing) is not watched
        rules += ["-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k vh-time:host",
                  "-a always,exit -F arch=b64 -S settimeofday -k vh-time:host"]
        ctx.update(audit_watch_rules="\n".join(dict.fromkeys(rules)), aide_select_lines="\n".join(dict.fromkeys(aide_lines)),
                   aide_time=g("integrity.aide_time", "04:30"), aide_settings_json=json.dumps(isettings, sort_keys=True))

    # ---- defcon
    d = lambda k: r(f"defcon.{k}")          # noqa: E731
    state_dir = d("state_dir").rstrip("/")
    if not state_dir.startswith("/var/lib/") or "/" in state_dir[len("/var/lib/"):]:
        raise RenderError(f"defcon.state_dir {state_dir!r} must be /var/lib/<name> (systemd StateDirectory=)")
    trusted = ([g("admin.home_ip")] if g("admin.home_ip") else []) + [
        str(ipaddress.ip_interface(r("wireguard.address")).network), r("backnet.cidr"), "127.0.0.0/8"
    ] + list(g("defcon.extra_trusted", []))
    secrets = r("secrets.alerts_file")
    # defcon.service runs with ProtectHome=yes and ProtectSystem=strict: the secrets file
    # must be an absolute path it can still read.
    if not secrets.startswith("/") or any(secrets.startswith(p) for p in ("/home/", "/root/", "/run/user/")):
        raise RenderError(f"secrets.alerts_file {secrets!r}: defcon.service (ProtectHome=yes) can't read it there")
    th = dict(d("thresholds"))
    th.setdefault("internal_stale_per_ip_5m", 100)
    thw = max(len(k) for k in th)
    exp_hosts = [x for x in hb_hosts]  # host first, then roles in role order
    # defcon >= 0.5.0: the accounts vanityhost itself creates, with the exact values the
    # creating phase passes to useradd (docs/design/expected-accounts.md). Never hand-kept.
    acc = []   # (host, name, uid_min, uid_max, home, shell, created by)
    if g("viewers.install", True) and g("viewers.user"):
        vu = g("viewers.user")
        acc.append((hostname, vu, 1000, 60000, f"/home/{vu}", "/bin/sh", "09-viewers"))
    if g("backup.enabled", False) and g("backup.pull_user", "vhbackup"):
        pu = g("backup.pull_user", "vhbackup")
        acc.append((hostname, pu, 100, 999, f"/var/lib/{pu}", "/bin/sh", "11-backup"))
    acc.append(("logmon", "defcon", 100, 999, "/nonexistent", "/usr/sbin/nologin", "08-defcon"))
    if g("defcon.pull_authorized_keys_file"):
        acc.append(("logmon", g("defcon.pull_user", "spool"), 100, 999, d("out_dir").rstrip("/"), "/bin/sh", "08-defcon"))
    if on("znc"):
        acc.append(("znc", "znc", 100, 999, r("roles.znc.datadir").rstrip("/"), "/usr/sbin/nologin", "07-roles"))
    for r_, x in munits:   # every manifest role's [[accounts]], in its own container
        for a in x["u"]["accounts"]:
            if a["when_config"] and not g(a["when_config"], False):
                continue
            nm = g(a["name"][7:]) if a["name"].startswith("config:") else a["name"]
            home = g(a["home_key"]) if a["home_key"] else a["home"]
            acc.append((x["name"], nm, a["uid_min"], a["uid_max"], home, a["shell"], f"07-roles: roles/{r_['name']}"))
    acc_lines = []
    for h, n, lo, hi, home, sh, by in acc:
        acc_lines += ["", f"[[expected_accounts]]   # {by}", f'host    = "{h}"', f'name    = "{n}"',
                      f"uid_min = {lo}", f"uid_max = {hi}", f'home    = "{home}"', f'shell   = "{sh}"']
    # the viewer commands (09-viewers: sudoers allows exactly these), shared with manifest()
    vcmds = []
    if g("viewers.install", True):
        vcmds = (["weblog"] if on("www") else []) + ["scopelog"] + (["honeylog"] if on("honey") else []) + ["attackcheck", "defconlog"]
        if on("ns") and g("viewers.dnscheck.enabled", True):
            vcmds.append("dnscheck")
    ctx["viewer_cmds"] = vcmds
    # defcon >= 0.6.0: the sudo vanityhost expects (docs/security-review.md §2a): the admin
    # user anything on the host; each viewer user exactly the viewer commands. Nothing in a
    # container. Any other sudo that runs is DEFCON 2 sudo-unexpected.
    sudo = [(hostname, r("host.admin_user"), [], "01-base: the admin user")]
    if vcmds and g("viewers.user", ""):
        sudo.append((hostname, g("viewers.user"), [f"/usr/local/bin/{n}" for n in vcmds], "09-viewers: sudoers.d/viewers"))
    for h, u, cmds, by in sudo:
        acc_lines += ["", f"[[expected_sudo]]   # {by}", f'host     = "{h}"', f'user     = "{u}"',
                      "commands = " + (toml_wrapped(cmds) if cmds else "[]   # any")]
    grp = [(hostname, r("host.admin_user"), "sudo", "01-base"), ("logmon", "defcon", "adm", "08-defcon")]
    for h, n, gr, by in grp:
        acc_lines += ["", f"[[expected_groups]]   # {by}", f'host  = "{h}"', f'name  = "{n}"', f'group = "{gr}"']
    ctx.update(
        defcon_out_dir=d("out_dir").rstrip("/"), defcon_state_dir=state_dir,
        defcon_state_name=state_dir[len("/var/lib/"):],
        defcon_trusted=toml_list(trusted), defcon_secrets=secrets,
        defcon_internal=toml_list([r("backnet.cidr"), r("honeynet.cidr"),
                                   str(ipaddress.ip_interface(r("wireguard.address")).network)] +
                                  [b["cidr"] for b in mp["bridges"]]),
        defcon_containers=toml_list([r("backnet.cidr"), r("honeynet.cidr")] + [b["cidr"] for b in mp["bridges"]]),
        # the lab: alerts printed to the journal, never sent ([defcon].dry_run)
        defcon_dry_run=" --dry-run" if g("defcon.dry_run", False) else "",
        **{f"defcon_{k}": d(k) for k in ("silence_minutes", "batch_minutes", "suppress_hours",
                                         "d2_repeat_minutes", "d2_escalate_minutes",
                                         "d1_repeat_minutes", "ack_poll_seconds", "keep_days")},
        defcon_honey_out_ignore_ports=toml_list(d("honey_out_ignore_ports")),
        # 0.7.1 (SR-33): "host:program" entries are ignored only from that host (0.8.2: the
        # honeypot's quarantine is log-forgery, never ignored)
        defcon_ignore_programs=toml_wrapped(g("defcon.ignore_programs", list(DEFCON_IGNORE_PROGRAMS)) +
            # Decision #5: a manifest role's ignored programs, only from its own containers
            [f"{x['name']}:{pr['name']}" for r_, x in munits for pr in r_["manifest"]["logging"]["programs"]
             if pr["disposition"] == "ignored"]),
        # 0.7.1: logmon's own source name (SR-33: only its defcon lines are dropped) and the
        # container bridges (SR-34: an IPv6 FWD-DROP from one is a container)
        defcon_self_name=C.ct_name(cfg, "logmon"),
        defcon_bridges=toml_list([backnet_bridge] + ([honey_bridge] if on("honey") else []) + [b["name"] for b in mp["bridges"]]),
        # 11-backup: the pull user's completed sessions are the pulls (defcon >= 0.4.4)
        defcon_backup=[
            "# backup-overdue: no completed pull by this user for this long (defcon >= 0.4.4)",
            f'backup_pull_user     = "{g("backup.pull_user", "vhbackup")}"',
            f"backup_overdue_hours = {g('backup.overdue_hours', 36)}",
        ] if g("backup.enabled", False) else "",
        defcon_attack_paths="attack_paths = " + toml_wrapped(d("attack_paths")),
        defcon_crawlers="crawlers = " + toml_wrapped(d("crawlers")),
        defcon_thresholds=[f"{k:<{thw}} = {v}" for k, v in th.items()],
        defcon_expect_hosts=[f"{h:<5} = {expect[h]}" for h in exp_hosts],
        defcon_expected_accounts=acc_lines,
        # 0.5.0: the host's log-source name (the only source a disk CLEAR is accepted from)
        # and disk-check-overdue (13-disk installed: [disk].enabled)
        defcon_host_name=hostname,
        defcon_canary_name=C.ct_name(cfg, "canary"),   # 0.8.2: the internal canary's source name
        # 0.8.1: trusted program names bound to their senders (the config's container names)
        defcon_program_sources=[f'{k:<16} = {toml_list(v)}' for k, v in program_sources(cfg, on, mp)],
        defcon_disk_overdue=g("disk.overdue_minutes", 60) if g("disk.enabled", True) else 0,
        defcon_updates_overdue=g("updates.overdue_hours", 36) if g("updates.enabled", True) else 0,
        defcon_aide_overdue=g("integrity.overdue_hours", 26) if g("integrity.enabled", True) else 0,
        defcon_memory_max=r("defcon.service.memory_max"), defcon_cpu_quota=r("defcon.service.cpu_quota"),
        defcon_restart_sec=r("defcon.service.restart_sec"),
        dhb_interval=r("defcon.heartbeat.interval"), dhb_on_boot=r("defcon.heartbeat.on_boot"),
        dhb_accuracy=r("defcon.heartbeat.accuracy"),
        dhb_minutes=minutes_int(r("defcon.heartbeat.interval")),
    )

    # ---- ns
    if on("ns"):
        ns = lambda k: r(f"dns.{k}")        # noqa: E731
        pad = lambda v: str(v).ljust(10)    # noqa: E731
        apex = ([f"IN A    {r('roles.www.public_ip')}"] if on("www") else [])
        apex += [f"IN MX   {m['pref']:<2} {m['host']}" for m in g("dns.mail.mx", [])]
        if g("dns.mail.spf"):
            apex.append(f'IN TXT  "{ns("mail.spf")}"')
        apex += [f'IN CAA  0 issue "{c}"' for c in g("dns.caa.issue", [])]
        names = []
        if g("dns.mail.dmarc"):
            names.append(("_dmarc", f'IN TXT  "{ns("mail.dmarc")}"'))
        canon = g("site.canonical", "")
        if on("www") and canon:
            names.append((canon, f"IN A    {r('roles.www.public_ip')}"))
        if g("dns.host_name"):
            names.append((ns("host_name"), f"IN A    {host_ip}"))
        if on("honey") and g("roles.honey.dns_name"):
            names.append((r("roles.honey.dns_name"), f"IN A    {r('roles.honey.public_ip')}"))
        names.append((ns("primary_ns_name"), f"IN A    {r('roles.ns.public_ip')}"))
        logging = [f"channel to_syslog {{ syslog {ns('syslog_facility')}; severity info; }};"]
        if not ns("log_queries"):
            logging.append("category queries  { null; };")
        logging += ["category security { to_syslog; };", "category xfer-out { to_syslog; };",
                    "category lame-servers { null; };"]
        opts = [f"recursion {yn(ns('recursion'))};", "allow-query { any; };",
                "allow-transfer { secondaries; };",
                f"also-notify    {bind_list(ns('notify_to'))};", "notify explicit;"]
        if ns("hide_version"):
            opts += ['version "none";', "hostname none;"]
        if ns("rate_limit_rps"):
            opts.append(f"rate-limit {{ responses-per-second {ns('rate_limit_rps')}; }};")
        ctx.update(
            zone_file=f"/var/lib/bind/db.{domain}", ttl=ns("ttl"), soa_mname=ns("soa_mname"),
            soa_rname=rname(ns("soa_contact")), serial=pad(serial), soa_refresh=pad(ns("soa_refresh")),
            soa_retry=pad(ns("soa_retry")), soa_expire=pad(ns("soa_expire")),
            soa_negative=f"{ns('soa_negative_ttl')} )".ljust(10),
            ns_records=[f"IN NS   {x}" for x in ns("ns_records")], apex_records=apex,
            name_records=[f"{n:<7} {rec}" for n, rec in names] + list(g("dns.extra", [])),
            transfer_acl=bind_list(ns("transfer_from")), ns_ip=r("roles.ns.backnet_ip"),
            listen_v6="any" if ns("listen_ipv6") else "none", named_options=opts, named_logging=logging,
        )

    # ---- www
    if on("www"):
        s = lambda k: r(f"site.{k}")        # noqa: E731
        canon = g("site.canonical", "")
        site_name = f"{canon}.{domain}" if canon else domain
        # the apex's 301 carries the same headers as the site (and no Server header when
        # strip_server_header): 2026-12-16, neon's review finding 6
        apex_block = ([f"{domain} {{", f"\tredir https://{site_name}{{uri}} permanent", "\timport security_headers",
                       "\timport access_log", "}", ""]
                      if canon and g("site.apex_redirect", True) else [])
        headers = [f"{k} {json.dumps(v)}" for k, v in g("site.headers", {}).items()]
        if g("site.strip_server_header", False):
            headers.append("-Server")
        csp = g("site.svg.content_security_policy", "")
        ctx.update(
            acme_email=s("acme_email"), apex_block=apex_block, site_name=site_name,
            caddy_tls=caddy_tls(g("site.tls", "acme")),
            web_root=s("web_root"), encode=" ".join(s("encode")), site_headers=headers,
            svg_rules=["@svg path *.svg", f"header @svg Content-Security-Policy {json.dumps(csp)}"] if csp else [],
            access_log=s("access_log.path"), caddy_access_log=s("access_log.path"),
            roll_size=s("access_log.roll_size"),
            roll_keep=s("access_log.roll_keep"),
        )

    # ---- znc
    if on("znc"):
        ctx["znc_datadir"] = r("roles.znc.datadir")

    # ---- honey
    if on("honey"):
        ctx.update(honey_node_id=r("honey.node_id"), honey_dir=r("honey.install_dir"),
                   honey_log=r("honey.log_file"), opencanary_log=r("honey.log_file"),
                   honey_public_octet=last_octet(r("roles.honey.public_ip")),
                   honeycreds=HONEYCREDS_PLACEHOLDER)
        svc = {str(s["port"]): n for n, s in g("honey.services", {}).items() if s.get("enabled")}
        ctx["honey_port_names"] = "{" + ",".join(f'"{p}":"{svc[p]}"' for p in sorted(svc, key=int)) + "}"

    # ---- canary (required)
    cs = lambda k: r(f"canary.{k}")          # noqa: E731
    ctx.update(honey_dir=r("honey.install_dir"),   # the OpenCanary install, shared with honey
               canary_node_id=cs("node_id"), canary_log=cs("log_file"), canary_share=cs("smb_share"),
               canary_workgroup=cs("smb_workgroup"), canary_netbios=cs("smb_netbios_name"),
               canary_server_string=g("canary.smb_server_string", "File Server"))

    # ---- viewers
    if viewers:
        ctx.update(
            default_lines=vw("default_lines"), ac_minutes=vw("attackcheck_default_minutes"),
            ac_web_tail=vw("attackcheck_web_tail_lines"), ac_honey_tail=vw("attackcheck_honey_tail_lines"),
            ac_sample=vw("attackcheck_bandwidth_sample"), weblog_uri_width=vw("weblog_uri_width"),
            weblog_ua_width=vw("weblog_ua_width"),
        )
        if on("ns") and g("viewers.dnscheck.enabled", True):
            ctx.update(ns_ip=r("roles.ns.backnet_ip"), dns_stale_min=vw("dnscheck.stale_minutes"),
                       dns_interval=vw("dnscheck.timer_interval"), dns_on_boot=vw("dnscheck.timer_on_boot"),
                       dns_accuracy=g("viewers.dnscheck.timer_accuracy", "1min"),
                       dns_minutes=minutes_int(vw("dnscheck.timer_interval")))

    # ---- ctinit
    shell = g("host.admin_shell", "")
    if shell:
        dots = g("host.admin_dotfiles", [])
        ctx.update(admin_shell=shell,
                   dotfile_names=" ".join(os.path.basename(f) for f in dots) or "no dotfiles",
                   dotfile_pushes=[f'incus file push {f} "$c/root/{os.path.basename(f)}"' for f in dots])
    ctx["_mplan"] = mp
    return ctx, roles


def caddy_tls(mode):
    """[site].tls: "acme" (public certificates, Caddy's default: no line) or "internal"
    (Caddy's own local CA via the global `local_certs`: no ACME server is ever contacted;
    for the lab, whose names point at production)."""
    if mode == "acme":
        return []
    if mode == "internal":
        return ["local_certs"]
    raise SystemExit(f'render: [site].tls must be "acme" or "internal", not {mode!r}')


# ---------------------------------------------------------------------------
# manifest: (target, install path, template, mode)
# ---------------------------------------------------------------------------
def manifest(cfg, ctx, roles):
    g = lambda k, d=None: C.opt(cfg, k, d)  # noqa: E731
    on = lambda role: role in roles         # noqa: E731
    m = []
    add = lambda t, path, src, mode="0644": m.append((t, path, src, mode))  # noqa: E731

    def common(t, forward=True, heartbeat=True):
        if forward:
            add(t, "/etc/rsyslog.d/50-forward.conf", "common/etc/rsyslog.d/50-forward.conf")
        if heartbeat:
            add(t, "/etc/systemd/system/heartbeat.service", "common/etc/systemd/system/heartbeat.service")
            add(t, "/etc/systemd/system/heartbeat.timer", "common/etc/systemd/system/heartbeat.timer")
        add(t, "/etc/systemd/journald.conf.d/size.conf", "common/etc/systemd/journald.conf.d/size.conf")
        if t != "host":   # containers: no LLMNR/mDNS probes between them (FWD-DROP noise)
            add(t, "/etc/systemd/resolved.conf.d/50-local.conf",
                "common/etc/systemd/resolved.conf.d/50-local.conf")
            # Decision 59 (2026-12-13, Option B): global drop-in sorting after zzz-lxc-service.conf
            add(t, "/etc/systemd/system/service.d/zzzz-nnp.conf",
                "common/etc/systemd/system/service.d/zzzz-nnp.conf")
        add(t, "/etc/logrotate.d/rsyslog", "common/etc/logrotate.d/rsyslog")
        if t != "host":   # Debian's rsyslog.service sets NoNewPrivileges; the lxc generator undoes it (2026-12-11)
            add(t, "/etc/systemd/system/rsyslog.service.d/zzzz-sandbox.conf", "common/etc/systemd/system/sandbox.d/zzzz-sandbox.conf")
        add(t, "/etc/systemd/system/logrotate.timer.d/hourly.conf",
            "common/etc/systemd/system/logrotate.timer.d/hourly.conf")

    h = "host"
    add(h, "/etc/ssh/sshd_config.d/10-hardening.conf", "host/etc/ssh/sshd_config.d/10-hardening.conf")
    if ctx["sysctl_lines"]:
        add(h, "/etc/sysctl.d/90-quic.conf", "host/etc/sysctl.d/90-quic.conf")
    add(h, "/etc/network/interfaces", "host/etc/network/interfaces")
    add(h, "/etc/apt/apt.conf.d/20auto-upgrades", "host/etc/apt/apt.conf.d/20auto-upgrades")
    add(h, f"/etc/wireguard/{ctx['wg_if']}.conf", "host/etc/wireguard/wg.conf", "0600")
    add(h, f"/etc/systemd/system/wg-quick@{ctx['wg_if']}.service.d/vanityhost.conf",
        "host/etc/systemd/system/wg-quick.service.d/vanityhost.conf")
    add(h, "/etc/nftables.conf", "host/etc/nftables.conf", "0755")
    add(h, "/etc/nftables-isolate.nft", "host/etc/nftables-isolate.nft")
    add(h, "/etc/modules-load.d/vanityhost.conf", "host/etc/modules-load.d/vanityhost.conf")
    add(h, "/etc/systemd/system/nftables.service.d/vanityhost.conf",
        "host/etc/systemd/system/nftables.service.d/vanityhost.conf")
    if g("host.admin_shell", ""):
        add(h, "/usr/local/bin/ctinit", "host/usr/local/bin/ctinit", "0755")
    if g("viewers.install", True):
        names = list(ctx["viewer_cmds"])
        if "dnscheck" in names:
            add(h, "/etc/systemd/system/dnscheck.service", "host/etc/systemd/system/dnscheck.service")
            add(h, "/etc/systemd/system/dnscheck.timer", "host/etc/systemd/system/dnscheck.timer")
        for n in names:
            add(h, f"/usr/local/bin/{n}", f"host/usr/local/bin/{n}", "0755")
        paths = ", ".join(f"/usr/local/bin/{n}" for n in names)
        vu = g("viewers.user", "")
        if vu:
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", vu) or vu in ("root", g("host.admin_user")):
                raise RenderError(f"viewers.user {vu!r}: a new, plain user name (not root, not the admin user)")
            ctx.update(viewer_user=vu, viewer_names=" ".join(names))
            add(h, "/usr/local/bin/vh-view", "host/usr/local/bin/vh-view", "0755")
        if g("viewers.passwordless_sudo", False) or vu:
            ctx["admin_sudo_line"] = (f"{g('host.admin_user')} ALL=(root) NOPASSWD: {paths}"
                                      if g("viewers.passwordless_sudo", False) else "")
            ctx["viewer_sudo_lines"] = ([
                "# the restricted viewer user: its only command is /usr/local/bin/vh-view (forced in",
                "# authorized_keys), which validates the request and runs one of these (09-viewers)",
                # SR-25: explicit defaults, and dnscheck without arguments (vh-view never passes
                # any; --syslog is the timer's, as root)
                f'Defaults:{vu} env_reset, secure_path="/usr/sbin:/usr/bin:/sbin:/bin", !mail_badpass',
                f"{vu} ALL=(root) NOPASSWD: " + ", ".join(
                    f"/usr/local/bin/{n}" + (' ""' if n == "dnscheck" else "") for n in names)] if vu else [])
            add(h, "/etc/sudoers.d/viewers", "host/etc/sudoers.d/viewers", "0440")
        ctx["ac_web"] = fill(tpl("_parts/attackcheck-web.sh"), ctx, "attackcheck-web").rstrip("\n") if on("www") else ""
        ctx["ac_honey"] = fill(tpl("_parts/attackcheck-honey.sh"), ctx, "attackcheck-honey").rstrip("\n") if on("honey") else ""
    if g("disk.enabled", True):
        # 13-disk: vh-diskcheck (docs/design/disk-alerting.md); its settings in disk.json (build())
        add(h, "/usr/local/sbin/vh-diskcheck", "host/usr/local/sbin/vh-diskcheck", "0755")
        add(h, "/etc/vanityhost/disk.json", "host/etc/vanityhost/disk.json")
        add(h, "/etc/systemd/system/vh-diskcheck.service", "host/etc/systemd/system/vh-diskcheck.service")
        add(h, "/etc/systemd/system/vh-diskcheck.timer", "host/etc/systemd/system/vh-diskcheck.timer")
    if g("integrity.enabled", True):
        # 14-integrity: auditd rules and plugin, the audit-line filter, AIDE (security-review.md §2b)
        add(h, "/etc/audit/rules.d/50-vanityhost.rules", "host/etc/audit/rules.d/50-vanityhost.rules", "0640")
        add(h, "/etc/audit/plugins.d/syslog.conf", "host/etc/audit/plugins.d/syslog.conf", "0640")
        add(h, "/etc/rsyslog.d/40-audit.conf", "host/etc/rsyslog.d/40-audit.conf")
        add(h, "/etc/apt/apt.conf.d/50vh-phase", "host/etc/apt/apt.conf.d/50vh-phase")
        add(h, "/etc/aide/vh-aide.conf", "host/etc/aide/vh-aide.conf", "0600")
        add(h, "/etc/vanityhost/aide.json", "host/etc/vanityhost/aide.json")
        add(h, "/usr/local/sbin/vh-aide", "host/usr/local/sbin/vh-aide", "0755")
        add(h, "/etc/systemd/system/vh-aide.service", "host/etc/systemd/system/vh-aide.service")
        add(h, "/etc/systemd/system/vh-aide.timer", "host/etc/systemd/system/vh-aide.timer")
        # SR-08: Incus lifecycle events and the WireGuard peer check
        add(h, "/usr/local/sbin/vh-incus-events", "host/usr/local/sbin/vh-incus-events", "0755")
        add(h, "/etc/systemd/system/vh-incus-events.service", "host/etc/systemd/system/vh-incus-events.service")
        add(h, "/usr/local/sbin/vh-wgcheck", "host/usr/local/sbin/vh-wgcheck", "0755")
        add(h, "/etc/vanityhost/wgcheck.json", "host/etc/vanityhost/wgcheck.json", "0600")
        add(h, "/etc/systemd/system/vh-wgcheck.service", "host/etc/systemd/system/vh-wgcheck.service")
        add(h, "/etc/systemd/system/vh-wgcheck.timer", "host/etc/systemd/system/vh-wgcheck.timer")
    if ctx.get("tarpit_on"):
        # the tarpit's rotation (addendum 8 §1): installed by 03-firewall with the rules it feeds
        add(h, "/etc/vanityhost/tarpit-ports.env", "host/etc/vanityhost/tarpit-ports.env", "0644")
        add(h, "/etc/vanityhost/tarpit-ports.default.nft", "host/etc/vanityhost/tarpit-ports.default.nft", "0644")
        add(h, "/usr/local/lib/vanityhost/tarpit-ports", "host/usr/local/lib/vanityhost/tarpit-ports", "0755")
        add(h, "/usr/local/sbin/vh-tarpit-rotate", "host/usr/local/sbin/vh-tarpit-rotate", "0755")
        add(h, "/etc/systemd/system/vh-tarpit-rotate.service", "host/etc/systemd/system/vh-tarpit-rotate.service")
        add(h, "/etc/systemd/system/vh-tarpit-rotate.timer", "host/etc/systemd/system/vh-tarpit-rotate.timer")
    if g("backup.enabled", False):
        # 11-backup: the nightly export (docs/design/backup.md); its settings in backup.env
        ctx.update(backup_schedule=g("backup.schedule", "02:30"),
                   backup_roles_json=json.dumps(mroles.backup_roles(ctx["_mplan"], cfg), indent=1, sort_keys=True))
        add(h, "/etc/vanityhost/backup-roles.json", "host/etc/vanityhost/backup-roles.json")
        add(h, "/usr/local/sbin/vh-backup-roles", "host/usr/local/sbin/vh-backup-roles", "0755")
        add(h, "/usr/local/sbin/vh-untar", "host/usr/local/sbin/vh-untar", "0755")   # 2026-12-16: the containers' streams
        add(h, "/usr/local/sbin/vh-backup-export", "host/usr/local/sbin/vh-backup-export", "0755")
        add(h, "/usr/local/sbin/vh-backup-serve", "host/usr/local/sbin/vh-backup-serve", "0755")
        add(h, "/etc/systemd/system/vh-backup-export.service", "host/etc/systemd/system/vh-backup-export.service")
        add(h, "/etc/systemd/system/vh-backup-export.timer", "host/etc/systemd/system/vh-backup-export.timer")
    common(h)

    if on("www"):
        add("www", "/etc/caddy/Caddyfile", "www/etc/caddy/Caddyfile")
        add("www", "/etc/rsyslog.d/40-caddy.conf", "www/etc/rsyslog.d/40-caddy.conf")
        add("www", "/etc/systemd/system/caddy.service.d/zzzz-sandbox.conf", "common/etc/systemd/system/sandbox.d/zzzz-sandbox.conf")   # 2026-12-11
        common("www")
    if on("ns"):
        add("ns", ctx["zone_file"], "ns/var/lib/bind/db.zone")
        add("ns", "/etc/bind/named.conf.local", "ns/etc/bind/named.conf.local")
        add("ns", "/etc/bind/named.conf.options", "ns/etc/bind/named.conf.options")
        add("ns", "/etc/systemd/system/named.service.d/zzzz-sandbox.conf", "common/etc/systemd/system/sandbox.d/zzzz-sandbox.conf")   # 2026-12-11
        common("ns")
    if on("znc"):
        add("znc", "/etc/systemd/system/znc.service", "znc/etc/systemd/system/znc.service")
        add("znc", "/etc/systemd/system/znc.service.d/zzzz-sandbox.conf", "common/etc/systemd/system/sandbox.d/zzzz-sandbox.conf")
        common("znc")
    cn = "canary"
    add(cn, "/etc/opencanaryd/opencanary.conf", "canary/etc/opencanaryd/opencanary.conf")
    add(cn, "/etc/systemd/system/opencanary.service", "honey/etc/systemd/system/opencanary.service")
    add(cn, "/etc/rsyslog.d/40-opencanary.conf", "canary/etc/rsyslog.d/40-opencanary.conf")
    add(cn, "/etc/rsyslog.d/30-samba-audit.conf", "canary/etc/rsyslog.d/30-samba-audit.conf")
    add(cn, "/etc/samba/smb.conf", "canary/etc/samba/smb.conf")
    common(cn)
    if on("honey"):
        add("honey", "/etc/opencanaryd/opencanary.conf", "honey/etc/opencanaryd/opencanary.conf")
        add("honey", "/etc/systemd/system/opencanary.service", "honey/etc/systemd/system/opencanary.service")
        add("honey", "/etc/rsyslog.d/40-opencanary.conf", "honey/etc/rsyslog.d/40-opencanary.conf")
        common("honey")
    lm = "logmon"
    add(lm, "/etc/rsyslog.d/10-receive.conf", "logmon/etc/rsyslog.d/10-receive.conf")
    add(lm, "/etc/rsyslog.d/20-local.conf", "logmon/etc/rsyslog.d/20-local.conf")
    add(lm, "/etc/rsyslog.d/srchost.json", "logmon/etc/rsyslog.d/srchost.json")
    add(lm, "/etc/systemd/system/rsyslog.service.d/vanityhost.conf",
        "logmon/etc/systemd/system/rsyslog.service.d/vanityhost.conf")
    add(lm, "/etc/logrotate.d/remote", "logmon/etc/logrotate.d/remote")
    add(lm, "/etc/defcon/defcon.toml", "logmon/etc/defcon/defcon.toml")
    add(lm, "/etc/systemd/system/defcon.service", "logmon/etc/systemd/system/defcon.service")
    # the image's lxc generator turns NoNewPrivileges off for every service; the drop-in puts
    # the unit's own setting back (2026-12-10, fix set 2026-12-10-nnp)
    add(lm, "/etc/systemd/system/defcon.service.d/zzzz-sandbox.conf", "common/etc/systemd/system/sandbox.d/zzzz-sandbox.conf")
    add(lm, "/usr/local/bin/defcon-heartbeat", "logmon/usr/local/bin/defcon-heartbeat", "0755")
    if ctx.get("tarpit_on"):
        # the tarpit's lines for vh-digest (addendum 8 §1, neon's §3.4)
        add(lm, "/usr/local/bin/vh-tarpit-spool", "logmon/usr/local/bin/vh-tarpit-spool", "0755")
        add(lm, "/etc/systemd/system/vh-tarpit-spool.service", "logmon/etc/systemd/system/vh-tarpit-spool.service")
        add(lm, "/etc/systemd/system/vh-tarpit-spool.service.d/zzzz-sandbox.conf",
            "logmon/etc/systemd/system/vh-tarpit-spool.service.d/zzzz-sandbox.conf")
        add(lm, "/etc/systemd/system/vh-tarpit-spool.timer", "logmon/etc/systemd/system/vh-tarpit-spool.timer")
    add(lm, "/etc/systemd/system/defcon-heartbeat.service", "logmon/etc/systemd/system/defcon-heartbeat.service")
    add(lm, "/etc/systemd/system/defcon-heartbeat.timer", "logmon/etc/systemd/system/defcon-heartbeat.timer")
    common(lm, forward=False, heartbeat=False)  # logmon receives; crash's dead-man watches it
    if g("updates.enabled", True):
        # 12-updates (docs/design/container-updates.md): Debian-security unattended-upgrades in
        # the backnet service containers; the host timer drives them (settings in build())
        for t in UPDATE_ROLES:
            if on(t):
                add(t, "/etc/apt/apt.conf.d/52security-only", "updates/etc/apt/apt.conf.d/52security-only")
                if g("updates.needrestart", True):
                    add(t, "/etc/needrestart/conf.d/50-auto.conf", "updates/etc/needrestart/conf.d/50-auto.conf")
        add(h, "/usr/local/sbin/vh-ct-update", "host/usr/local/sbin/vh-ct-update", "0755")
        add(h, "/etc/vanityhost/ct-update.json", "host/etc/vanityhost/ct-update.json")
        add(h, "/etc/systemd/system/vh-ct-update.service", "host/etc/systemd/system/vh-ct-update.service")
        add(h, "/etc/systemd/system/vh-ct-update.timer", "host/etc/systemd/system/vh-ct-update.timer")

    # manifest roles: per container the common files, the update drop-ins, and the role's own
    # templates: roles/<r>/templates/<path> (one container) or roles/<r>/templates/<suffix>/<path>
    # ("primary" for the unsuffixed one) with [[containers]]; templates/host/ is the host's (viewers:
    # not built yet). A role key is @@{<key>} in its templates (it may not shadow a global name).
    mctx = ctx.setdefault("_mrole_ctx", {})
    for r_ in ctx["_mplan"]["roles"]:
        mf = r_["manifest"]
        multi = mf.get("containers") is not None
        # TOML-correct values (bool true/false, lists inline arrays): role templates are mostly TOML
        keys = {k.split(".", 1)[1]: toml_value(v) for k, v in r_["vals"].items()}
        clash = sorted(set(keys) & set(ctx))
        if clash:
            raise RenderError(f"roles/{r_['name']}: config keys {clash} shadow global template names: rename them")
        for x in r_["units"]:
            t = x["name"]
            common(t, forward=mf["logging"]["forward"], heartbeat=mf["logging"]["heartbeat"])
            if g("updates.enabled", True) and x["u"]["updates"]["apt_strategy"] in ("auto", "manual-refresh"):
                add(t, "/etc/apt/apt.conf.d/52security-only", "updates/etc/apt/apt.conf.d/52security-only")
                if g("updates.needrestart", True):
                    add(t, "/etc/needrestart/conf.d/50-auto.conf", "updates/etc/needrestart/conf.d/50-auto.conf")
            mctx[t] = dict(keys, role=r_["name"], ROLE=r_["name"].upper(), ct_name=t)
            # the image's lxc generator turns NoNewPrivileges off for every service: a strict
            # unit gets it back, in a drop-in sorting after the generator's zzz-lxc-service.conf
            if x["u"]["sandbox"]["systemd_profile"] == "strict":
                for svc in x["u"]["verify_units"]:
                    if svc.endswith(".service"):
                        add(t, f"/etc/systemd/system/{svc}.d/zzzz-sandbox.conf",
                            "common/etc/systemd/system/sandbox.d/zzzz-sandbox.conf")
            tdir = os.path.join(R.ROOT, "roles", r_["name"], "templates")
            if multi:
                tdir = os.path.join(tdir, x["suffix"] or "primary")
            if not os.path.isdir(tdir):
                continue
            for dp, dns, fns in os.walk(tdir):
                dns[:] = sorted(d_ for d_ in dns if not (dp == tdir and d_ == "host") and
                                not (not multi and dp == tdir and d_ in ("primary",)))
                for fn in sorted(fns):
                    full = os.path.join(dp, fn)
                    rel = "/" + os.path.relpath(full, tdir)
                    if "@@{" in rel:
                        raise RenderError(f"{full}: an unfilled name (tools/new-role fills @@{{role}})")
                    mode = "0755" if re.match(r"^/usr/(local/)?s?bin/", rel) else "0644"
                    add(t, rel, os.path.relpath(full, TEMPLATES), mode)
    return m


# ---------------------------------------------------------------------------
# post-render rewrites and checks
# ---------------------------------------------------------------------------
def opencanary_services(text, cfg, section="honey"):
    """Set "<svc>.<key>" values from [<section>.services.<svc>]; refuse keys the file lacks.
    For the canary every listed service is also switched on ("<svc>.enabled": true; its
    template has every module off), and smb's port is Samba's (445), not an OpenCanary key."""
    for svc, keys in C.opt(cfg, f"{section}.services", {}).items():
        keys = dict(keys)
        if section == "canary":
            keys["enabled"] = True
            if svc == "smb":
                keys.pop("port", None)
        for k, v in keys.items():
            pat = re.compile(rf'^(\s*"{re.escape(svc)}\.{re.escape(k)}"\s*:\s*)(.*?)(,?)$', re.M)
            if not pat.search(text):
                raise RenderError(f"{section}.services.{svc}.{k}: no such key in opencanary.conf")
            text = pat.sub(lambda m: m.group(1) + json.dumps(v) + m.group(3), text, count=1)
    listed = set(C.opt(cfg, f"{section}.services", {}))
    if section == "honey":
        # the config's list is the whole set: a module the template has on but the config
        # doesn't list (tools/new-config writes only the drawn profile) is switched off
        text = re.sub(r'^(\s*"([a-z0-9]+)\.enabled"\s*:\s*)true(,?)$',
                      lambda m: m.group(0) if m.group(2) in listed else m.group(1) + "false" + m.group(3),
                      text, flags=re.M)
    # OpenCanary refuses to start when two modules share a port, disabled ones included
    # ("More than one service uses this port"): move a disabled module off a port in use
    on = set(re.findall(r'^\s*"([a-z0-9]+)\.enabled"\s*:\s*true', text, re.M))
    port_re = re.compile(r'^(\s*"([a-z0-9]+)\.port"\s*:\s*)(\d+)(,?)$', re.M)
    used = {int(m.group(3)) for m in port_re.finditer(text) if m.group(2) in on}

    def move(m):
        if m.group(2) in on or int(m.group(3)) not in used:
            return m.group(0)
        p = int(m.group(3))
        while p in used:
            p = p + 10000 if p + 10000 < 65536 else p + 1
        used.add(p)
        return f"{m.group(1)}{p}{m.group(4)}"
    return port_re.sub(move, text)


# ---------------------------------------------------------------------------
# neutral mode (configs made by tools/new-config, marked by a [generated] table): files for
# the containers an attacker might reach carry no comments, and no word that gives a role or
# the product away. logmon (the trust anchor) and the host keep theirs.
# ---------------------------------------------------------------------------
GIVEAWAY = re.compile(r"honey|canary|logmon|vanityhost", re.I)
DECOY_SOFTWARE = re.compile(r"opencanaryd?|honeycreds", re.I)   # the decoys' own software and its keys, inside them only
COMMENT = re.compile(r"^\s*(#(?!!|clear |include )|;|//)")  # apt.conf's #clear/#include are directives


def neutral(cfg):
    return isinstance(cfg.get("generated"), dict)


def neutralise(target, path, text):
    """Strip full-line comments (keeping a #! line) from a container file; then refuse any
    giveaway word left in its path or content (the decoys may name their own software)."""
    lines = [l for i, l in enumerate(text.split("\n")) if not COMMENT.match(l) or (i == 0 and l.startswith("#!"))]
    text = "\n".join(lines)
    for where, s in (("path", path), ("content", text)):
        if target in ("honey", "canary"):
            s = DECOY_SOFTWARE.sub("", s)
        m = GIVEAWAY.search(s)
        if m:
            raise RenderError(f"neutral config: {target}:{path} {where} still says {m.group(0)!r}")
    return text


def validate(path, text):
    if path.endswith(".json") or path.endswith("/opencanary.conf"):
        json.loads(text)
    elif path.endswith(".toml"):
        tomllib.loads(text)


def main(argv):
    args = argv[1:]
    serial = None
    if len(args) >= 2 and args[0] == "--serial":
        serial, args = args[1], args[2:]
        if not re.fullmatch(r"\d{10}", serial):
            sys.exit("render: --serial wants YYYYMMDDNN")
    if len(args) != 2:
        sys.exit(__doc__)
    cfg_path, out = args
    serial = serial or datetime.date.today().strftime("%Y%m%d") + "01"
    cfg = C.load(cfg_path)
    if os.path.exists(out) and os.listdir(out):
        sys.exit(f"render: {out} is not empty")
    try:
        ctx, roles = build(cfg, serial)
        items = manifest(cfg, ctx, roles)
        mp = ctx.pop("_mplan")
        mctx = ctx.pop("_mrole_ctx", {})
        rendered = []
        for target, path, src, mode in items:
            text = fill(tpl(src), {**ctx, **mctx.get(target, {})}, src)
            if src.endswith("/opencanary.conf"):
                text = opencanary_services(text, cfg, "canary" if src.startswith("canary/") else "honey")
            if neutral(cfg) and target not in ("host", "logmon"):
                text = neutralise(target, path, text)
            validate(path, text)
            leftover = re.search(r"@@\{?[a-z_]*\}?", text)
            if leftover:
                raise RenderError(f"{src}: unexpanded {leftover.group(0)}")
            rendered.append((target, path, src, mode, text))
        # role manifests (docs/design/role-template.md): an invalid one fails the render; the
        # enabled roles' manifests go to roles-check.json for 10-selftest (tests/passive/65-roles.sh)
        rms, rerrs = R.discover()
        if rerrs:
            raise RenderError("role manifests: " + "; ".join(rerrs))
        # each unit with its container's name as installed ([roles.<n>].name and the suffix)
        cts = {(r_["name"], x["suffix"]): x["name"] for r_ in mp["roles"] for x in r_["units"]}
        roles_check = {"schema_version": 2, "roles": [
            dict(m, units=[dict(u, ct=cts.get((m["name"], u["suffix"]), R.ct_name(m["name"], u["suffix"]))) for u in R.units(m)])
            for m in rms if C.opt(cfg, f"roles.{m['name']}.enabled", False)]}
    except C.Missing as e:
        print(f"render: required key {e} is missing", file=sys.stderr)
        return 2
    except (RenderError, ValueError) as e:
        print(f"render: {e}", file=sys.stderr)
        return 1
    os.makedirs(out, mode=0o700, exist_ok=True)
    os.chmod(out, 0o700)
    with open(os.path.join(out, "MANIFEST.tsv"), "w", encoding="utf-8") as mf:
        for target, path, src, mode, text in rendered:
            dest = os.path.join(out, target, path.lstrip("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(dest, int(mode, 8) & 0o700 | 0o400)  # owner-only locally; MANIFEST has the real mode
            mf.write(f"{target}\t{path}\t{mode}\t{src}\n")
    with open(os.path.join(out, "roles-check.json"), "w", encoding="utf-8") as f:
        json.dump(roles_check, f, indent=1, sort_keys=True)
        f.write("\n")
    # what 05-incus (private bridges) and 07-roles (the containers) do for the manifest roles
    with open(os.path.join(out, "roles-install.json"), "w", encoding="utf-8") as f:
        json.dump(mroles.install_json(mp, cfg), f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"render: {len(rendered)} files for {', '.join(['host'] + roles + [x['name'] for r_ in mp['roles'] for x in r_['units']])} -> {out}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except SystemExit as e:
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
            sys.exit(2)
        raise
