#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""mroles.py: the install plan for the enabled manifest roles (roles/<name>/manifest.toml).

lib/roles.py validates a manifest on its own; this module joins the enabled manifests with
the config and resolves everything a phase needs: container names, every NIC with its
network and address, the role's private bridges, egress as concrete destinations, accounts,
secrets and artefacts with their host files, and the firewall rules all of that implies
(docs/design/role-template.md §2.3-2.4; docs/design/role-framework-changes.md).

Used by lib/config.py (check: the errors), lib/render.py (the rules, MANIFEST entries and
OUTDIR/roles-install.json) and through that file by phases/05-incus.sh and 07-roles.sh.

The six built-in roles (www, ns, logmon, canary, znc, honey) are not manifest roles yet
(migration steps 1-7); a manifest role refers to them by role:<name> and their config.
"""
import ipaddress
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import roles as R  # noqa: E402
import config as C  # noqa: E402  (dhcp_range; config imports mroles only inside check)

# what deny_private drops before any internet accept (the uplink's own block is added):
# RFC 1918, CGNAT, loopback, link-local, multicast and the "this network" block
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
           "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"]


def opt(cfg, dotted, default=None):
    cur = cfg
    for k in dotted.split("."):
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def enabled(cfg, ms):
    return [m for m in ms if opt(cfg, f"roles.{m['name']}.enabled", False) is True]


def legacy_addr(cfg, role):
    """a built-in role's container address (role:<r> from a manifest role)"""
    if role == "honey":
        return opt(cfg, "roles.honey.honeynet_ip"), opt(cfg, "honeynet.bridge")
    return opt(cfg, f"roles.{role}.backnet_ip"), opt(cfg, "backnet.bridge")


def bridge_name(label):
    """a role's private bridge: its Incus network (and host interface) name"""
    return f"vhp{label}"[:15]


def plan(cfg, ms):
    """(plan, errors). plan = {"roles": [...], "bridges": [...]} for the enabled manifest roles."""
    errs = []
    on = enabled(cfg, ms)
    names = {m["name"] for m in ms}
    backnet = opt(cfg, "backnet.bridge")
    bcidr = ipaddress.ip_network(opt(cfg, "backnet.cidr", "0.0.0.0/32"))
    hcidr = opt(cfg, "honeynet.cidr")
    taken = {}      # address -> who: no two containers (or a container and a host side) share one
    for r in ("www", "ns", "logmon", "canary", "znc"):
        if opt(cfg, f"roles.{r}.enabled", False) or r in ("logmon", "canary"):
            a = opt(cfg, f"roles.{r}.backnet_ip")
            if a:
                taken[a] = r
    for k in ("backnet.host_ip", "honeynet.host_ip"):
        if opt(cfg, k):
            taken[opt(cfg, k)] = k
    if opt(cfg, "roles.honey.enabled", False) and opt(cfg, "roles.honey.honeynet_ip"):
        taken[opt(cfg, "roles.honey.honeynet_ip")] = "honey"   # addendum 8 bug 3
    nets = [("backnet", bcidr)] + ([("honeynet", ipaddress.ip_network(hcidr))] if hcidr else [])
    wg = opt(cfg, "wireguard.address")
    if wg:
        nets.append(("wireguard", ipaddress.ip_interface(wg).network))
    ctnames = {opt(cfg, f"roles.{r}.name", r) for r in ("www", "ns", "logmon", "canary", "znc", "honey")}

    out_roles, out_bridges, by_role = [], [], {}
    for m in on:
        n = m["name"]
        rk = opt(cfg, f"roles.{n}", {})
        sect = opt(cfg, m["config_schema"]["section"], {}) if m["config_schema"]["section"] else {}
        base = rk.get("name", n)
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,30}", str(base)):
            errs.append(f"roles.{n}.name {base!r}: a container name (lowercase, digits, -)")
        # the role's keys, typed (config_schema.role_keys) and the section's
        vals = {}
        for where, src, pfx in (("role_keys", rk, f"roles.{n}"), ("keys", sect, m["config_schema"]["section"])):
            for k, d in m["config_schema"][where].items():
                v = src.get(k, d["default"])
                if v is None:
                    if d["required"]:
                        errs.append(f"{pfx}.{k}: required by roles/{n}/manifest.toml")
                    continue
                e = typecheck(v, d["type"])
                if e:
                    errs.append(f"{pfx}.{k} {v!r}: {e}")
                vals[f"{where}.{k}"] = v
            extra = set(src) - set(m["config_schema"][where]) - ({"enabled", "name"} if where == "role_keys" else set())
            for k in sorted(extra):
                errs.append(f"{pfx}.{k}: not a key of roles/{n}/manifest.toml (config_schema.{where})")
        rv = lambda k: vals.get(f"role_keys.{k}")  # noqa: E731
        # private bridges
        pbs = {}
        for b in m["network"]["private_bridges"]:
            cidr, hip = opt(cfg, b["cidr_key"]), opt(cfg, b["host_ip_key"])
            try:
                net = ipaddress.ip_network(cidr)
                if not net.is_private:
                    errs.append(f"{b['cidr_key']} {cidr}: a private range")
                if ipaddress.ip_address(hip) not in net:
                    errs.append(f"{b['host_ip_key']} {hip}: not in {cidr}")
                for nm, o in nets:
                    if net.overlaps(o):
                        errs.append(f"{b['cidr_key']} {cidr}: overlaps the {nm} ({o})")
                nets.append((f"private bridge {n}:{b['label']}", net))
            except (TypeError, ValueError):
                errs.append(f"{b['cidr_key']}/{b['host_ip_key']}: a CIDR and an address in it")
                continue
            bn = bridge_name(b["label"])
            if bn in {x["name"] for x in out_bridges} or bn in (backnet, opt(cfg, "honeynet.bridge")):
                errs.append(f"private bridge {b['label']!r} -> {bn}: the name is taken")
            lo, hi = C.dhcp_range(net)
            pb = {"name": bn, "role": n, "label": b["label"], "cidr": str(net), "host_ip": hip,
                  "prefix": net.prefixlen, "dhcp_range": f"{lo}-{hi}"}
            pbs[b["label"]] = pb
            out_bridges.append(pb)
            taken[hip] = f"{bn} (host side)"
        units = []
        for u in R.units(m):
            ct = R.ct_name(base, u["suffix"])
            if ct in ctnames:
                errs.append(f"{n}: container name {ct!r} is taken")
            ctnames.add(ct)
            nics = []
            for b in u["network"]["bridges"]:
                ip = rv(b["ip_key"])
                if b["role"] == "backnet":
                    netname, cidr = backnet, bcidr
                elif b["role"] == "honeynet":
                    netname, cidr = opt(cfg, "honeynet.bridge"), ipaddress.ip_network(hcidr) if hcidr else None
                else:
                    pb = pbs.get(b["role"][8:])
                    if not pb:
                        continue
                    netname, cidr = pb["name"], ipaddress.ip_network(pb["cidr"])
                try:
                    if cidr is None or ipaddress.ip_address(ip) not in cidr:
                        errs.append(f"roles.{n}.{b['ip_key']} {ip}: not in {b['role']} ({cidr})")
                except (TypeError, ValueError):
                    errs.append(f"roles.{n}.{b['ip_key']}: an IPv4 address")
                    continue
                if ip in taken:
                    errs.append(f"roles.{n}.{b['ip_key']} {ip}: already used by {taken[ip]}")
                # addendum 7: never inside the bridge's dynamic DHCP pool
                try:
                    lo, hi = (C.dhcp_range(cidr, opt(cfg, f"{b['role']}.dhcp_range")) if b["role"] in ("backnet", "honeynet")
                              else C.dhcp_range(cidr))
                    if lo <= ipaddress.ip_address(ip) <= hi:
                        errs.append(f"roles.{n}.{b['ip_key']} {ip}: inside {b['role']}'s DHCP pool {lo}-{hi}")
                except ValueError:
                    pass   # config.py check reports a bad range
                taken[ip] = ct
                nics.append({"device": b["device"], "network": netname, "bridge_role": b["role"], "ip": ip})
            units.append({"suffix": u["suffix"], "name": ct, "u": u, "nics": nics})
        by_role[n] = units
        out_roles.append({"name": n, "manifest": m, "vals": vals, "units": units, "bridges": list(pbs.values())})

    # second pass: destinations (role:/container: may name a role defined later)
    proxy = str(opt(cfg, "updates.apt_proxy", "") or "")
    pm = re.match(r"^https?://([0-9.]+):([0-9]+)", proxy)
    host_addrs = {opt(cfg, "backnet.host_ip")} | {b["host_ip"] for b in out_bridges}
    for r in out_roles:
        m = r["manifest"]
        for x in r["units"]:
            u = x["u"]
            eg = u["network"]["egress"]
            mine = {nic["bridge_role"]: nic for nic in x["nics"]}
            allows = []
            for i, al in enumerate(eg["allow"]):
                d = al["dest"]
                dests, same = [], None
                if d == "internet":
                    dests = ["internet"]
                elif d.startswith("cidr:"):
                    dests = [d[5:]]
                elif d.startswith("container:"):
                    t = R.ref_suffix(d)
                    peer = next((y for y in r["units"] if y["suffix"] == t), None)
                    for nic in (peer["nics"] if peer else []):
                        if nic["bridge_role"] in mine:
                            dests, same = [nic["ip"]], nic["network"]
                            break
                elif d.startswith("role:"):
                    dests, same = role_dests(cfg, d[5:], by_role, mine, names, errs, m["name"])
                elif d.startswith("config:"):
                    v = opt(cfg, d[7:])
                    if not isinstance(v, list) or not v:
                        errs.append(f"{d[7:]}: a non-empty list of addresses, CIDRs or role:<name> (egress.allow of {x['name']})")
                        v = []
                    for item in v:
                        if isinstance(item, str) and item.startswith("role:"):
                            dd, _ = role_dests(cfg, item[5:], by_role, mine, names, errs, m["name"])
                            dests += dd
                        else:
                            try:
                                dests.append(str(ipaddress.ip_network(str(item), strict=False)))
                            except ValueError:
                                errs.append(f"{d[7:]}: {item!r} is not an address, CIDR or role:<name>")
                if not dests:
                    errs.append(f"{x['name']}: egress.allow[{i}] {d}: resolves to nothing it can reach")
                allows.append({"proto": al["proto"], "ports": al["ports"], "dests": dests, "bridge": same, "note": al["note"]})
            x["allows"] = allows
            # the cluster's update path (Decision #1, revised): apt through [updates].apt_proxy
            up = u["updates"]
            x["proxy"] = None
            apt = up["apt_strategy"] in ("auto", "manual-refresh")
            needs_path = apt and eg["mode"] != "internet"
            if apt and pm:   # the drop-in names the proxy for every container apt runs in: let each reach it
                x["proxy"] = {"ip": pm.group(1), "port": int(pm.group(2)), "on_host": pm.group(1) in host_addrs}
            elif needs_path:
                if not pm:
                    errs.append(f"{x['name']}: updates.apt_strategy {up['apt_strategy']!r} with egress {eg['mode']!r} "
                                f"needs [updates].apt_proxy (an http://<address>:<port> URL): the container's only way to Debian")
                else:
                    x["proxy"] = {"ip": pm.group(1), "port": int(pm.group(2)), "on_host": pm.group(1) in host_addrs}
            # SNAT (2026-12-10, operator decision): a container with internet egress on a bridge
            # that doesn't NAT gets its own rule, on its address and the uplink only
            # on every bridge, the backnet included: the role's path out never depends on Incus's
            # bridge masquerade ([backnet].nat; addendum 2 B5), and runs before it (srcnat - 1)
            x["snat"] = eg["mode"] == "internet" or any("internet" in a["dests"] for a in allows)
    return {"roles": out_roles, "bridges": out_bridges}, errs


def role_dests(cfg, other, by_role, mine, names, errs, who):
    """role:<other> -> ([its address on a bridge we share, or any address], that bridge or None)"""
    if other in by_role:
        for y in by_role[other]:
            for nic in y["nics"]:
                if nic["bridge_role"] in mine:
                    return [nic["ip"]], nic["network"]
        ips = [nic["ip"] for y in by_role[other] for nic in y["nics"]]
        return ips, None
    if other in R.LEGACY_ROLES:
        if not (opt(cfg, f"roles.{other}.enabled", False) or other in ("logmon", "canary")):
            errs.append(f"{who}: role:{other} is not enabled")
            return [], None
        ip, br = legacy_addr(cfg, other)
        role = "backnet" if br == opt(cfg, "backnet.bridge") else "honeynet"
        return [ip], (br if role in mine else None)
    errs.append(f"{who}: role:{other} is not an enabled role" + ("" if other in names else " (no such role)"))
    return [], None


def typecheck(v, t):
    try:
        if t == "ipv4":
            ipaddress.IPv4Address(v)
        elif t == "cidr":
            ipaddress.IPv4Network(v)
        elif t == "port":
            if not (isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535):
                return "a port 1..65535"
        elif t == "int":
            if not isinstance(v, int) or isinstance(v, bool):
                return "an integer"
        elif t == "bool":
            if not isinstance(v, bool):
                return "true or false"
        elif t == "str":
            if not isinstance(v, str):
                return "a string"
        elif t == "list[str]":
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                return "a list of strings"
        elif t == "list[int]":
            if not isinstance(v, list) or not all(isinstance(x, int) and not isinstance(x, bool) for x in v):
                return "a list of integers"
    except (ValueError, TypeError):
        return f"not a valid {t}"
    return None


# ---- firewall ----------------------------------------------------------------------------------
def ports(ps):
    return str(ps[0]) if len(ps) == 1 else "{ " + ", ".join(str(p) for p in ps) + " }"


def arch_key(machine):
    """the key manifests pin artefacts under (lib/roles.py: x86_64, aarch64), from `uname -m`
    or a Debian architecture name (2026-12-10: it was looked up as amd64/arm64, so no pinned
    artefact was ever found)"""
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)


def addrs(ds):
    return ds[0] if len(ds) == 1 else "{ " + ", ".join(ds) + " }"


def nft(cfg, p, rate):
    """the rules for nftables.conf / nftables-isolate.nft: dict of placeholder -> lines.
    Every rule matches the NIC's bridge (iifname) and its address together: a container on
    one bridge can't claim another bridge's address to get its rules."""
    logmon = opt(cfg, "roles.logmon.backnet_ip")
    logport = opt(cfg, "logging.port")
    host_ip = opt(cfg, "uplink.host_ip")
    private = ", ".join(PRIVATE + [str(ipaddress.ip_network(opt(cfg, "uplink.block")))])
    inp, fwd, nat, iso_back, iso_priv = [], [], [], [], []
    for b in p["bridges"]:
        inp.append(f'iifname "{b["name"]}" meta nfproto ipv4 udp dport 67 accept   # {b["role"]}: DHCP on its private bridge')
    for r in p["roles"]:
        for x in r["units"]:
            u, c = x["u"], x["name"]
            eg = u["network"]["egress"]
            lp, ilp = eg["log_prefix"], eg["input_log_prefix"]
            for nic in x["nics"]:
                a, br = nic["ip"], nic["network"]
                m = f'iifname "{br}" ip saddr {a}'
                tag = f"# {c} {nic['device']}"
                # ---- to the host (input)
                if eg["allow_dns_host"]:
                    inp.append(f"{m} meta l4proto {{ tcp, udp }} th dport 53 accept   {tag}: DNS")
                if x["proxy"] and x["proxy"]["on_host"]:
                    inp.append(f"{m} tcp dport {x['proxy']['port']} accept   {tag}: the apt proxy (updates)")
                if nic["bridge_role"] != "backnet":
                    inp.append(f"{m} meta pkttype != unicast drop   {tag}")
                    inp.append(f'{m} limit rate {rate}/second log prefix "{ilp}" level info   {tag}: to the host')
                    inp.append(f"{m} drop   {tag}")
                elif not eg["allow_dns_host"]:   # the backnet's general rules follow; DNS is per container
                    inp.append(f'{m} meta l4proto {{ tcp, udp }} th dport 53 limit rate {rate}/second log prefix "{ilp}" level info   {tag}: no DNS')
                    inp.append(f"{m} meta l4proto {{ tcp, udp }} th dport 53 drop   {tag}")
                # ---- same bridge (the bridge table)
                for al in x["allows"]:
                    if al["bridge"] == br:
                        rule = (f"ether type ip ip saddr {a} ip daddr {addrs(al['dests'])} {al['proto']} dport {ports(al['ports'])} accept   "
                                f"# {c} -> {al['note'][:50]}")
                        (iso_back if nic["bridge_role"] == "backnet" else iso_priv).append((br, rule))
                # ---- routed (forward): logmon, explicit destinations, deny_private, internet, drop
                if nic["bridge_role"] != "backnet":   # no shared bridge with logmon: its logs go routed
                    fwd.append(f"{m} ip daddr {logmon} tcp dport {logport} accept   {tag}: syslog to logmon")
                if x["proxy"] and not x["proxy"]["on_host"]:
                    fwd.append(f"{m} ip daddr {x['proxy']['ip']} tcp dport {x['proxy']['port']} accept   {tag}: the apt proxy")
                for al in x["allows"]:
                    if al["bridge"] or al["dests"] == ["internet"]:
                        continue
                    fwd.append(f"{m} ip daddr {addrs(al['dests'])} {al['proto']} dport {ports(al['ports'])} accept   "
                               f"{tag}: {al['note'][:50]}")
                if eg["deny_private"] and eg["mode"] != "none":
                    fwd.append(f'{m} ip daddr {{ {private} }} limit rate {rate}/second log prefix "{lp}" level info   {tag}: private/internal')
                    fwd.append(f"{m} ip daddr {{ {private} }} drop   {tag}")
                if eg["mode"] == "internet":
                    fwd.append(f"{m} oifname $PUBIF meta nfproto ipv4 accept   {tag}: internet ({eg['reason'][:50]})")
                for al in x["allows"]:
                    if al["dests"] == ["internet"]:
                        fwd.append(f"{m} oifname $PUBIF meta nfproto ipv4 {al['proto']} dport {ports(al['ports'])} accept   {tag}: {al['note'][:50]}")
                fwd.append(f'{m} limit rate {rate}/second log prefix "{lp}" level info   {tag}: anything else')
                fwd.append(f"{m} drop   {tag}")
                # ---- SNAT (operator decision 2026-12-10): its own address, out of the uplink only
                if x["snat"]:
                    nat.append(f'iifname "{br}" ip saddr {a} oifname $PUBIF snat to {host_ip}   {tag}: internet egress, from the host address')
    # each private bridge: whatever none of its containers matched, logged and dropped
    for b in p["bridges"]:
        prefix = next((x["u"]["network"]["egress"]["input_log_prefix"] for r in p["roles"] if r["name"] == b["role"]
                       for x in r["units"]), "FWD-DROP: ")
        inp += [f'iifname "{b["name"]}" meta pkttype != unicast drop',
                f'iifname "{b["name"]}" limit rate {rate}/second log prefix "{prefix}" level info',
                f'iifname "{b["name"]}" drop']
        fwd += [f'iifname "{b["name"]}" limit rate {rate}/second log prefix "{prefix}" level info',
                f'iifname "{b["name"]}" drop']
    # private bridges (bridge table): arp, replies, the declared pairs, then log + drop
    iso = []
    for b in p["bridges"]:
        prefix = next((x["u"]["network"]["egress"]["log_prefix"] for r in p["roles"] if r["name"] == b["role"]
                       for x in r["units"]), "FWD-DROP: ")
        q = f'meta ibrname "{b["name"]}"'
        iso += [f"{q} ether type arp accept", f"{q} ct state established,related accept"]
        iso += [f"{q} {rule}" for net, rule in iso_priv if net == b["name"]]
        iso += [f"{q} meta pkttype {{ broadcast, multicast }} drop",
                f'{q} limit rate {rate}/second log prefix "{prefix}" level info', f"{q} drop"]
    return {"input_roles": inp, "forward_roles": fwd, "nat_roles": nat,
            "isolate_roles": [rule for _, rule in iso_back], "isolate_private": iso}


def srchost(p):
    """address -> container name, every NIC (logmon's naming, interface question 6)"""
    return {nic["ip"]: x["name"] for r in p["roles"] for x in r["units"] for nic in x["nics"]}


def backup_roles(p, cfg):
    """/etc/vanityhost/backup-roles.json (2026-12-10): what vh-backup-export and restore.sh do for
    each enabled manifest role with [backup].enabled. paths: looked up in each of the role's
    containers (a role-level list); db: the container with the database, its dump and restore
    commands; host_secrets: the host files of its [[secrets]] (unless backup_exclude), sealed
    with the host's own secrets."""
    out = {"schema_version": 1, "roles": []}
    for r in p["roles"]:
        m = r["manifest"]
        bk = m["backup"]
        if not bk["enabled"]:
            continue
        units = [{"name": x["name"], "verify_units": [v for v in x["u"]["verify_units"] if v.endswith(".service")]}
                 for x in r["units"]]
        paths = []
        for pt in bk["paths"]:
            path = opt(cfg, pt["path"][7:]) if pt["path"].startswith("config:") else pt["path"]
            paths.append({"path": str(path), "mode": pt["mode"], "optional": pt["optional"]})
        db = None
        for x in r["units"]:
            d = x["u"]["database"]
            if d["mode"] != "none" and bk["db_dump"]:
                db = {"container": x["name"], "path": d["path"], "filename": bk["db_dump"]["filename"],
                      "mode": bk["db_dump"]["mode"], "dump": d["dump_command"], "restore": d["restore_command"]}
        hs = sorted({str(opt(cfg, sc["config_key"])) for x in r["units"] for sc in x["u"]["secrets"]
                     if not sc["backup_exclude"] and opt(cfg, sc["config_key"])})
        out["roles"].append({"role": r["name"], "units": units, "paths": paths, "db": db, "host_secrets": hs})
    return out


def install_json(p, cfg):
    """OUTDIR/roles-install.json: what 05-incus and 07-roles do for the manifest roles"""
    out = {"schema_version": 1, "bridges": p["bridges"], "roles": []}
    for r in p["roles"]:
        m = r["manifest"]
        units = []
        for x in r["units"]:
            u = x["u"]
            units.append({
                "name": x["name"], "suffix": x["suffix"], "nics": x["nics"],
                "image": u["image"] or opt(cfg, "incus.image"), "packages": u["packages"],
                "verify_units": u["verify_units"], "mask_units": u["mask_units"], "limits": u["limits"],
                "nesting": u["nesting"]["enabled"],
                "accounts": [dict(a, name=opt(cfg, a["name"][7:]) if a["name"].startswith("config:") else a["name"],
                                  home=opt(cfg, a["home_key"]) if a["home_key"] else a["home"])
                             for a in u["accounts"] if not a["when_config"] or opt(cfg, a["when_config"], False)],
                "secrets": [dict(sc, host_file=opt(cfg, sc["config_key"])) for sc in u["secrets"]],
                "artefacts": [dict(a, host_file=opt(cfg, a["host_source_key"]) if a["host_source_key"] else "",
                                   sha256_resolved={k: (opt(cfg, v[7:]) if str(v).startswith("config:") else v)
                                                    for k, v in a["sha256"].items()}) for a in u["artefacts"]],
                "proxy": x["proxy"],
                "dns_host": bool(u["network"]["egress"]["allow_dns_host"]),
            })
        out["roles"].append({"name": r["name"], "units": units, "logging": m["logging"],
                             "configure_hook": f"roles/{r['name']}/hooks/configure.sh"
                             if os.path.isfile(os.path.join(R.ROOT, "roles", r["name"], "hooks", "configure.sh")) else ""})
    return out


# ---- for the phases: roles-install.json as tab-separated lines a shell loop reads ---------------
def steps(path, what):
    """bridges: NAME HOST_IP PREFIX ROLE
    units:   ROLE UNIT  (in install order)
    unit U:  one line per step: image IMG | nic DEV NETWORK IP | limit KEY VALUE | nesting 0/1 |
             pkg P... | account NAME HOME SHELL | secret HOSTFILE DEST OWNER GROUP MODE REQUIRED |
             artefact NAME HOSTFILE SHA256 DEST | verify UNIT | mask UNIT | proxy 0/1 | resolver 0/1 | hook PATH"""
    import json
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    out = []
    if what == ["bridges"]:
        out = [[b["name"], b["host_ip"], str(b["prefix"]), b["role"], b.get("dhcp_range", "")] for b in d["bridges"]]
    elif what == ["units"]:
        out = [[r["name"], u["name"]] for r in d["roles"] for u in r["units"]]
    elif len(what) == 2 and what[0] == "unit":
        for r in d["roles"]:
            for u in r["units"]:
                if u["name"] != what[1]:
                    continue
                out.append(["image", u["image"]])
                out += [["nic", n["device"], n["network"], n["ip"]] for n in u["nics"]]
                lim = u["limits"]
                for k, v in (("memory", lim.get("memory")), ("cpu", lim.get("cpu")), ("processes", lim.get("processes"))):
                    if v:
                        out.append(["limit", f"limits.{k}", str(v)])
                out.append(["nesting", "1" if u["nesting"] else "0"])
                out.append(["proxy", "1" if u["proxy"] else "0"])
                out.append(["resolver", "1" if u.get("dns_host") else "0"])
                if u["packages"]:
                    out.append(["pkg"] + u["packages"])
                for a in u["accounts"]:
                    out.append(["account", a["name"], a["home"] or "/nonexistent", a["shell"]])
                for sc in u["secrets"]:
                    out.append(["secret", sc["host_file"] or "", sc["dest_path"], sc["owner"], sc["group"], sc["mode"],
                                "1" if sc["required"] else "0"])
                for a in u["artefacts"]:
                    arch = arch_key(os.uname().machine)
                    sha = a["sha256_resolved"].get(arch, "")   # none for this architecture: 07-roles refuses
                    out.append(["artefact", a["name"], a["host_file"], sha or "", a["install_path"]])
                out += [["mask", x] for x in u["mask_units"]]
                out += [["verify", x] for x in u["verify_units"]]
                if r["configure_hook"]:
                    out.append(["hook", r["configure_hook"]])
    else:
        sys.exit("usage: mroles.py steps ROLES-INSTALL.JSON bridges|units|unit NAME")
    for row in out:
        if any("\t" in c or "\n" in c for c in row):
            sys.exit(f"mroles.py: a tab or newline in {row!r}")
        print("\t".join(row))


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "steps":
        steps(sys.argv[2], sys.argv[3:])
    else:
        sys.exit("usage: mroles.py steps ROLES-INSTALL.JSON bridges|units|unit NAME")
