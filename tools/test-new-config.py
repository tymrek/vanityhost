#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""test-new-config: tools/new-config without the lab (offline, no private values).

usage: python3 -I tools/test-new-config.py [PAIRS] [--seed INT]  (default 20 pairs; or VH_TEST_SEED=INT)
       python3 -I tools/test-new-config.py --compare A B         (lists each drawn item: diff/SAME)

The input is config.example.toml with valid-looking peer keys and [admin].routed_networks set.
For each pair: A = new-config(input), B = new-config(input, --avoid A). Checks:
  - A and B differ in every drawn item: host and container names; backnet, honeynet and
    tunnel ranges; every container address (the canary's too), the host's tunnel address and
    each peer's; the WireGuard port; which public address carries www, ns, the honeypot and
    the endpoint; the honeypot's services and ports, banners/versions, node_id, lure name,
    honeycreds user names; the canary's node_id, share, NetBIOS name, decoy files, banners;
    the web header set and the Server token
  - both: no FAIL in config.py check, config.neutral PASS; they render; no rendered container
    file (logmon aside) has a comment line or a giveaway word; ranges clear of routed_networks;
    OpenCanary (honey, canary) has exactly the drawn modules on and no two modules on one port
  - new-config refuses an existing OUTPUT (never re-randomises)
  - no decoy profile in lib/profiles.toml, and no drawn honeypot or canary, is Windows-only
    (mssql, rdp, a Microsoft/IIS/Windows banner): the decoys' TCP/IP stack is Linux
  - config.py check FAILs a generated config with a giveaway name, a shipped default, or a
    range overlapping routed_networks; lib/profiles.toml has no giveaway word
Exit: 0 all passed · 1 a check failed.
"""
import collections
import ipaddress
import json
import os
import random
import re
import secrets
import subprocess
import sys
import tempfile
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import config as C  # noqa: E402

FAILED = []
GIVE = re.compile(r"honey|canary|logmon|vanityhost", re.I)
KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


N_CHECKS = [0]   # every check counts; the run must reach 8 exactly


def ok(m):
    print(f"PASS  {m}")
    N_CHECKS[0] += 1


def bad(m):
    print(f"FAIL  {m}")
    FAILED.append(m)
    N_CHECKS[0] += 1


def count_ok(expected):
    """A run with fewer (or more) checks than this test makes is a FAIL: a check that didn't
    run never passes."""
    if N_CHECKS[0] != expected:
        bad(f"{N_CHECKS[0]} checks ran, expected {expected}")


def run(*a):
    return subprocess.run([sys.executable, "-I", "-B", *a], capture_output=True, text=True)


def make_input(d):
    s = open(os.path.join(ROOT, "config.example.toml")).read()
    s = s.replace("REPLACE_WITH_PEER_PUBLIC_KEY=", KEY)
    s, n = re.subn(r"^routed_networks = \[\]", 'routed_networks = ["10.0.0.0/9", "192.168.0.0/16"]', s, count=1, flags=re.M)
    assert n == 1, "config.example.toml has no routed_networks = [] line"
    p = os.path.join(d, "input.toml")
    open(p, "w").write(s)
    return p


def drawn(c):
    """every item that must differ between two installs: name -> value"""
    roles = C.enabled_roles(c)
    g = lambda k: C.opt(c, k)  # noqa: E731
    d = {"host.hostname": g("host.hostname")}
    d |= {f"name.{r}": C.ct_name(c, r) for r in roles}
    d |= {"backnet": g("backnet.cidr"), "honeynet": g("honeynet.cidr"),
          "tunnel": str(ipaddress.ip_interface(g("wireguard.address")).network),
          "host tunnel address": g("wireguard.address"), "backnet.host_ip": g("backnet.host_ip"),
          "wireguard.listen_port": g("wireguard.listen_port")}
    d |= {f"backnet_ip.{r}": g(f"roles.{r}.backnet_ip") for r in roles if r != "honey"}
    d |= {f"peer.{p['name']}": p["address"] for p in g("wireguard.peers")}
    d |= {f"public_ip.{r}": g(f"roles.{r}.public_ip") for r in C.PUBLIC_ROLES if r in roles}
    d["endpoint_ip"] = g("wireguard.endpoint_ip")
    hs = g("honey.services")
    d |= {"honey services+ports": sorted((n, s["port"]) for n, s in hs.items() if s.get("enabled")),
          "honey banners": sorted(str(s.get("banner", s.get("version", ""))) for s in hs.values()),
          "honey.node_id": g("honey.node_id"), "honey lure": g("roles.honey.dns_name"),
          "honeycreds users": g("honey.cred_usernames"),
          "canary.node_id": g("canary.node_id"), "canary.smb_share": g("canary.smb_share"),
          "canary.netbios": g("canary.smb_netbios_name"), "canary.decoy_files": g("canary.decoy_files"),
          "canary banners": sorted(str(s.get("banner", s.get("version", ""))) for s in g("canary.services").values()),
          "web headers": g("site.headers"), "Server token": g("site.strip_server_header")}
    return d


# The decoys run on Linux (TTL 64, Linux TCP options: `nmap -O` says Linux), so a profile
# with a Windows-only service or banner contradicts its own stack (queue item 6, 2026-12-03)
WINDOWS_SERVICES = {"mssql", "rdp"}
WINDOWS_TEXT = re.compile(r"microsoft|\biis\b|windows|win32|win64", re.I)


def windows_only(services):
    """What in a set of services ({name: {port, banner, version, ...}}) only Windows serves."""
    out = [f"service {n}" for n in services if n in WINDOWS_SERVICES]
    for n, s in services.items():
        for k, v in s.items():
            for x in (v if isinstance(v, list) else [v]):
                if isinstance(x, str) and WINDOWS_TEXT.search(x):
                    out.append(f"{n}.{k} {x!r}")
    return out


def opencanary_problems(cfg, target, oc):
    """The modules on are exactly the config's (honey: enabled ones; canary: all listed), and
    no two modules share a port: OpenCanary won't start otherwise, disabled modules included."""
    with open(cfg, "rb") as f:
        svcs = tomllib.load(f).get(target, {}).get("services", {})
    want = {k for k, v in svcs.items() if target == "canary" or v.get("enabled")}
    on = {k[:-8] for k, v in oc.items() if k.endswith(".enabled") and v}
    out = [] if on == want else [f"{target}: modules on {sorted(on)}, config says {sorted(want)}"]
    ports = collections.Counter(v for k, v in oc.items() if k.endswith(".port"))
    dup = [p for p, n in ports.items() if n > 1]
    return out + ([f"{target}: modules share port(s) {dup}"] if dup else [])


def render_clean(cfg, d, tag):
    out = os.path.join(d, f"render-{tag}")
    r = run(os.path.join(ROOT, "lib", "render.py"), cfg, out)
    if r.returncode:
        bad(f"{tag}: render failed: {r.stderr.strip()}")
        return
    problems, seen = [], collections.Counter()
    with open(cfg, "rb") as f:
        roles = [r for r in C.enabled_roles(tomllib.load(f)) if r not in ("host", "logmon")]
    for line in open(os.path.join(out, "MANIFEST.tsv")):
        target, path, _mode, _src = line.rstrip("\n").split("\t")
        if target in ("host", "logmon"):
            continue
        seen[target] += 1
        if path.endswith("/opencanary.conf"):
            seen[target + ":opencanary"] += 1
        text = open(os.path.join(out, target, path.lstrip("/"))).read()
        for i, l in enumerate(text.split("\n")):
            # "#!" (a shebang) and apt's "#clear" / "#include" are syntax, not comments
            if re.match(r"^\s*(#(?!!|clear |include )|;|//)", l):
                problems.append(f"{target}:{path}:{i + 1} comment")
        rest = re.sub(r"opencanaryd?|honeycreds", "", text + path, flags=re.I) if target in ("honey", "canary") else text + path
        if GIVE.search(rest):
            problems.append(f"{target}:{path} says {GIVE.search(rest).group(0)}")
        if path.endswith("/opencanary.conf"):
            problems += opencanary_problems(cfg, target, json.loads(text))
    # every container's files were looked at, and each decoy's opencanary.conf among them:
    # a render with nothing to scan is a FAIL, not "nothing found"
    problems += [f"{r}: no rendered files to check" for r in roles if not seen[r]]
    problems += [f"{r}: no opencanary.conf to check" for r in ("honey", "canary") if r in roles and not seen[r + ":opencanary"]]
    if problems:
        bad(f"{tag}: container files not neutral: {'; '.join(problems[:4])}")
    return not problems


def compare(pa, pb):
    """--compare A B: every drawn item differs (the lab test's offline part)"""
    da, db = (drawn(tomllib.load(open(p, "rb"))) for p in (pa, pb))
    if not da or set(da) != set(db):
        print(f"FAIL  the two configs don't have the same drawn items ({len(da)} vs {len(db)})")
        return 1
    same = [i for i in da if da[i] == db.get(i)]
    for i in da:
        print(f"{'SAME' if i in same else 'diff'}  {i}")
    return 1 if same else 0


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--compare":
        return compare(sys.argv[2], sys.argv[3])
    pairs = 20
    seed = None
    argv = sys.argv[1:]
    i = 0
    while i < len(argv):
        if argv[i] == "--seed" and i + 1 < len(argv):
            seed = int(argv[i + 1])
            i += 2
        elif argv[i].isdigit():
            pairs = int(argv[i])
            i += 1
        else:
            sys.exit(f"usage: {sys.argv[0]} [PAIRS] [--seed INT] | --compare A B")
    if seed is None:
        env_seed = os.environ.get("VH_TEST_SEED")
        seed = int(env_seed) if env_seed is not None else secrets.randbits(64)
    print(f"test-new-config: seed={seed} pairs={pairs}")
    rng = random.Random(seed)
    def values(x):
        if isinstance(x, dict):
            for v in x.values():
                yield from values(v)
        elif isinstance(x, list):
            for v in x:
                yield from values(v)
        else:
            yield str(x)
    prof = tomllib.load(open(os.path.join(ROOT, "lib", "profiles.toml"), "rb"))
    vals = list(values(prof))
    m = [v for v in vals if GIVE.search(v)]
    if len(vals) < 100:
        bad(f"lib/profiles.toml: only {len(vals)} values to scan (the pools are larger: read failed?)")
    else:
        ok(f"lib/profiles.toml: no value has a giveaway word ({len(vals)} values)") if not m else bad(f"lib/profiles.toml values say {m[:3]}")
    pool = [(f"{kind}.{name}", p.get("services", {})) for kind in ("honey", "canary")
            for name, p in prof.get(kind, {}).items()]
    win = [f"{n}: {', '.join(w)}" for n, svcs in pool for w in [windows_only(svcs)] if w]
    if len(pool) < 6 or any(not svcs for _, svcs in pool):
        bad(f"lib/profiles.toml: {len(pool)} decoy profiles read, some without services (read failed?)")
    elif win:
        bad(f"lib/profiles.toml: Windows-only profile(s) on a Linux stack: {'; '.join(win)}")
    else:
        ok(f"lib/profiles.toml: all {len(pool)} decoy profiles are plausible on Linux (no MSSQL, RDP, IIS, Microsoft banner)")
    # OpenCanary skins (production, 2026-12-10: basicLogin has no redirect.html, every GET / a 500)
    skins = [(f"{kind}.{name}.{svc}", sk) for kind in ("honey", "canary")
             for name, p in prof.get(kind, {}).items() for svc, v in p.get("services", {}).items()
             if isinstance(v, dict) for sk in v.get("skin", [])]
    badsk = [f"{w}: {sk}" for w, sk in skins if sk not in C.HTTP_SKINS]
    if len(skins) < 4:
        bad(f"lib/profiles.toml: only {len(skins)} skin value(s) read (read failed?)")
    else:
        (ok if not badsk else bad)(f"lib/profiles.toml: every one of {len(skins)} skin values serves a page {C.HTTP_SKINS}"
                                   if not badsk else f"lib/profiles.toml: broken skin(s): {badsk}")
    drawn_skins, drawn_badsk = 0, []
    drawn_win, n_drawn = [], 0
    routed = [ipaddress.ip_network(n) for n in ("10.0.0.0/9", "192.168.0.0/16")]
    same_any = {}
    with tempfile.TemporaryDirectory() as d:
        inp = make_input(d)
        all_ok = True
        for k in range(pairs):
            a, b = os.path.join(d, f"a{k}.toml"), os.path.join(d, f"b{k}.toml")
            for args, out in (([], a), (["--avoid", a], b)):
                call_seed = rng.getrandbits(64)
                r = run(os.path.join(ROOT, "tools", "new-config"), "-i", inp, "-o", out, "--seed", str(call_seed), *args)
                if r.returncode:
                    bad(f"pair {k}: new-config failed: {(r.stderr or r.stdout).strip()[-300:]}")
                    return 1
            ca, cb = (tomllib.load(open(p, "rb")) for p in (a, b))
            for tag, c in (("A", ca), ("B", cb)):
                for kind in ("honey", "canary"):
                    n_drawn += 1
                    for svc in ("http", "https"):
                        sk = c.get(kind, {}).get("services", {}).get(svc, {}).get("skin")
                        if sk is not None:
                            drawn_skins += 1
                            if sk not in C.HTTP_SKINS:
                                drawn_badsk.append(f"pair {k} {tag} {kind}.{svc}: {sk}")
                    w = windows_only(c.get(kind, {}).get("services", {}))
                    if w:
                        drawn_win.append(f"pair {k} {tag} {kind} ({c.get('generated', {}).get(kind + '_profile')}): {', '.join(w)}")
                rows = C.check(c)
                fails = [r for r in rows if r[0] == "FAIL"]
                if fails or not any(r[0] == "PASS" and r[1] == "config.neutral" for r in rows):
                    bad(f"pair {k} {tag}: check: {fails or 'no config.neutral PASS'}")
                    all_ok = False
                for key in ("backnet.cidr", "honeynet.cidr"):
                    n = ipaddress.ip_network(C.opt(c, key))
                    if any(n.overlaps(x) for x in routed):
                        bad(f"pair {k} {tag}: {key} {n} overlaps routed_networks")
                        all_ok = False
            da, db = drawn(ca), drawn(cb)
            for item in da:
                if da[item] == db.get(item):
                    same_any.setdefault(item, 0)
                    same_any[item] += 1
            if k < 2:
                all_ok &= bool(render_clean(a, d, f"A{k}")) & bool(render_clean(b, d, f"B{k}"))
        if all_ok:
            ok(f"{pairs} pairs: every config passes config.py check (config.neutral PASS), clear of routed_networks; "
               "renders are comment-free and say nothing")
        if same_any:
            bad("A and B shared a drawn value: " + ", ".join(f"{i} ({n}/{pairs})" for i, n in same_any.items()))
        else:
            ok(f"{pairs} pairs: A and B differ in all {len(drawn(ca))} drawn items")
        if n_drawn != 4 * pairs:
            bad(f"Windows check: {n_drawn} decoys looked at, expected {4 * pairs}")
        elif drawn_win:
            bad("a Windows-only decoy was drawn: " + "; ".join(drawn_win[:3]))
        else:
            ok(f"{2 * pairs} configs: every drawn honeypot and canary is plausible on Linux")
        if drawn_skins < 2 * pairs:
            bad(f"skin check: {drawn_skins} drawn skins looked at, expected at least {2 * pairs} (every canary has http)")
        else:
            (ok if not drawn_badsk else bad)(f"{2 * pairs} configs: all {drawn_skins} drawn http skins serve a page"
                                             if not drawn_badsk else "a broken skin was drawn: " + "; ".join(drawn_badsk[:3]))
        r = run(os.path.join(ROOT, "tools", "new-config"), "-i", inp, "-o", a)
        (ok if r.returncode == 1 and "randomised once" in r.stderr else bad)("new-config refuses to overwrite a generated config")

        # check FAILs on a generated config that gives itself away
        def with_(path, value):
            c = tomllib.load(open(a, "rb"))
            *t, k = path.split(".")
            d = c
            for x in t:
                d = d[x]
            d[k] = value(d.get(k), c) if callable(value) else value
            return c
        for what, c, want in (
            ("a container named after its role", with_("roles.honey.name", "honey"), "config.neutral"),
            ("a giveaway word in a decoy name", with_("canary.smb_share", "canary-share"), "config.neutral"),
            ("a shipped default", with_("wireguard.listen_port", 51820), "config.neutral"),
            ("the canary's basicLogin skin (no redirect.html in OpenCanary 0.9.10)",
             with_("canary.services.http.skin", "basicLogin"), "config.canary"),
            ("a fixed address inside the backnet's DHCP pool",
             with_("roles.www.backnet_ip", lambda v, c: str(__import__("ipaddress").ip_network(c["backnet"]["cidr"]).network_address + 150)),
             "config.backnet.dhcp"),
            ("a range overlapping routed_networks",
             with_("admin.routed_networks", lambda v, c: (v or []) + [c["backnet"]["cidr"]]), "config.routed"),
        ):
            fails = [r[1] for r in C.check(c) if r[0] == "FAIL"]
            (ok if want in fails else bad)(f"config.py check FAILs {what} ({want})" + ("" if want in fails else f": got {fails}"))
        # Fixed regression seeds that exposed honey.node_id / canary.node_id --avoid collisions (2026-12-12)
        reg_bad = []
        for rs in (134, 183, 958):
            rrng = random.Random(rs)
            ra, rb = os.path.join(d, f"reg-a-{rs}.toml"), os.path.join(d, f"reg-b-{rs}.toml")
            for args, out in (([], ra), (["--avoid", ra], rb)):
                r = run(os.path.join(ROOT, "tools", "new-config"), "-i", inp, "-o", out, "--seed", str(rrng.getrandbits(64)), *args)
                if r.returncode != 0:
                    reg_bad.append(f"seed {rs}: rc={r.returncode}")
                    break
            else:
                da, db = drawn(tomllib.load(open(ra, "rb"))), drawn(tomllib.load(open(rb, "rb")))
                shared = [item for item in da if da[item] == db.get(item)]
                if shared:
                    reg_bad.append(f"seed {rs}: shared {shared}")
        (ok if not reg_bad else bad)("regression seeds (134, 183, 958): A and B differ in all drawn items incl. node_id"
                                     + ("" if not reg_bad else f": {'; '.join(reg_bad)}"))
    count_ok(15)
    if FAILED:
        print(f"FAILED: {len(FAILED)}")
        return 1
    print(f"all checks passed ({N_CHECKS[0]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
