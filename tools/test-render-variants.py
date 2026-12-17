#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Role-off render tests, on config.example.toml (no private values).

usage: python3 -I tools/test-render-variants.py

Variants:
  full        every role on                              -> renders; canary present
  no-honey-znc  honey and znc off                        -> renders; no honey/znc files
  minimal     only the required roles: logmon + canary   -> renders; no www/ns/znc/honey
              files, no public forwards in nftables, the canary's firewall rules present
  no-canary   roles.canary.enabled = false               -> config.py check FAILs and
                                                            render refuses
  no-logmon   roles.logmon.enabled = false               -> the same
Every rendered variant: the canary's files, its srchost.json entry, its CANARY-OUT
rules and its isolate rule are present (the canary can't be removed); defcon.toml's
[[expected_accounts]] (defcon >= 0.5.0) are exactly the accounts that variant's phases create.
  updates     full: the 52security-only drop-in in www/ns/znc/logmon only, updates_overdue_hours
              36; [updates].enabled = false: none, 0
  apex        full: the apex redirect block imports security_headers (finding 6)
  isolate     full: every bridge but the backnet is default deny between containers, ARP
              only (finding 3); no blanket accept for a non-backnet bridge
  accounts    full, plus [backup].enabled, a [defcon].pull_authorized_keys_file and
              [viewers].user = "": vhbackup and spool listed (with 11-backup's and 08-defcon's
              home and shell), viewer not

Exit: 0 every variant behaved · 1 a variant didn't.
"""
import os
import re
import shutil
import tomllib
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "config.example.toml")
OFF_ALL = ("www", "ns", "znc", "honey")

FAILED = []


N_CHECKS = [0]   # every check counts; the run must reach 29 exactly


def ok(msg):
    print(f"PASS  {msg}")
    N_CHECKS[0] += 1


def bad(msg):
    print(f"FAIL  {msg}")
    FAILED.append(msg)
    N_CHECKS[0] += 1


def count_ok(expected):
    """A run with fewer (or more) checks than this test makes is a FAIL: a check that didn't
    run never passes."""
    if N_CHECKS[0] != expected:
        bad(f"{N_CHECKS[0]} checks ran, expected {expected}")


def variant(text, off):
    """config.example.toml with [roles.<r>] enabled = false for each r in off."""
    lines = text.split("\n")
    for r in off:
        head = next((i for i, l in enumerate(lines) if l.split("#")[0].strip() == f"[roles.{r}]"), None)
        i = head + 1 if head is not None else len(lines)
        while i < len(lines) and not lines[i].lstrip().startswith("["):
            m = re.match(r"^(enabled\s*=\s*)true\b(.*)$", lines[i])
            if m:
                lines[i] = m.group(1) + "false" + m.group(2)
                break
            i += 1
        else:
            sys.exit(f"test-render-variants: no `enabled = true` under [roles.{r}] in config.example.toml")
    return "\n".join(lines)


def run(argv):
    p = subprocess.run([sys.executable, "-I", "-B"] + argv, capture_output=True, text=True, cwd=ROOT)
    return p.returncode, p.stdout + p.stderr


def render(name, off, tmp):
    cfg = os.path.join(tmp, f"{name}.toml")
    out = os.path.join(tmp, f"{name}.out")
    with open(cfg, "w") as f:
        f.write(variant(open(EXAMPLE).read(), off))
    rc_c, out_c = run(["lib/config.py", "check", cfg])
    rc_r, out_r = run(["lib/render.py", cfg, out])
    return cfg, out, rc_c, out_c, rc_r, out_r


def canary_present(name, out):
    need = ["canary/etc/opencanaryd/opencanary.conf", "canary/etc/samba/smb.conf",
            "canary/etc/rsyslog.d/40-opencanary.conf", "canary/etc/systemd/resolved.conf.d/50-local.conf"]
    missing = [p for p in need if not os.path.exists(os.path.join(out, p))]
    nft = open(os.path.join(out, "host/etc/nftables.conf")).read()
    iso = open(os.path.join(out, "host/etc/nftables-isolate.nft")).read()
    src = open(os.path.join(out, "logmon/etc/rsyslog.d/srchost.json")).read()
    checks = {
        "canary files": not missing,
        # input and forward, IPv4 by its address and IPv6 by its fixed MAC (SR-18)
        "CANARY-OUT in input and forward": nft.count('log prefix "CANARY-OUT: "') == 4
            and nft.count('ether saddr $CANARY_MAC meta nfproto ipv6 limit rate') == 2 and "define CANARY_MAC = " in nft,
        "IPv6 neighbour discovery on the uplink only (SR-18)": "    icmpv6 type { nd-neighbor-solicit" not in nft
            and "iifname $PUBIF icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept" in nft
            and "nd-neighbor-advert } drop" in iso and "nd-neighbor-advert } accept" not in iso,
        "WireGuard -> canary": "ip daddr $CANARY accept" in nft,
        "isolate: backnet -> canary": "# any backnet source may reach the canary" in iso,
        "srchost.json: canary": '"value": "canary"' in src,
    }
    for what, good in checks.items():
        (ok if good else bad)(f"{name}: {what}" + (f" (missing {missing})" if what == "canary files" and missing else ""))


def accounts(out):
    d = tomllib.load(open(os.path.join(out, "logmon/etc/defcon/defcon.toml"), "rb"))
    return {(a["host"], a["name"]): (a["uid_min"], a["uid_max"], a["home"], a["shell"]) for a in d.get("expected_accounts", [])}


def main():
    with tempfile.TemporaryDirectory() as tmp:
        for name, off in (("full", ()), ("no-honey-znc", ("honey", "znc")), ("minimal", OFF_ALL)):
            cfg, out, rc_c, out_c, rc_r, out_r = render(name, off, tmp)
            if rc_r != 0:
                bad(f"{name}: render failed: {out_r.strip()[-200:]}")
                continue
            ok(f"{name}: renders ({out_r.strip().splitlines()[-1].split(' -> ')[0]})")
            if "\tFAIL\t" in out_c or rc_c != 0 and "config.roles" in out_c:
                bad(f"{name}: config.py check reports a role failure")
            canary_present(name, out)
            present = [r for r in off if os.path.isdir(os.path.join(out, r))]
            if present:
                bad(f"{name}: files rendered for {', '.join(present)} although off")
            elif off:
                ok(f"{name}: no files for {', '.join(off)}")
            want = {("irc", "viewer"), ("logmon", "defcon")} | ({("znc", "znc")} if "znc" not in off else set())
            got = set(accounts(out))
            (ok if got == want else bad)(f"{name}: expected_accounts {sorted(got)}" + ("" if got == want else f", want {sorted(want)}"))
            if name == "minimal":
                nft = open(os.path.join(out, "host/etc/nftables.conf")).read()
                (ok if "ct status dnat" not in nft else bad)("minimal: no public forwards (no dnat accepts)")
        # finding 6: the apex 301 imports the security headers (and with them -Server)
        caddy = open(os.path.join(tmp, "full.out", "www/etc/caddy/Caddyfile")).read()
        apex = re.search(r"(?ms)^example\.com \{\n(.*?)^\}", caddy)
        (ok if apex and "redir https://www.example.com{uri} permanent" in apex.group(1) and "import security_headers" in apex.group(1)
         else bad)(f"apex: the redirect block imports security_headers ({apex.group(1).split() if apex else 'no apex block'})")
        # finding 3: no bridge but the backnet is left open between containers
        iso = open(os.path.join(tmp, "full.out", "host/etc/nftables-isolate.nft")).read()
        bn = re.search(r'meta ibrname != "([^"]+)"', iso)
        rules = [l.strip() for l in iso.splitlines() if bn and l.strip().startswith(f'meta ibrname != "{bn.group(1)}"')]
        want = [f'meta ibrname != "{bn.group(1) if bn else "?"}" ' + x for x in
                ("ether type arp accept", "meta pkttype { broadcast, multicast } drop",
                 'limit rate 5/second log prefix "FWD-DROP: " level info', "drop")]
        (ok if rules == want else bad)(f"isolate: non-backnet bridges default deny, ARP only ({len(rules)} rules)" + ("" if rules == want else f": {rules}"))
        # the toggles: backup on, the digest pull key set, no viewer user
        text = open(EXAMPLE).read()
        for a, b in (('[backup]\nenabled = false', '[backup]\nenabled = true'),
                     ('pull_authorized_keys_file = ""', 'pull_authorized_keys_file = "/etc/vanityhost/pull_authorized_keys"'),
                     ('user                 = "viewer"', 'user                 = ""')):
            if text.count(a) != 1:
                sys.exit(f"test-render-variants: {a!r} not found exactly once in config.example.toml")
            text = text.replace(a, b)
        cfg, out = os.path.join(tmp, "accounts.toml"), os.path.join(tmp, "accounts.out")
        open(cfg, "w").write(text)
        rc, o = run(["lib/render.py", cfg, out])
        if rc != 0:
            bad(f"accounts: render failed: {o.strip()[-200:]}")
        else:
            got = accounts(out)
            want = {("irc", "vhbackup"): (100, 999, "/var/lib/vhbackup", "/bin/sh"),
                    ("logmon", "defcon"): (100, 999, "/nonexistent", "/usr/sbin/nologin"),
                    ("logmon", "spool"): (100, 999, "/var/spool/logmon/defcon", "/bin/sh"),
                    ("znc", "znc"): (100, 999, "/var/lib/znc", "/usr/sbin/nologin")}
            (ok if got == want else bad)(f"accounts: vhbackup and spool as 11-backup and 08-defcon create them, no viewer" +
                                         ("" if got == want else f": got {got}"))
        # [updates]: full has the drop-ins in exactly the auto-updated roles and the overdue
        # rule; enabled = false renders none and turns the rule off
        def updates(out):
            have = sorted(r for r in os.listdir(out) if os.path.exists(os.path.join(out, r, "etc/apt/apt.conf.d/52security-only")))
            d = tomllib.load(open(os.path.join(out, "logmon/etc/defcon/defcon.toml"), "rb"))
            return have, d.get("updates_overdue_hours")
        got = updates(os.path.join(tmp, "full.out"))
        want = (["logmon", "ns", "www", "znc"], 36)
        (ok if got == want else bad)(f"updates: drop-ins in {got[0]}, updates_overdue_hours {got[1]}" + ("" if got == want else f", want {want}"))
        text = open(EXAMPLE).read()
        a = '[updates]\nenabled = true'
        if text.count(a) != 1:
            sys.exit(f"test-render-variants: {a!r} not found exactly once in config.example.toml")
        cfg, out = os.path.join(tmp, "no-updates.toml"), os.path.join(tmp, "no-updates.out")
        open(cfg, "w").write(text.replace(a, '[updates]\nenabled = false'))
        rc, o = run(["lib/render.py", cfg, out])
        got = updates(out) if rc == 0 else None
        (ok if got == ([], 0) else bad)(f"no-updates: no drop-ins, updates_overdue_hours 0" + ("" if got == ([], 0) else f": got {got} {o.strip()[-200:]}"))
        # SR-21: the viewer user from the WireGuard network only by default; the setting off
        # renders it plain
        def allow(out):
            for l in open(os.path.join(out, "host/etc/ssh/sshd_config.d/10-hardening.conf")):
                if l.startswith("AllowUsers "):
                    return l.split()[1:]
        got = allow(os.path.join(tmp, "full.out"))
        (ok if got == ["admin", "viewer@10.20.0.0/24"] else bad)(f"sshd: AllowUsers {got} (viewer from the WireGuard network only)")
        a = "[host.sshd]                         # 10-hardening.conf\n"
        if text.count(a) != 1:
            sys.exit(f"test-render-variants: {a!r} not found exactly once in config.example.toml")
        cfg, out = os.path.join(tmp, "svc-any.toml"), os.path.join(tmp, "svc-any.out")
        open(cfg, "w").write(text.replace(a, a + "service_users_wireguard_only = false\n"))
        rc, o = run(["lib/render.py", cfg, out])
        got = allow(out) if rc == 0 else o.strip()[-200:]
        (ok if got == ["admin", "viewer"] else bad)(f"sshd: service_users_wireguard_only = false: AllowUsers {got}")
        open(cfg, "w").write(text.replace(a, a + 'service_users_wireguard_only = "yes"\n'))
        rc, o = run(["lib/config.py", "check", cfg])
        (ok if re.search(r"FAIL\s+config\.host\.sshd\.service_users_wireguard_only", o) else bad)("config check FAILs a non-boolean service_users_wireguard_only")
        # [logging.forward]: resumeInterval / resumeIntervalMax defaults, override, and fail-closed bounds
        fwd_default = open(os.path.join(tmp, "full.out", "www/etc/rsyslog.d/50-forward.conf")).read()
        (ok if ('action.resumeInterval="2"' in fwd_default
                and 'action.resumeIntervalMax="30"' in fwd_default
                and 'queue.maxDiskSpace="100m"' in fwd_default) else bad)(
            "50-forward.conf: default resumeInterval=2, resumeIntervalMax=30, queue.maxDiskSpace=100m")
        fwd_anchor = 'resume_interval_s     = 2           # initial retry wait (s) after logmon disconnect (1..300)\nresume_interval_max_s = 30          # max backoff cap (s) during logmon outage (resume_interval_s..3600)'
        if text.count(fwd_anchor) != 1:
            sys.exit("test-render-variants: logging.forward resume_interval lines not found in config.example.toml")
        cfg, out = os.path.join(tmp, "fwd-custom.toml"), os.path.join(tmp, "fwd-custom.out")
        open(cfg, "w").write(text.replace(fwd_anchor, "resume_interval_s = 5\nresume_interval_max_s = 60"))
        rc_c, out_c = run(["lib/config.py", "check", cfg])
        rc_r, out_r = run(["lib/render.py", cfg, out])
        fwd_custom = open(os.path.join(out, "www/etc/rsyslog.d/50-forward.conf")).read() if rc_r == 0 else ""
        (ok if rc_r == 0 and "\tFAIL\tconfig.logging.forward" not in out_c
            and 'action.resumeInterval="5"' in fwd_custom and 'action.resumeIntervalMax="60"' in fwd_custom else bad)(
            f"50-forward.conf: custom resume_interval_s=5 / resume_interval_max_s=60 renders")
        for label, repl in (
            ("resume_interval_s = 0", "resume_interval_s = 0\nresume_interval_max_s = 30"),
            ("resume_interval_max_s < resume_interval_s", "resume_interval_s = 10\nresume_interval_max_s = 5"),
            ("resume_interval_s = true (bool)", "resume_interval_s = true\nresume_interval_max_s = 30"),
            ("resume_interval_max_s > 3600", "resume_interval_s = 2\nresume_interval_max_s = 9999"),
        ):
            bcfg, bout = os.path.join(tmp, "fwd-bad.toml"), os.path.join(tmp, "fwd-bad.out")
            open(bcfg, "w").write(text.replace(fwd_anchor, repl))
            rc_c, out_c = run(["lib/config.py", "check", bcfg])
            rc_r, out_r = run(["lib/render.py", bcfg, bout])
            (ok if re.search(r"FAIL\s+config\.logging\.forward", out_c) and rc_r != 0 else bad)(
                f"50-forward.conf: bad value rejected by config check and render ({label})")
        for name, off, role in (("no-canary", ("canary",), "canary"), ("no-logmon", ("logmon",), "logmon")):
            cfg, out, rc_c, out_c, rc_r, out_r = render(name, off, tmp)
            msg = f"roles.{role} must be enabled"
            (ok if re.search(rf"FAIL\s+config\.roles\s+{re.escape(msg)}", out_c) else bad)(
                f"{name}: config.py check FAILs ({msg})")
            (ok if rc_r != 0 and msg in out_r else bad)(f"{name}: render refuses ({msg})")
    # a manifest role on the honeynet (addendum 8 bugs 2 and 3): the bridge's DHCP accept is
    # emitted before the role's per-address drops, with or without honey, with the bridge-wide
    # HONEY-IN drop; the honeypot's own address can't be reused
    with tempfile.TemporaryDirectory(prefix="test-render-hn-") as tmp:
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        for d in ("lib", "templates", "roles", "docs", "tools"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(repo, d), ignore=shutil.ignore_patterns("__pycache__", "target"))
        os.makedirs(os.path.join(repo, "lab"))
        shutil.copy(os.path.join(ROOT, "lab", "test-roles-pair.sh"), os.path.join(repo, "lab"))   # the fixture's lab_test
        fx = os.path.join(repo, "roles", "vcpair")
        shutil.copytree(os.path.join(ROOT, "lab", "fixtures", "roles", "vcpair"), fx)
        mf = os.path.join(fx, "manifest.toml")
        t = open(mf).read()
        a_ = 'bridges = [{ role = "private:pair", device = "eth0", ip_key = "spare_ip" }]'
        if t.count(a_) != 1:
            sys.exit("test-render-variants: the vcpair fixture's spare bridges line changed")
        open(mf, "w").write(t.replace(a_, 'bridges = [{ role = "honeynet", device = "eth0", ip_key = "spare_ip" }]'))
        base = open(EXAMPLE).read().replace('apt_proxy = ""  ', 'apt_proxy = "http://10.10.10.1:3142"', 1)
        pair = ('\n[secrets]\n' if "\n[secrets]" not in base else "") + \
            '\n[roles.vcpair]\nenabled = true\nbacknet_ip = "10.10.10.240"\nprivate_ip = "10.10.30.10"\n' \
            'fetch_ip = "10.10.30.11"\nspare_ip = "@SPARE@"\nprivate_cidr = "10.10.30.0/24"\nprivate_host_ip = "10.10.30.1"\n'
        base = re.sub(r"(?m)^\[secrets\][^\n]*\n", lambda m_: m_[0] + 'vcpair_token = "/nonexistent/token"\n', base, count=1) \
            if "\n[secrets]" in base else base + '\n[secrets]\nvcpair_token = "/nonexistent/token"\n'

        def rnd(name, text):
            cfg, out = os.path.join(tmp, name + ".toml"), os.path.join(tmp, name + ".out")
            open(cfg, "w").write(text)
            p = subprocess.run([sys.executable, "-I", "-B", "lib/render.py", cfg, out], capture_output=True, text=True, cwd=repo)
            conf = open(os.path.join(out, "host/etc/nftables.conf")).read() if p.returncode == 0 else ""
            return p.returncode, p.stdout + p.stderr, conf

        def order(conf):
            lines = [l.split("#")[0].strip() for l in conf.splitlines()]
            dhcp = [i for i, l in enumerate(lines) if l.startswith('iifname "honeynet" meta nfproto ipv4 udp dport 67 accept')]
            drop = [i for i, l in enumerate(lines) if "ip saddr 10.10.20.230" in l and l.endswith("drop") and "input" not in l]
            honey_in = any('iifname "honeynet" limit rate' in l and "HONEY-IN" in l for l in lines)
            return dhcp, drop, honey_in

        for name, off in (("honey on", False), ("honey off", True)):
            text = base + pair.replace("@SPARE@", "10.10.20.230")
            if off:
                text = variant(text, ("honey",))
            rc, o, conf = rnd(name.replace(" ", "-"), text)
            dhcp, drop, hin = order(conf)
            good = rc == 0 and len(dhcp) == 1 and drop and dhcp[0] < min(drop) and hin
            (ok if good else bad)(f"honeynet role, {name}: DHCP accept once, before the role's drops; HONEY-IN drop present"
                                  + ("" if good else f": rc {rc} dhcp {dhcp} drops {drop} honey-in {hin} {o.strip()[-300:]}"))
        # addendum 8 bug 4: an enabled manifest role's handled programs are in defcon's
        # [program_sources], bound to the containers that log them (ircbot: its two)
        bot = ('\n[roles.ircbot]\nenabled = true\nbacknet_ip = "10.10.10.225"\nprivate_cidr = "10.10.31.0/29"\n'
               'private_host_ip = "10.10.31.1"\nprivate_ip = "10.10.31.2"\nfetch_private_ip = "10.10.31.3"\n\n[ircbot]\n'
               'binary_file = "/x"\nbinary_sha256 = "00"\nfetch_binary_file = "/y"\nfetch_binary_sha256 = "00"\nznc_host = "10.10.10.223"\n')
        btext = re.sub(r"(?m)^\[secrets\][^\n]*\n", lambda m_: m_[0] + 'ircbot_auth_file = "/nonexistent/auth"\n', base, count=1)
        cfg_b, out_b = os.path.join(tmp, "bot.toml"), os.path.join(tmp, "bot.out")
        open(cfg_b, "w").write(btext + bot)
        p_ = subprocess.run([sys.executable, "-I", "-B", "lib/render.py", cfg_b, out_b], capture_output=True, text=True, cwd=repo)
        ps = {}
        if p_.returncode == 0:
            ps = tomllib.load(open(os.path.join(out_b, "logmon/etc/defcon/defcon.toml"), "rb")).get("program_sources", {})
        got = (ps.get("ircbot"), ps.get("ircbot-fetch"))
        (ok if got == (["ircbot"], ["ircbot-fetch"]) else bad)(
            "defcon [program_sources]: ircbot -> [ircbot], ircbot-fetch -> [ircbot-fetch] (manifest programs bound)"
            + ("" if got == (["ircbot"], ["ircbot-fetch"]) else f": got {got} {(p_.stdout + p_.stderr).strip()[-300:]}"))
        rc, o, _ = rnd("reuse", base + pair.replace("@SPARE@", "10.10.20.220"))
        (ok if rc != 0 and "10.10.20.220" in o and "honey" in o else bad)(
            "honeynet role on the honeypot's own address (10.10.20.220): refused" + ("" if rc != 0 else ": rendered"))
    # role keys are TOML values (addendum 4: bool rendered as True/False, lists not at all)
    sys.path.insert(0, os.path.join(ROOT, "lib"))
    import render as RD
    tpl = "a = @@{b}\nc = @@{n}\nd = @@{l}\ne = @@{e}\nf = \"@@{s}\"\n"
    vals = {"b": True, "n": 180, "l": ["#a", "#b \"q\""], "e": [], "s": "x"}
    try:
        got = tomllib.loads(RD.fill(tpl, {k: RD.toml_value(v) for k, v in vals.items()}))
    except (tomllib.TOMLDecodeError, RD.RenderError) as e:
        got = f"invalid: {e}"
    want = {"a": True, "c": 180, "d": ["#a", "#b \"q\""], "e": [], "f": "x"}
    (ok if got == want else bad)(f"role keys render as TOML values (bool, int, list[str], empty list)"
                                 + ("" if got == want else f": got {got!r}"))
    src = open(os.path.join(ROOT, "lib", "render.py")).read()
    (ok if 'toml_value(v) for k, v in r_["vals"].items()' in src else bad)("render passes role keys through toml_value")
    # defcon 0.8.6: internal_stale_per_ip_5m renders with default 100 (explicit or omitted) and honours override
    with tempfile.TemporaryDirectory(prefix="test-render-stale-") as tmp:
        base_txt = open(EXAMPLE).read()
        def load_th(cfg_txt, name):
            c = os.path.join(tmp, f"{name}.toml")
            o = os.path.join(tmp, f"{name}.out")
            open(c, "w").write(cfg_txt)
            rc, out = run(["lib/render.py", c, o])
            if rc != 0:
                return None, out.strip()[-200:]
            return tomllib.load(open(os.path.join(o, "logmon/etc/defcon/defcon.toml"), "rb"))["thresholds"].get("internal_stale_per_ip_5m"), ""
        v_ex, e1 = load_th(base_txt, "ex")
        (ok if v_ex == 100 else bad)(f"defcon.thresholds.internal_stale_per_ip_5m from example = {v_ex!r} {e1}")
        omitted_txt = re.sub(r"(?m)^internal_stale_per_ip_5m\s*=.*\n", "", base_txt)
        v_def, e2 = load_th(omitted_txt, "def")
        (ok if v_def == 100 else bad)(f"defcon.thresholds.internal_stale_per_ip_5m default when omitted = {v_def!r} {e2}")
        over_txt = re.sub(r"(?m)^internal_stale_per_ip_5m\s*=.*$", "internal_stale_per_ip_5m = 250", base_txt)
        v_ov, e3 = load_th(over_txt, "ov")
        (ok if v_ov == 250 else bad)(f"defcon.thresholds.internal_stale_per_ip_5m override = {v_ov!r} {e3}")
    count_ok(54)
    if FAILED:
        print(f"FAILED: {len(FAILED)}")
        return 1
    print(f"all variants behaved ({N_CHECKS[0]} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
