#!/usr/bin/env python3
"""Offline tests for lib/roles.py (docs/design/role-template.md §1, §2.1).

usage: python3 -I tools/test-roles.py

A valid manifest (the design's ircbot example, §5.1) must validate (positive control: a
validator refusing everything can't pass); then each invariant is broken on its own and must
fail with its own message. roles/_template must validate with its placeholders filled in, the
install order must follow `after`, and a cycle must fail. Every check counts; fewer than
expected is a FAIL (tests never pass by not looking).
Exit: 0 all passed · 1 a check failed.
"""
import copy
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
import roles  # noqa: E402

DOCS = {"runbook": {"ircbot-ssrf-blocked", "ircbot-auth-fail", "canary-hit", "web-probe"},
        "config": {"ircbot"}, "cheatsheet": {"ircbot"}}
D64 = "0" * 63 + "1"
GOOD = {
    "schema_version": 1, "name": "ircbot", "description": "IRC channel bot with SQLite state",
    "kind": "service", "after": ["znc"],
    "container": {"packages": ["ca-certificates", "sqlite3"], "verify_units": ["ircbot.service"],
                  "limits": {"memory": "256MiB", "cpu": "1", "processes": 128}},
    "network": {"egress": {"mode": "restricted", "allow": [
        {"proto": "tcp", "ports": [80, 443], "dest": "internet", "note": "URL titles and apt"},
        {"proto": "tcp", "ports": [6697], "dest": "config:ircbot.upstream_hosts", "note": "IRC over TLS"}]}},
    "accounts": [{"name": "ircbot", "home": "/var/lib/ircbot"}],
    "logging": {"programs": [{"name": "ircbot", "facility": "daemon", "forward_by_name": True, "disposition": "handled",
                              "rule_ids": ["ircbot-ssrf-blocked", "ircbot-auth-fail"]},
                             {"name": "ircbot-chatter", "facility": "daemon", "disposition": "ignored",
                              "reason": "start-up banner, no security signal"}]},
    "defcon_rules": [{"id": "ircbot-ssrf-blocked", "levels": [2], "program": "ircbot", "summary": "a private target refused",
                      "samples": ["2026-12-10T12:00:00+00:00 ircbot ircbot: FETCH-REFUSED reason=private_ip url=http://10.0.0.1/"]},
                     {"id": "ircbot-auth-fail", "levels": [3], "program": "ircbot", "summary": "upstream auth failures",
                      "samples": ["2026-12-10T12:00:00+00:00 ircbot ircbot: AUTH-FAIL upstream=znc"]}],
    "database": {"mode": "sqlite", "engine": "sqlite3", "path": "/var/lib/ircbot/bot.db",
                 "dump_command": ["sqlite3", "-readonly", "/var/lib/ircbot/bot.db", ".dump"]},
    "artefacts": [{"name": "ircbot", "kind": "binary", "version": "0.1.0", "install_path": "/usr/local/bin/ircbot",
                   "host_source_key": "ircbot.binary_file", "pinned_date": "2026-12-04",
                   "sha256": {"x86_64": "config:ircbot.binary_sha256", "aarch64": D64}}],
    "secrets": [{"name": "ircbot_auth", "config_key": "secrets.ircbot_auth_file", "dest_path": "/etc/ircbot/auth.toml",
                 "group": "ircbot", "mode": "0640", "format": "toml"}],
    "backup": {"paths": [{"path": "/etc/ircbot/config.toml"}], "db_dump": {"filename": "bot.db"}},
    "updates": {"non_apt_routine": "verify-pin"},
    "config_schema": {"section": "ircbot", "role_keys": {"backnet_ip": {"type": "ipv4", "required": True}},
                      "keys": {"nick": {"type": "str", "required": True, "neutral_visible": True}}},
    "selftest": {"lab_test": "lab/test-08-defcon.sh", "min_checks": 6},
    "docs": {"runbook_anchors": ["ircbot-ssrf-blocked", "ircbot-auth-fail"], "config_ref_section": "ircbot",
             "cheatsheet_section": "ircbot"},
}

N = {"ok": 0, "bad": 0}


def ok(msg):
    N["ok"] += 1
    print(f"PASS  {msg}")


def bad(msg):
    N["bad"] += 1
    print(f"FAIL  {msg}")


def toml(v, key=None):
    """a minimal TOML writer for the fixtures (tables, lists of tables, scalars, lists)"""
    def scalar(x):
        if isinstance(x, bool):
            return "true" if x else "false"
        if isinstance(x, (int, float)):
            return str(x)
        if isinstance(x, str):
            return '"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"'
        if isinstance(x, list):
            return "[" + ", ".join(scalar(y) for y in x) + "]"
        if isinstance(x, dict):
            return "{ " + ", ".join(f"{k} = {scalar(y)}" for k, y in x.items()) + " }"
        raise TypeError(x)
    lines, subs = [], []
    for k, x in v.items():
        if isinstance(x, dict):
            subs.append((k, x, False))
        elif isinstance(x, list) and x and all(isinstance(y, dict) for y in x):
            subs.append((k, x, True))
        else:
            lines.append(f"{k} = {scalar(x)}")
    out = "\n".join(lines) + "\n"
    for k, x, arr in subs:
        name = f"{key}.{k}" if key else k
        for y in (x if arr else [x]):
            out += f"\n[{'[' if arr else ''}{name}{']' if arr else ''}]\n" + toml(y, name)
    return out


def errs_of(m, name=None):
    _, e = roles.load_one("<test>", name or "ircbot", DOCS, toml(m))
    return e


def expect_fail(desc, mutate, pattern, name=None):
    m = copy.deepcopy(GOOD)
    mutate(m)
    e = errs_of(m, name)
    if any(re.search(pattern, x) for x in e):
        ok(f"refused: {desc}")
    else:
        bad(f"not refused: {desc} (errors: {e or 'none'})")


def main():
    e = errs_of(GOOD)
    ok("the valid manifest (design §5.1) validates") if not e else bad(f"the valid manifest is refused: {e}")
    m, _ = roles.load_one("<test>", "ircbot", DOCS, toml(GOOD))
    ok("defaults filled in (egress.deny_private true for restricted; shell nologin; uid 100-999)") if (
        m["network"]["egress"]["deny_private"] is True and m["accounts"][0]["shell"] == "/usr/sbin/nologin"
        and (m["accounts"][0]["uid_min"], m["accounts"][0]["uid_max"]) == (100, 999)) else bad("defaults not filled in")

    def put(path, val):
        def f(m):
            d = m
            for k in path[:-1]:
                d = d.setdefault(k, {}) if not isinstance(k, int) else d[k]
            d[path[-1]] = val
        return f

    cases = [
        ("an unknown top-level key", put(["colour"], "blue"), r"colour: unknown key"),
        ("an unknown nested key", put(["container", "privileged"], True), r"container\.privileged: unknown key"),
        ("a wrong type", put(["kind"], 3), r"kind: must be str"),
        ("schema_version 2", put(["schema_version"], 2), r"must be 1"),
        ("a name unlike its directory", put(["name"], "otherbot"), r"must equal its directory"),
        ("a missing [selftest]", lambda m: m.pop("selftest"), r"selftest: required"),
        ("both [container] and [[containers]]", put(["containers"], [{"suffix": "a"}, {"suffix": "b"}]), r"exactly one of \[container\]"),
        ("restricted egress without an allow list", put(["network", "egress", "allow"], []), r"egress\.allow: required"),
        ("an allow list with mode internet", put(["network", "egress", "mode"], "internet"), r"only with mode = \"restricted\""),
        ("self_fetch updates with egress none", lambda m: (m["network"]["egress"].update(mode="none", allow=[]),
                                                           m["updates"].update(self_fetch=True)), r"self_fetch = true"),
        ("apt auto on a decoy", lambda m: m.update(kind="decoy", network={"egress": {"mode": "none", "log_prefix": "CANARY-OUT: "}},
            backup={"enabled": False}, updates={"apt_strategy": "auto", "non_apt_routine": "verify-pin"}), r"never for a decoy"),
        ("an ignored program without a reason", put(["logging", "programs", 1, "reason"], "noise"), r"needs its reason"),
        ("a handled program without rule_ids", put(["logging", "programs", 0, "rule_ids"], []), r"names the defcon rules"),
        ("a rule id that is no rule", put(["logging", "programs", 0, "rule_ids"], ["ircbot-ssrf-blocked", "no-such-rule"]), r"neither in defcon_rules nor a core rule"),
        ("a core rule id (runbook entry) is accepted", None, None),
        ("a defcon rule on an unhandled program", put(["defcon_rules", 0, "program"], "ircbot-chatter"), r"must be a handled program"),
        ("defcon rule levels outside 1..5", put(["defcon_rules", 0, "levels"], [0]), r"subset of 1\.\.5"),
        ("a runbook anchor missing from docs/runbook.md", put(["docs", "runbook_anchors"], ["ircbot-ssrf-blocked", "ircbot-auth-fail", "ircbot-nope"]), r"no '## ircbot-nope'"),
        ("a defcon rule's anchor not in docs.runbook_anchors", put(["docs", "runbook_anchors"], ["ircbot-ssrf-blocked"]), r"must list 'ircbot-auth-fail'"),
        ("a config-reference section that doesn't exist", put(["docs", "config_ref_section"], "nowhere"), r"config_ref_section"),
        ("sqlite without a dump command", put(["database", "dump_command"], []), r"dump_command: required"),
        ("a socket server without a socket", lambda m: m["database"].update(mode="socket-server", engine="postgresql"), r"database\.socket: required"),
        ("a database port on a non-loopback address", put(["network", "ports"], {"listen": [{"proto": "tcp", "port": 5432, "bind": "backnet"}]}), r"socket invariant"),
        ("nesting with a non-journald log driver", lambda m: m.update(nesting={"enabled": True, "runtime": "podman", "log_driver": "json-file",
            "images": [{"name": "x1", "ref": "docker.io/x@sha256:" + "a" * 64, "pinned_date": "2026-12-01"}]}, sandbox={"systemd_profile": "nested-runtime"}), r"log_driver: must be \"journald\""),
        ("a nested image pinned by tag only", lambda m: m.update(nesting={"enabled": True, "runtime": "podman",
            "images": [{"name": "x1", "ref": "docker.io/x:latest", "pinned_date": "2026-12-01"}]}, sandbox={"systemd_profile": "nested-runtime"}), r"pinned by digest"),
        ("nesting on a decoy", lambda m: m.update(kind="decoy", nesting={"enabled": True, "runtime": "podman",
            "images": [{"name": "x1", "ref": "x@sha256:" + "a" * 64, "pinned_date": "2026-12-01"}]}), r"never on a required role or a decoy"),
        ("an artefact without pinned_date", lambda m: m["artefacts"][0].pop("pinned_date"), r"artefacts\[0\]\.pinned_date: required"),
        ("an artefact with a bad pinned_date", put(["artefacts", 0, "pinned_date"], "2026-13-40"), r"a date YYYY-MM-DD"),
        ("an artefact version 'latest'", put(["artefacts", 0, "version"], "latest"), r"no 'latest'"),
        ("a binary without sha256", put(["artefacts", 0, "sha256"], {}), r"sha256: required"),
        ("a sha256 that isn't 64 hex", put(["artefacts", 0, "sha256"], {"x86_64": "abc"}), r"64 lowercase hex"),
        ("artefacts without a non-apt routine", put(["updates", "non_apt_routine"], ""), r"non_apt_routine: required"),
        ("a secret readable by others", put(["secrets", 0, "mode"], "0644"), r"one of '0600', '0640'"),
        ("a secret outside [secrets]", put(["secrets", 0, "config_key"], "ircbot.password"), r"secrets\.<key>"),
        ("a secret owned by an undeclared account", put(["secrets", 0, "owner"], "mallory"), r"root or a declared account"),
        ("an account with a login shell", put(["accounts", 0, "shell"], "/bin/bash"), r"accounts\[0\]\.shell"),
        ("/bin/sh without forced_ssh", put(["accounts", 0, "shell"], "/bin/sh"), r"only with forced_ssh"),
        ("an account with UID 0 allowed", put(["accounts", 0, "uid_min"], 0), r"never UID 0"),
        ("an account named root", put(["accounts", 0, "name"], "root"), r"not root"),
        ("home and home_key both", put(["accounts", 0, "home_key"], "roles.ircbot.home"), r"exactly one of home or home_key"),
        ("honeynet with DNS to the host", put(["network", "bridges"], [{"role": "honeynet", "device": "eth0", "ip_key": "honeynet_ip"}]) , None),
        ("a private bridge on a single-container role", put(["network", "bridges"], [{"role": "private:db", "device": "eth1", "ip_key": "db_ip"}]), r"private bridge on a single-container role"),
        ("a defcon rule without samples", lambda m: m["defcon_rules"][0].pop("samples"), r"samples: required"),
        ("a defcon rule with an empty samples list", put(["defcon_rules", 0, "samples"], []), r"at least one verbatim line"),
        ("a sample that isn't a stored log line", put(["defcon_rules", 0, "samples"], ["FETCH-REFUSED reason=x"]), r"as logmon stores it"),
        ("a NAT'd private bridge", lambda m: m.update(container=None) or m.pop("container") or m.update(
            containers=[{"suffix": "a"}, {"suffix": "b"}],
            network=dict(m["network"], private_bridges=[{"label": "db", "cidr_key": "roles.ircbot.private_cidr",
                                                         "host_ip_key": "roles.ircbot.private_host_ip", "nat": True}])), r"never NATs"),
        ("internet egress without a reason", lambda m: m["network"]["egress"].update(mode="internet", allow=[]), r"needs a reason"),
        ("internet egress reaching private ranges", lambda m: m["network"]["egress"].update(mode="internet", allow=[], deny_private=False,
                                                                                            reason="link previews of arbitrary URLs"), r"never with mode"),
        ("a non-decoy role without a backup", put(["backup", "enabled"], False), r"only decoys"),
        ("a backup with nothing in it", lambda m: (m.update(backup={"paths": []}), m["database"].update(mode="none", engine="", path="", dump_command=[]),
                                                   m.update(secrets=[])), r"nothing to back up"),
        ("required = true on an optional role", put(["required"], True), r"only logmon and canary"),
        ("phase 06-logmon for another role", put(["phase"], "06-logmon"), r"only logmon"),
        ("updates.order last for another role", put(["updates", "order"], "last"), r"reserved for logmon"),
        ("a decoy that is backed up", lambda m: m.update(kind="decoy", network={"egress": {"mode": "none", "log_prefix": "CANARY-OUT: "}},
            updates={"apt_strategy": "rebuild-only", "non_apt_routine": "verify-pin"}), r"decoy carries no state"),
        ("neutral_allow_words on a non-decoy", put(["container", "neutral_allow_words"], ["opencanary"]), r"only decoys"),
        ("public ports without a public_ip key", put(["network", "ports"], {"public": [{"proto": "tcp", "port": 443}]}), r"role_keys\.public_ip"),
        ("a port with both port and port_key", put(["network", "ports"], {"listen": [{"proto": "tcp", "port": 80, "port_key": "roles.ircbot.port"}]}), r"exactly one of port"),
        ("a viewer template under another role", put(["viewers"], [{"name": "botlog", "template": "roles/www/templates/host/usr/local/bin/botlog", "summary": "the bot's log"}]), r"this role's own templates"),
        ("a lab test that doesn't exist", put(["selftest", "lab_test"], "roles/ircbot/tests/lab.sh"), r"no such file"),
        ("a reserved name", lambda m: m.update(name="backup"), r"reserved"),
        ("an unknown config_schema key type", put(["config_schema", "keys", "nick", "type"], "float"), r"one of 'str'"),
        ("an unknown key in a config_schema descriptor", put(["config_schema", "keys", "nick", "secret"], True), r"unknown key"),
    ]
    for desc, mut, pat in cases:
        if mut is None:   # a core rule (any runbook anchor) is a valid rule id
            m = copy.deepcopy(GOOD)
            m["logging"]["programs"][0]["rule_ids"].append("web-probe")
            e = errs_of(m)
            ok(f"accepted: {desc}") if not e else bad(f"refused: {desc}: {e}")
            continue
        if pat is None:   # honeynet: allow_dns_host defaults false there, set it true explicitly
            m = copy.deepcopy(GOOD)
            mut(m)
            m["network"]["egress"]["allow_dns_host"] = True
            e = errs_of(m)
            ok(f"refused: {desc}") if any("SR-16" in x for x in e) else bad(f"not refused: {desc} ({e})")
            continue
        expect_fail(desc, mut, pat, "backup" if desc == "a reserved name" else None)

    # install order and cycles (discover-level)
    a = {"name": "aaa", "phase": "07-roles", "after": ["ccc"]}
    b = {"name": "bbb", "phase": "07-roles", "after": []}
    c = {"name": "ccc", "phase": "07-roles", "after": ["bbb"]}
    lm = {"name": "logmon", "phase": "06-logmon", "after": []}
    out, e = roles.order([a, b, c, lm])
    names = [x["name"] for x in out]
    ok(f"install order follows phase and after: {' '.join(names)}") if names == ["logmon", "bbb", "ccc", "aaa"] and not e \
        else bad(f"install order {names} {e}")
    _, e = roles.order([dict(a, after=["ccc"]), dict(c, after=["aaa"])])
    ok("an after cycle is refused") if any("cycle" in x for x in e) else bad(f"a cycle wasn't refused: {e}")
    _, e = roles.order([dict(b, after=["nosuch"])])
    ok("after naming no role is refused") if any("no such role" in x for x in e) else bad(f"after nosuch: {e}")

    # the skeleton and the repo's own roles
    ms, e = roles.discover(names=["_template"])
    ok("roles/_template validates (placeholders filled in, doc stubs not merged)") if not e else bad(f"roles/_template: {e}")
    ms, e = roles.discover()
    ok(f"every roles/*/manifest.toml in the repo validates ({len(ms)})") if not e else bad(f"repo roles: {e}")

    # Decision #1 revised (2026-12-10): apt auto needs no role egress; the default is "none"
    m = copy.deepcopy(GOOD)
    m["network"]["egress"] = {"mode": "none"}
    e = errs_of(m)
    ok("egress none with apt auto: valid (updates come through 12-updates)") if not e else bad(f"egress none with apt auto refused: {e}")
    m = copy.deepcopy(GOOD)
    m["network"].pop("egress")
    mm, e = roles.load_one("x", "ircbot", roles.docs_anchors(), toml(m))
    ok("network.egress.mode defaults to \"none\"") if mm and mm["network"]["egress"]["mode"] == "none" and not \
        [x for x in e if "egress" in x] else bad(f"egress default: {mm and mm['network']['egress']} {e}")

    # tools/new-role, in a throwaway copy of the repo (never writes into roles/ here)
    import shutil
    import subprocess
    import tempfile
    tmp = tempfile.mkdtemp(prefix="test-roles-")
    try:
        for d in ("lib", "docs", "roles/_template"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(tmp, d), ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(os.path.join(tmp, "tools"))
        shutil.copy2(os.path.join(ROOT, "tools", "new-role"), os.path.join(tmp, "tools", "new-role"))
        nr = os.path.join(tmp, "tools", "new-role")
        combos = [["demoa"], ["demob", "--public", "--db", "sqlite", "--apparmor"], ["democ", "--db", "postgresql"],
                  ["demod", "--nesting", "podman"], ["demoe", "--db", "mariadb", "--public"]]
        for args in combos:
            r = subprocess.run([sys.executable, "-I", nr] + args, capture_output=True, text=True)
            left = [ln for ln in r.stdout.splitlines() if "@@{" in ln]
            d = os.path.join(tmp, "roles", args[0])
            unfilled = [f for dd, _, fs in os.walk(d) for f in fs if "@@{" in open(os.path.join(dd, f), encoding="utf-8").read() or "@@{" in f]
            mtext = open(os.path.join(d, "manifest.toml"), encoding="utf-8").read() if os.path.isfile(os.path.join(d, "manifest.toml")) else ""
            egress_none = re.search(r'^\[network\.egress\]\nmode = "none"', mtext, re.M) and not re.search(r"^\[\[network\.egress\.allow\]\]", mtext, re.M)
            if r.returncode == 0 and mtext and not unfilled and not left and egress_none:
                ok(f"new-role {' '.join(args)}: created, placeholders filled, egress \"none\" with no allow, only TODOs left")
            else:
                bad(f"new-role {' '.join(args)}: rc={r.returncode} unfilled={unfilled} {r.stdout[-300:]} {r.stderr[-200:]}")
        aa = os.path.isfile(os.path.join(tmp, "roles", "demob", "templates", "etc", "apparmor.d", "vanityhost.demob"))
        na = not os.path.exists(os.path.join(tmp, "roles", "demoa", "templates", "etc", "apparmor.d"))
        ok("--apparmor keeps the profile stub; without it, none") if aa and na else bad(f"apparmor stub: kept={aa} absent-without={na}")
        for args, why in ((["www"], "an existing role"), (["Bad_name"], "an invalid name"), (["demoa"], "a role that exists"),
                          (["zz1", "--db", "oracle"], "an unknown engine"), (["zz2", "--nesting", "lxc"], "an unknown runtime")):
            r = subprocess.run([sys.executable, "-I", nr] + args, capture_output=True, text=True)
            made = os.path.exists(os.path.join(tmp, "roles", args[0])) and args[0] != "demoa"
            ok(f"new-role refuses {why} (exit 2, nothing created)") if r.returncode == 2 and not made else \
                bad(f"new-role {args}: rc={r.returncode} made={made}")
        leftovers = [e for e in os.listdir(os.path.join(tmp, "roles")) if e.startswith(".new-")]
        ok("no half-made role left behind") if not leftovers else bad(f"temporary directories left: {leftovers}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # tools/role-rule-samples.py (the gate's forged-line test) on a fixture role: a sample that
    # raises its rule passes, one that doesn't fails (needs the built defcon and a rendered toml)
    dbin = os.path.join(ROOT, "components", "defcon", "target", "release", "defcon")
    dtoml = os.environ.get("VH_TEST_DEFCON_TOML", "")
    tmp = tempfile.mkdtemp(prefix="test-roles-s-")
    try:
        for d in ("lib", "docs"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(tmp, d), ignore=shutil.ignore_patterns("__pycache__"))
        for f in ("config-reference.md", "cheatsheet.md"):  # the fixture's doc sections, in the copy only
            with open(os.path.join(tmp, "docs", f), "a", encoding="utf-8") as fh:
                fh.write("\n## ircbot\n")
        if not (os.access(dbin, os.X_OK) and os.path.isfile(dtoml)):
            bad(f"role-rule-samples: needs {dbin} and VH_TEST_DEFCON_TOML (a rendered defcon.toml): not run")
            bad("role-rule-samples: not run")
        else:
            bo = "2026-12-10T12:00:00+00:00 irc kernel: BOT-OUT: IN=incusbr0 OUT=eth0 SRC=10.10.10.240 DST=169.254.169.254 LEN=60 PROTO=TCP SPT=40000 DPT=80"
            for samples, want_rc, what in (([bo], 0, "a sample that raises bot-egress passes"),
                                           ([bo, bo.replace("BOT-OUT:", "BOT-XX:")], 1, "a sample that raises nothing fails")):
                m = copy.deepcopy(GOOD)
                m["logging"]["programs"][0]["rule_ids"] = ["bot-egress"]
                m["docs"]["runbook_anchors"] = ["bot-egress"]
                m["defcon_rules"] = [{"id": "bot-egress", "levels": [2], "program": "kernel", "summary": "the bot's egress", "samples": samples}]
                os.makedirs(os.path.join(tmp, "roles", "ircbot"), exist_ok=True)
                open(os.path.join(tmp, "roles", "ircbot", "manifest.toml"), "w").write(toml(m))
                r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "role-rule-samples.py"), dbin, dtoml, tmp],
                                   capture_output=True, text=True)
                ok(f"role-rule-samples: {what}") if r.returncode == want_rc and "control ok" in r.stdout else \
                    bad(f"role-rule-samples ({what}): rc={r.returncode} {r.stdout[-300:]} {r.stderr[-300:]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    want = 2 + 2 + 2 + len(cases) + 3 + 2 + 5 + 1 + 5 + 1
    total = N["ok"] + N["bad"]
    if total != want:
        bad(f"ran {total} checks, expected {want}")
    print(f"test-roles: {N['ok']} passed, {N['bad']} failed")
    return 1 if N["bad"] else 0


if __name__ == "__main__":
    sys.exit(main())
