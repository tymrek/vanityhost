#!/usr/bin/env python3
"""vanityhost role manifests (docs/design/role-template.md). Read-only; never writes anything
but the JSON file it is asked for.

usage:
  python3 -I lib/roles.py check [NAME...]      # validate roles/*/manifest.toml (or the named
                                               # ones); one "FAIL <role>: <why>" line per error
  python3 -I lib/roles.py json OUT [NAME...]   # the validated manifests, defaults filled in, as
                                               # JSON (rendered roles-check.json: 65-roles reads it
                                               # with no TOML parser)
  python3 -I lib/roles.py list                 # the discovered role names, install order

A directory under roles/ without manifest.toml is not a role yet (roles/honey holds the
honeypot's constraints until migration step 5); roles/_template is the skeleton, checked only
when named (`check _template` runs with its placeholders filled in, as tools/new-role does).

Every key is checked against the schema in the design (§1): an unknown key at any level, a
wrong type or an invalid value is an error, never a warning (fail closed). Cross-field rules:
the nesting log driver, digest-pinned images, the database socket invariant, ignored-program
reasons, egress vs updates (Decision #1), pinned_date on every pin (Decision #7), and the
runbook / config-reference / cheat-sheet anchors (§0 rule 9).

Exit: 0 valid · 1 an error found · 2 usage or unreadable file.
"""
import datetime
import json
import os
import re
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME_RE = r"^[a-z][a-z0-9]{1,15}$"
# names a role can't have (tools/new-role refuses them too); the six legacy roles are reserved
# until each is migrated into roles/<name>/ (then its own manifest claims the name)
RESERVED = {"host", "common", "all", "default", "admin", "root", "system", "systemd", "incus", "backnet",
            "honeynet", "wireguard", "uplink", "defcon", "backup", "updates", "disk", "viewers", "secrets",
            "preflight", "generated", "_template", "_parts"}
LEGACY_ROLES = ("www", "ns", "logmon", "canary", "znc", "honey")
KERNEL_PREFIXES = ("FWD-DROP: ", "CANARY-OUT: ", "HONEY-OUT: ", "HONEY-IN: ", "BOT-OUT: ")
DB_PORTS = {"postgresql": 5432, "mariadb": 3306}


class Bad(Exception):
    pass


# ---- schema ---------------------------------------------------------------------------------
# A field: (type, default, check). type: "str" "int" "bool" "list[str]" "list[int]" "table"
# (a free table: checked by `check`), a dict (a sub-table schema) or ("list", dict) (a list of
# tables). default REQ: required. check(value, path) raises Bad.
REQ = object()


def rx(pattern, what=None):
    def f(v, p):
        if not re.fullmatch(pattern, v):
            raise Bad(f"{p} = {v!r}: {what or 'must match ' + pattern}")
    return f


def one_of(*opts):
    def f(v, p):
        if v not in opts:
            raise Bad(f"{p} = {v!r}: one of {', '.join(repr(o) for o in opts)}")
    return f


def each(check):
    def f(v, p):
        for i, x in enumerate(v):
            check(x, f"{p}[{i}]")
    return f


def absolute(v, p):
    if v and not (v.startswith("/") and ".." not in v.split("/")):
        raise Bad(f"{p} = {v!r}: an absolute path without '..'")


def date(v, p):
    try:
        datetime.date.fromisoformat(v)
    except ValueError:
        raise Bad(f"{p} = {v!r}: a date YYYY-MM-DD") from None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        raise Bad(f"{p} = {v!r}: a date YYYY-MM-DD")


def port_range(v, p):
    if not 0 <= v <= 65535:
        raise Bad(f"{p} = {v}: a port 1..65535 (0 = use port_key)")


DOTTED = r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$"
PATHKEY = r"^(/[^\s]*|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$"

LIMITS = {"memory": ("str", "", rx(r"^([1-9][0-9]*(MiB|GiB))?$", "like 512MiB or 1GiB")),
          "cpu": ("str", "", rx(r"^([1-9][0-9]*)?$", "a whole number of CPUs")),
          "processes": ("int", 0, None)}
CONTAINER = {"image": ("str", "", rx(r"^([a-z0-9._-]+:[a-z0-9./_-]+)?$", "like images:debian/13")),
             "packages": ("list[str]", [], each(rx(r"^[a-z0-9][a-z0-9+.-]+$", "a Debian package name"))),
             "verify_units": ("list[str]", [], each(rx(r"^[A-Za-z0-9@._-]+\.(service|timer|socket)$", "a unit name"))),
             "mask_units": ("list[str]", [], each(rx(r"^[A-Za-z0-9@._-]+\.(service|timer|socket)$", "a unit name"))),
             "limits": (LIMITS, {}, None),
             "neutral_allow_words": ("list[str]", [], each(rx(r"^[a-z0-9._-]{3,}$", "a lowercase word")))}
CONTAINERS_ENTRY = dict(CONTAINER, suffix=("str", REQ, rx(r"^[a-z0-9]{1,12}$")))
PORT_FIELDS = {"proto": ("str", REQ, one_of("tcp", "udp")), "port": ("int", 0, port_range),
               "port_key": ("str", "", rx(r"^([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)?$", "a dotted config key"))}
LISTEN = dict(PORT_FIELDS, bind=("str", "any", one_of("backnet", "honeynet", "loopback", "any")),
              optional=("bool", False, None))
PUBLIC = dict(PORT_FIELDS, source=("str", "any", rx(r"^(any|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$", "'any' or config:<dotted>")),
              snat=("bool", False, None), ping_limit_key=("str", "", rx(r"^([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)?$")))
WGPORT = dict(PORT_FIELDS, proto=("str", REQ, one_of("tcp", "udp", "any")),
              toggle_key=("str", "", rx(r"^([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)?$")))
BNPORT = dict(PORT_FIELDS, proto=("str", REQ, one_of("tcp", "udp", "any")),
              **{"from": ("list[str]", ["any"], each(rx(r"^(any|role:[a-z][a-z0-9]{1,15})$", "'any' or role:<name>")))})
ALLOW = {"proto": ("str", REQ, one_of("tcp", "udp")),
         "ports": ("list[int]", REQ, each(lambda v, p: None if 1 <= v <= 65535 else (_ for _ in ()).throw(Bad(f"{p} = {v}: a port 1..65535")))),
         "dest": ("str", REQ, rx(r"^(internet|cidr:[0-9a-f.:/]+|role:[a-z][a-z0-9]{1,15}|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$",
                                 "internet, cidr:<cidr>, role:<name> or config:<dotted>")),
         "note": ("str", REQ, rx(r"^.{3,200}$", "a short note"))}
NETWORK = {
    "private_bridges": (("list", {"label": ("str", REQ, rx(r"^[a-z][a-z0-9]{1,11}$")),
                                  "cidr_key": ("str", REQ, rx(DOTTED)), "host_ip_key": ("str", REQ, rx(DOTTED)),
                                  "nat": ("bool", False, None)}), [], None),
    "bridges": (("list", {"role": ("str", REQ, rx(r"^(backnet|honeynet|private:[a-z][a-z0-9]{1,11})$", "backnet, honeynet or private:<label>")),
                          "device": ("str", REQ, rx(r"^eth[0-9]$")), "ip_key": ("str", REQ, rx(r"^[a-z][a-z0-9_]*$")),
                          "nat": ("bool", None, None)}),
                [{"role": "backnet", "device": "eth0", "ip_key": "backnet_ip"}], None),
    "ports": ({"listen": (("list", LISTEN), [], None), "public": (("list", PUBLIC), [], None),
               "wireguard": (("list", WGPORT), [], None), "backnet": (("list", BNPORT), [], None)}, {}, None),
    # default-deny (2026-12-10): a role gets outbound access only for what it declares
    "egress": ({"mode": ("str", "none", one_of("none", "restricted", "internet")),
                "deny_private": ("bool", None, None), "allow_dns_host": ("bool", None, None),
                "log_prefix": ("str", "FWD-DROP: ", one_of(*KERNEL_PREFIXES)),
                "input_log_prefix": ("str", "FWD-DROP: ", one_of(*KERNEL_PREFIXES)),
                "stale_tcp_silent": ("bool", False, None),
                "reason": ("str", "", None),
                "allow": (("list", ALLOW), [], None)}, {}, None),
}
ACCOUNT = {"name": ("str", REQ, rx(r"^([a-z_][a-z0-9_-]{0,30}|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$", "a user name or config:<dotted>")),
           "system": ("bool", True, None), "uid_min": ("int", None, None), "uid_max": ("int", None, None),
           "home": ("str", "", absolute), "home_key": ("str", "", rx(r"^([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)?$")),
           "shell": ("str", "/usr/sbin/nologin", one_of("/usr/sbin/nologin", "/bin/false", "/bin/sh")),
           "forced_ssh": ("bool", False, None),
           "when_config": ("str", "", rx(r"^([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)?$"))}
GROUP = {"user": ("str", REQ, rx(r"^([a-z_][a-z0-9_-]{0,30}|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$")),
         "group": ("str", REQ, rx(r"^[a-z_][a-z0-9_-]{0,30}$"))}
PROGRAM = {"name": ("str", REQ, rx(r"^[a-zA-Z0-9._()/-]+$")), "facility": ("str", REQ, one_of(
               "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
               "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7")),
           "forward_by_name": ("bool", False, None), "disposition": ("str", REQ, one_of("handled", "ignored")),
           "rule_ids": ("list[str]", [], None), "reason": ("str", "", None)}
LOGGING = {"forward": ("bool", True, None), "heartbeat": ("bool", True, None), "quarantine": ("bool", False, None),
           "quarantine_allow": ("list[str]", [], None), "programs": (("list", PROGRAM), [], None),
           "imfiles": (("list", {"path": ("str", REQ, rx(PATHKEY, "an absolute path or config:<dotted>")),
                                 "tag": ("str", REQ, rx(r"^[a-zA-Z0-9._-]+$")),
                                 "facility": ("str", "local6", rx(r"^local[0-7]$"))}), [], None)}
RULE = {"id": ("str", REQ, rx(r"^[a-z][a-z0-9-]{2,40}$")), "levels": ("list[int]", REQ, None),
        "program": ("str", REQ, None), "runbook_anchor": ("str", None, rx(r"^[a-z0-9][a-z0-9-]*$")),
        "summary": ("str", REQ, rx(r"^.{5,200}$", "a one-line summary")),
        # policy (2026-12-10): each rule a role ships has a forged-line test: verbatim lines as
        # logmon stores them ("<iso time> <host> <program>: <message>"); the security gate
        # replays them through defcon and requires this rule at one of its levels
        "samples": ("list[str]", REQ, each(rx(r"^\S+ \S+ [^\s:]+: .+$", "a log line as logmon stores it: '<time> <host> <program>: <message>'")))}
DATABASE = {"mode": ("str", "none", one_of("none", "sqlite", "socket-server")), "engine": ("str", "", None),
            "path": ("str", "", absolute), "socket": ("str", "", absolute), "dump_command": ("list[str]", [], None)}
IMAGE = {"name": ("str", REQ, rx(r"^[a-z0-9][a-z0-9._-]{1,40}$")),
         "ref": ("str", REQ, rx(r"^[^:@\s]+(:[^@\s]+)?@sha256:[0-9a-f]{64}$", "pinned by digest: name[:tag]@sha256:<64 hex>")),
         "pinned_date": ("str", REQ, date)}
NESTING = {"enabled": ("bool", False, None), "runtime": ("str", "", None), "log_driver": ("str", "journald", None),
           "network_mode": ("str", "host", one_of("host", "bridge")), "images": (("list", IMAGE), [], None)}
ARTEFACT = {"name": ("str", REQ, rx(r"^[a-z0-9][a-z0-9._-]{1,40}$")),
            "kind": ("str", REQ, one_of("binary", "tarball", "venv-constraints", "oci-image")),
            "version": ("str", REQ, rx(r"^(?!latest$)[0-9A-Za-z][0-9A-Za-z.+_-]*$", "a pinned version (no 'latest', no ranges)")),
            "install_path": ("str", REQ, absolute), "host_source_key": ("str", "", rx(r"^([a-z][a-z0-9_]*(\.[a-z0-9_]+)+)?$")),
            "constraints_file": ("str", "", rx(r"^(roles/[a-z][a-z0-9]{1,15}/[A-Za-z0-9._/-]+)?$", "a repo-relative file under roles/<role>/")),
            "sha256": ("table", {}, None), "pinned_date": ("str", REQ, date)}
SECRET = {"name": ("str", REQ, rx(r"^[a-z][a-z0-9_]{1,40}$")),
          "config_key": ("str", REQ, rx(r"^secrets\.[a-z][a-z0-9_]*$", "secrets.<key>")),
          "dest_path": ("str", REQ, absolute), "owner": ("str", "root", None), "group": ("str", "root", None),
          "mode": ("str", "0600", one_of("0600", "0640")), "format": ("str", "raw", one_of("toml", "json", "env", "raw")),
          "required": ("bool", True, None), "backup_exclude": ("bool", False, None)}
BACKUP = {"enabled": ("bool", True, None),
          "paths": (("list", {"path": ("str", REQ, rx(r"^(/[^\s]*|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$")),
                              "mode": ("str", "plain", one_of("plain", "sealed")), "preserve_meta": ("bool", False, None),
                              "optional": ("bool", False, None)}), [], None),
          "db_dump": ({"filename": ("str", REQ, rx(r"^[A-Za-z0-9._-]+$")), "mode": ("str", "sealed", one_of("plain", "sealed"))}, None, None)}
UPDATES = {"apt_strategy": ("str", "auto", one_of("auto", "manual-refresh", "rebuild-only")),
           "order": ("str", "normal", one_of("normal", "last")),
           # the role's own processes download updates (pip, podman auto-update, a pull inside
           # the container): only then does it need egress for updates (Decision #1, 2026-12-10)
           "self_fetch": ("bool", False, None),
           "non_apt_routine": ("str", "", rx(r"^(|verify-pin|verify-freeze|verify-digest|script:roles/[a-z][a-z0-9]{1,15}/hooks/[a-z0-9-]+\.sh)$")),
           "post_verify": (("list", {"kind": ("str", REQ, one_of("version-prefix", "command")),
                                     "cmd": ("list[str]", REQ, None), "expect_prefix": ("str", "", None)}), [], None)}
SANDBOX = {"systemd_profile": ("str", "strict", one_of("strict", "package-unit", "nested-runtime")),
           "apparmor_profile": ("str", "", rx(r"^(roles/[a-z][a-z0-9]{1,15}/templates/etc/apparmor\.d/[A-Za-z0-9._-]+)?$"))}
VIEWER = {"name": ("str", REQ, rx(r"^[a-z][a-z0-9-]{1,24}$")),
          "template": ("str", REQ, rx(r"^roles/[a-z][a-z0-9]{1,15}/templates/host/usr/local/bin/[a-z][a-z0-9-]{1,24}$")),
          "arg_mode": ("str", "lines", one_of("none", "lines", "lines-wide", "count")),
          "timer_unit": ("str", "", rx(r"^([a-z][a-z0-9-]*\.timer)?$")),
          "summary": ("str", REQ, rx(r"^.{5,120}$", "a one-line summary (<= 120 chars)"))}
KEYDESC = {"type": ("str", REQ, one_of("str", "int", "bool", "ipv4", "port", "list[int]", "list[str]")),
           "required": ("bool", False, None), "default": ("any", None, None), "neutral_visible": ("bool", False, None)}
CONFIG_SCHEMA = {"role_keys": ("table", {}, None), "section": ("str", "", rx(r"^([a-z][a-z0-9_]{1,30})?$")),
                 "keys": ("table", {}, None)}
SELFTEST = {"passive_script": ("str", "", rx(r"^(roles/[a-z][a-z0-9]{1,15}/tests/[A-Za-z0-9._-]+\.sh)?$")),
            "lab_test": ("str", REQ, rx(r"^(roles/[a-z][a-z0-9]{1,15}/tests/[A-Za-z0-9._-]+\.sh|lab/test-[a-z0-9-]+\.sh)$")),
            "min_checks": ("int", 1, lambda v, p: None if v >= 1 else (_ for _ in ()).throw(Bad(f"{p} = {v}: at least 1")))}
DOCS = {"runbook_anchors": ("list[str]", [], None), "config_ref_section": ("str", REQ, rx(r"^[a-z0-9][a-z0-9-]*$")),
        "cheatsheet_section": ("str", REQ, rx(r"^[a-z0-9][a-z0-9-]*$"))}
TOP = {"schema_version": ("int", REQ, lambda v, p: None if v == 1 else (_ for _ in ()).throw(Bad(f"{p} = {v}: must be 1"))),
       "name": ("str", REQ, rx(NAME_RE, "2-16 lowercase letters and digits, starting with a letter")),
       "description": ("str", REQ, rx(r"^[^\n]{1,120}$", "one line, 1-120 characters")),
       "kind": ("str", "service", one_of("service", "decoy", "infra")), "required": ("bool", False, None),
       "phase": ("str", "07-roles", one_of("06-logmon", "07-roles")), "after": ("list[str]", [], each(rx(NAME_RE))),
       "container": (CONTAINER, None, None), "containers": (("list", CONTAINERS_ENTRY), None, None),
       "network": (NETWORK, {}, None), "accounts": (("list", ACCOUNT), [], None), "groups": (("list", GROUP), [], None),
       "logging": (LOGGING, {}, None), "defcon_rules": (("list", RULE), [], None), "database": (DATABASE, {}, None),
       "nesting": (NESTING, {}, None), "artefacts": (("list", ARTEFACT), [], None), "secrets": (("list", SECRET), [], None),
       "backup": (BACKUP, {}, None), "updates": (UPDATES, {}, None), "sandbox": (SANDBOX, {}, None),
       "viewers": (("list", VIEWER), [], None), "config_schema": (CONFIG_SCHEMA, {}, None),
       "selftest": (SELFTEST, REQ, None), "docs": (DOCS, REQ, None)}


def typed(v, t, p):
    ok = {"str": isinstance(v, str), "int": isinstance(v, int) and not isinstance(v, bool),
          "bool": isinstance(v, bool), "table": isinstance(v, dict), "any": True,
          "list[str]": isinstance(v, list) and all(isinstance(x, str) for x in v),
          "list[int]": isinstance(v, list) and all(isinstance(x, int) and not isinstance(x, bool) for x in v)}[t]
    if not ok:
        raise Bad(f"{p}: must be {t}, not {type(v).__name__} {v!r}")


def fill(schema, data, path, errs):
    """data checked against schema, defaults filled in; errors appended (all of them)."""
    if not isinstance(data, dict):
        errs.append(f"{path or 'manifest'}: must be a table")
        return {}
    out = {}
    for k in data:
        if k not in schema:
            errs.append(f"{path + '.' if path else ''}{k}: unknown key (fail closed; the schema is in docs/design/role-template.md §1)")
    for k, (t, default, check) in schema.items():
        p = f"{path}.{k}" if path else k
        if k not in data:
            if default is REQ:
                errs.append(f"{p}: required")
            elif isinstance(t, dict) and default is not None:
                out[k] = fill(t, {}, p, errs)
            elif isinstance(t, tuple) and default is not None:
                out[k] = [fill(t[1], x, f"{p}[{i}]", errs) for i, x in enumerate(default)]
            else:
                out[k] = default if not isinstance(default, (list, dict)) else json.loads(json.dumps(default))
            continue
        v = data[k]
        try:
            if isinstance(t, dict):
                out[k] = fill(t, v, p, errs)
                continue
            if isinstance(t, tuple):
                if not isinstance(v, list):
                    raise Bad(f"{p}: must be a list of tables ([[{p}]])")
                out[k] = [fill(t[1], x, f"{p}[{i}]", errs) for i, x in enumerate(v)]
                continue
            typed(v, t, p)
            if check:
                check(v, p)
            out[k] = v
        except Bad as e:
            errs.append(str(e))
            out[k] = default if default is not REQ else None
    return out


# ---- documentation anchors --------------------------------------------------------------------
def anchors(relpath, root=ROOT):
    """GitHub-style heading anchors of a Markdown file in the repo (or the tree at root)."""
    try:
        text = open(os.path.join(root, relpath), encoding="utf-8").read()
    except OSError:
        return set()
    out = set()
    for line in text.splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if m:
            h = re.sub(r"[`*_]", "", m.group(1)).strip().lower()
            out.add(re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", h)))
    return out


# ---- cross-field rules --------------------------------------------------------------------------
def cross(m, errs, docs):
    n = m["name"]
    single = m.get("container") is not None
    multi = m.get("containers") is not None
    if single == multi:
        errs.append("exactly one of [container] (one container) or [[containers]] (two or more) is required")
    cts = [m["container"]] if single else (m.get("containers") or [])
    if multi:
        if len(cts) < 2:
            errs.append("[[containers]]: two or more entries (one container uses [container])")
        sfx = [c["suffix"] for c in m["containers"]]
        if len(set(sfx)) != len(sfx):
            errs.append("[[containers]]: suffix values must be unique")
    for c in cts:
        lim = c["limits"]
        if (m["kind"] == "decoy" or m["nesting"]["enabled"]):
            if not lim["memory"]:
                errs.append("container.limits.memory: required for a decoy or a nested runtime")
            if lim["processes"] < 64:
                errs.append("container.limits.processes: >= 64 required for a decoy or a nested runtime")
        if lim["processes"] not in (0,) and lim["processes"] < 32:
            errs.append("container.limits.processes: 0 (unset) or >= 32")
    if m["kind"] != "decoy" and any(c["neutral_allow_words"] for c in cts):
        errs.append("container.neutral_allow_words: only decoys may exempt words from the neutrality scan")
    if n in m["after"]:
        errs.append("after: a role can't come after itself")
    if m["phase"] == "06-logmon" and n != "logmon":
        errs.append("phase = \"06-logmon\": only logmon (the bootstrap receiver)")
    if m["required"] and n not in ("logmon", "canary"):
        errs.append("required = true: only logmon and canary are mandatory cluster roles")

    net = m["network"]
    labels = {b["label"] for b in net["private_bridges"]}
    if net["private_bridges"] and not multi:
        errs.append("network.private_bridges: only for [[containers]] roles")
    for i, b in enumerate(net["private_bridges"]):
        if b["nat"]:
            errs.append(f"network.private_bridges[{i}].nat: a role's private bridge never NATs (policy: traffic leaving the host goes over the backnet or WireGuard)")
    devs = [b["device"] for b in net["bridges"]]
    if len(set(devs)) != len(devs):
        errs.append("network.bridges: each device once")
    for i, b in enumerate(net["bridges"]):
        if b["role"].startswith("private:"):
            if not multi:
                errs.append(f"network.bridges[{i}]: a private bridge on a single-container role")
            elif b["role"][8:] not in labels:
                errs.append(f"network.bridges[{i}].role = {b['role']!r}: not declared in network.private_bridges")
        if b["role"] == "honeynet" and b["nat"]:
            errs.append(f"network.bridges[{i}].nat: honeynet never NATs (no egress: SR-16)")
    on_honeynet = any(b["role"] == "honeynet" for b in net["bridges"])
    for sect in ("listen", "public", "wireguard", "backnet"):
        for i, pt in enumerate(net["ports"][sect]):
            if (pt["port"] != 0) == bool(pt["port_key"]):
                errs.append(f"network.ports.{sect}[{i}]: exactly one of port (1..65535) or port_key")
    eg = net["egress"]
    if eg["deny_private"] is None:
        eg["deny_private"] = eg["mode"] in ("restricted", "internet")
    if eg["allow_dns_host"] is None:
        eg["allow_dns_host"] = not on_honeynet and eg["mode"] != "none"
    if on_honeynet and eg["allow_dns_host"]:
        errs.append("network.egress.allow_dns_host: false on honeynet (SR-16: no DNS from the honeypot)")
    if eg["mode"] == "restricted" and not eg["allow"]:
        errs.append("network.egress.allow: required when mode = \"restricted\" (else use mode = \"none\")")
    if eg["mode"] != "restricted" and eg["allow"]:
        errs.append(f"network.egress.allow: only with mode = \"restricted\" (mode is {eg['mode']!r})")
    # policy (2026-12-10): default-deny egress; "internet" is the exception, declared with a
    # reason and never reaching private ranges (a private target is an allow entry of its own)
    if eg["mode"] == "internet" and len(eg["reason"].strip()) < 10:
        errs.append("network.egress.reason: mode = \"internet\" needs a reason (why a list of destinations can't do)")
    if eg["mode"] == "internet" and eg["deny_private"] is False:
        errs.append("network.egress.deny_private = false: never with mode = \"internet\" (default-deny egress)")
    if eg["mode"] == "internet" and m["kind"] == "decoy":
        errs.append("network.egress.mode = \"internet\": a decoy never gets egress")
    if m["kind"] == "decoy" and eg["log_prefix"] == "FWD-DROP: ":
        errs.append("network.egress.log_prefix: a decoy logs its egress under its own prefix (CANARY-OUT/HONEY-OUT)")

    unames = set()
    for i, a in enumerate(m["accounts"]):
        if a["name"] == "root":
            errs.append(f"accounts[{i}].name: not root")
        if a["name"] in unames:
            errs.append(f"accounts[{i}].name = {a['name']!r}: twice")
        unames.add(a["name"])
        if bool(a["home"]) == bool(a["home_key"]):
            errs.append(f"accounts[{i}]: exactly one of home or home_key")
        if a["shell"] == "/bin/sh" and not a["forced_ssh"]:
            errs.append(f"accounts[{i}].shell = \"/bin/sh\": only with forced_ssh = true (a forced-command account)")
        lo = a["uid_min"] if a["uid_min"] is not None else (100 if a["system"] else 1000)
        hi = a["uid_max"] if a["uid_max"] is not None else (999 if a["system"] else 60000)
        a["uid_min"], a["uid_max"] = lo, hi
        if not 1 <= lo <= hi <= 65533:
            errs.append(f"accounts[{i}]: 1 <= uid_min <= uid_max <= 65533 (never UID 0)")

    lg = m["logging"]
    if lg["quarantine"] and not lg["quarantine_allow"]:
        errs.append("logging.quarantine_allow: required with quarantine = true")
    progs = {}
    for i, pr in enumerate(lg["programs"]):
        if pr["name"] in progs:
            errs.append(f"logging.programs[{i}].name = {pr['name']!r}: twice")
        progs[pr["name"]] = pr
        if pr["disposition"] == "ignored":
            if pr["rule_ids"]:
                errs.append(f"logging.programs[{i}]: an ignored program has no rule_ids")
            if len(pr["reason"].strip()) < 10:
                errs.append(f"logging.programs[{i}].reason: an ignored program needs its reason (>= 10 characters)")
        else:
            if not pr["rule_ids"]:
                errs.append(f"logging.programs[{i}].rule_ids: a handled program names the defcon rules that handle it")
    for i, im in enumerate(lg["imfiles"]):
        if im["tag"] not in progs:
            errs.append(f"logging.imfiles[{i}].tag = {im['tag']!r}: must also be in logging.programs")
    rids = set()
    for i, r in enumerate(m["defcon_rules"]):
        if r["id"] in rids:
            errs.append(f"defcon_rules[{i}].id = {r['id']!r}: twice")
        rids.add(r["id"])
        if not r["samples"]:
            errs.append(f"defcon_rules[{i}].samples: at least one verbatim line that raises it (the forged-line test)")
        if not r["levels"] or any(x not in (1, 2, 3, 4, 5) for x in r["levels"]):
            errs.append(f"defcon_rules[{i}].levels: a non-empty subset of 1..5")
        if r["program"] not in ("kernel", "sshd") and progs.get(r["program"], {}).get("disposition") != "handled":
            errs.append(f"defcon_rules[{i}].program = {r['program']!r}: must be a handled program in logging.programs (or kernel/sshd)")
        if r["runbook_anchor"] is None:
            r["runbook_anchor"] = r["id"]
    for pr in lg["programs"]:
        for rid in pr["rule_ids"]:
            # a core defcon rule has its runbook entry (every alert names one: docs are part of done)
            if rid not in rids and rid not in docs["runbook"]:
                errs.append(f"logging.programs {pr['name']!r}: rule {rid!r} is neither in defcon_rules nor a core rule (no docs/runbook.md#{rid})")

    db = m["database"]
    want_engine = {"none": ("",), "sqlite": ("sqlite3",), "socket-server": ("postgresql", "mariadb")}[db["mode"]]
    if db["engine"] not in want_engine:
        errs.append(f"database.engine = {db['engine']!r}: with mode {db['mode']!r} one of {', '.join(repr(e) for e in want_engine)}")
    if db["mode"] != "none" and not db["path"]:
        errs.append("database.path: required with a database")
    if db["mode"] == "socket-server" and not db["socket"]:
        errs.append("database.socket: required for a socket server (a Unix socket, never a TCP port)")
    if db["mode"] != "socket-server" and db["socket"]:
        errs.append("database.socket: only for mode = \"socket-server\"")
    if db["mode"] != "none" and m["backup"]["enabled"]:
        if not db["dump_command"]:
            errs.append("database.dump_command: required with a database that is backed up")
        if not m["backup"]["db_dump"]:
            errs.append("backup.db_dump: required with a database that is backed up")
    if db["mode"] == "none" and m["backup"]["db_dump"]:
        errs.append("backup.db_dump: there is no database")
    for i, pt in enumerate(net["ports"]["listen"]):
        if pt["bind"] != "loopback" and pt["port"] in (5432, 3306, 6379, 27017) and m["kind"] != "decoy":
            errs.append(f"network.ports.listen[{i}]: a database port on a non-loopback address (the socket invariant, §0 rule 1)")

    ns = m["nesting"]
    if ns["enabled"]:
        if m["required"] or m["kind"] == "decoy":
            errs.append("nesting.enabled: never on a required role or a decoy")
        if ns["runtime"] not in ("podman", "docker"):
            errs.append("nesting.runtime: \"podman\" or \"docker\" when nesting is enabled")
        if ns["log_driver"] != "journald":
            errs.append("nesting.log_driver: must be \"journald\" (nested logs reach logmon through journald)")
        if not ns["images"]:
            errs.append("nesting.images: required (digest-pinned) when nesting is enabled")
        if net["ports"]["public"] and ns["network_mode"] != "host":
            errs.append("nesting.network_mode: \"host\" with public ports (real client addresses)")
    elif ns["runtime"] or ns["images"]:
        errs.append("nesting.runtime/images: only with nesting.enabled = true")

    for i, a in enumerate(m["artefacts"]):
        sh = a["sha256"]
        for arch, v in sh.items():
            if arch not in ("x86_64", "aarch64"):
                errs.append(f"artefacts[{i}].sha256.{arch}: x86_64 or aarch64")
            elif not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}|config:[a-z][a-z0-9_]*(\.[a-z0-9_]+)+", v):
                errs.append(f"artefacts[{i}].sha256.{arch}: 64 lowercase hex or config:<dotted>")
        if a["kind"] in ("binary", "tarball") and not sh:
            errs.append(f"artefacts[{i}].sha256: required for a {a['kind']}")
        if a["kind"] == "venv-constraints":
            if not a["constraints_file"]:
                errs.append(f"artefacts[{i}].constraints_file: required for venv-constraints")
            elif not os.path.isfile(os.path.join(ROOT, a["constraints_file"])):
                errs.append(f"artefacts[{i}].constraints_file = {a['constraints_file']!r}: no such file")
    if (m["artefacts"] or ns["images"]) and not m["updates"]["non_apt_routine"]:
        errs.append("updates.non_apt_routine: required with pinned artefacts or nested images")

    sec_dests = set()
    for i, s in enumerate(m["secrets"]):
        if s["owner"] != "root" and s["owner"] not in unames:
            errs.append(f"secrets[{i}].owner = {s['owner']!r}: root or a declared account")
        if s["dest_path"] in sec_dests:
            errs.append(f"secrets[{i}].dest_path: twice")
        sec_dests.add(s["dest_path"])

    up = m["updates"]
    if up["order"] == "last" and n != "logmon":
        errs.append("updates.order = \"last\": reserved for logmon")
    # Decision #1, revised 2026-12-10: Debian security updates never depend on a role's own
    # egress. auto (vh-ct-update, 12-updates) and manual-refresh (the operator) run apt in the
    # container through the cluster's update path: [updates].apt_proxy, or the backnet's NAT
    # (lib/config.py check FAILs updates without either); rebuild-only fetches nothing in
    # place. Only a role whose own processes fetch (updates.self_fetch) needs egress for it.
    if up["self_fetch"] and eg["mode"] == "none":
        errs.append("updates.self_fetch = true: the role fetches its own updates, so network.egress can't be \"none\" (allow the source)")
    if m["kind"] == "decoy" and up["apt_strategy"] == "auto":
        errs.append("updates.apt_strategy = \"auto\": never for a decoy (no automated updates path to a honeypot: manual-refresh)")
    if m["kind"] == "decoy" and up["self_fetch"]:
        errs.append("updates.self_fetch: never for a decoy (a decoy has no egress)")
    if m["kind"] == "decoy" and m["backup"]["enabled"]:
        errs.append("backup.enabled: a decoy carries no state worth a backup (false)")
    if m["kind"] != "decoy" and not m["backup"]["enabled"]:
        errs.append("backup.enabled = false: only decoys (policy: each role backs up its own state into the export)")
    if m["backup"]["enabled"] and not (m["backup"]["paths"] or m["backup"]["db_dump"] or m["secrets"]):
        errs.append("backup: enabled but nothing to back up (paths, db_dump or [[secrets]])")
    if up["non_apt_routine"].startswith("script:") and not os.path.isfile(os.path.join(ROOT, up["non_apt_routine"][7:])):
        errs.append(f"updates.non_apt_routine: {up['non_apt_routine'][7:]} doesn't exist")
    if m["sandbox"]["systemd_profile"] == "nested-runtime" and not ns["enabled"]:
        errs.append("sandbox.systemd_profile = \"nested-runtime\": only with nesting.enabled")
    if ns["enabled"] and m["sandbox"]["systemd_profile"] != "nested-runtime":
        errs.append("sandbox.systemd_profile: \"nested-runtime\" with nesting enabled")
    if m["sandbox"]["apparmor_profile"] and not m["sandbox"]["apparmor_profile"].startswith(f"roles/{n}/"):
        errs.append("sandbox.apparmor_profile: under this role's own templates")

    for i, v in enumerate(m["viewers"]):
        if not v["template"].startswith(f"roles/{n}/"):
            errs.append(f"viewers[{i}].template: under this role's own templates")
        elif not v["template"].endswith("/" + v["name"]):
            errs.append(f"viewers[{i}].template: must be .../usr/local/bin/{v['name']}")

    cs = m["config_schema"]
    for where in ("role_keys", "keys"):
        for k, d in cs[where].items():
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", k):
                errs.append(f"config_schema.{where}.{k}: a lowercase key")
            sub = []
            cs[where][k] = fill(KEYDESC, d, f"config_schema.{where}.{k}", sub)
            errs.extend(sub)
    if cs["keys"] and not cs["section"]:
        errs.append("config_schema.keys: needs config_schema.section (the table they live in)")
    if net["ports"]["public"] and "public_ip" not in cs["role_keys"]:
        errs.append("config_schema.role_keys.public_ip: required with public ports ([roles.<r>].public_ip)")

    st = m["selftest"]
    for k in ("passive_script", "lab_test"):
        if st[k] and not os.path.isfile(os.path.join(ROOT, st[k])):
            errs.append(f"selftest.{k} = {st[k]!r}: no such file")
        if st[k].startswith("roles/") and not st[k].startswith(f"roles/{n}/"):
            errs.append(f"selftest.{k}: under this role's own directory")

    dc = m["docs"]
    for r in m["defcon_rules"]:
        if r["runbook_anchor"] not in dc["runbook_anchors"]:
            errs.append(f"docs.runbook_anchors: must list {r['runbook_anchor']!r} (defcon rule {r['id']})")
    for a in dc["runbook_anchors"]:
        if a not in docs["runbook"]:
            errs.append(f"docs.runbook_anchors: no '## {a}' in docs/runbook.md (merge docs/runbook.stub.md)")
    if dc["config_ref_section"] not in docs["config"]:
        errs.append(f"docs.config_ref_section: no heading #{dc['config_ref_section']} in docs/config-reference.md")
    if dc["cheatsheet_section"] not in docs["cheatsheet"]:
        errs.append(f"docs.cheatsheet_section: no heading #{dc['cheatsheet_section']} in docs/cheatsheet.md")


def docs_anchors(root=ROOT):
    return {"runbook": anchors("docs/runbook.md", root), "config": anchors("docs/config-reference.md", root),
            "cheatsheet": anchors("docs/cheatsheet.md", root)}


def load_one(path, name, docs, text=None):
    """(manifest with defaults, errors) for roles/<name>/manifest.toml"""
    errs = []
    try:
        raw = tomllib.loads(text) if text is not None else tomllib.load(open(path, "rb"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        return None, [f"{path}: {e}"]
    m = fill(TOP, raw, "", errs)
    if errs:   # cross-field rules on a manifest with wrong types would only add noise
        return m, errs
    if m["name"] != name:
        errs.append(f"name = {m['name']!r}: must equal its directory roles/{name}/")
    if name in RESERVED:
        errs.append(f"name {name!r} is reserved")
    cross(m, errs, docs)
    return m, errs


def role_dirs(root=ROOT):
    d = os.path.join(root, "roles")
    return sorted(e for e in os.listdir(d) if not e.startswith(("_", ".")) and
                  os.path.isfile(os.path.join(d, e, "manifest.toml"))) if os.path.isdir(d) else []


def order(ms):
    """install order: phase, then `after` (logmon implicit for 07-roles); a cycle is an error"""
    names = {m["name"] for m in ms}
    errs, done, out = [], set(), []
    for m in ms:
        for a in m["after"]:
            if a not in names and a not in LEGACY_ROLES:
                errs.append(f"FAIL {m['name']}: after = {a!r}: no such role")
    pending = sorted(ms, key=lambda m: (m["phase"], m["name"]))
    while pending:
        ready = [m for m in pending if all(a in done or a not in names for a in m["after"])]
        if not ready:
            errs.append("FAIL roles: an `after` cycle among " + ", ".join(m["name"] for m in pending))
            break
        m = ready[0]
        out.append(m)
        done.add(m["name"])
        pending.remove(m)
    return out, errs


def discover(root=ROOT, names=None):
    """(ordered manifests, error lines) for every role (or the named ones)"""
    docs = docs_anchors(root)
    want = names or role_dirs(root)
    ms, errs = [], []
    for n in want:
        p = os.path.join(root, "roles", n, "manifest.toml")
        if n == "_template":
            text = open(p, encoding="utf-8").read().replace("@@{role}", "tmplcheck").replace("@@{ROLE}", "TMPLCHECK")
            m, e = load_one(p, "tmplcheck", docs, text)
            # the stubs' anchors aren't merged into docs/ until a real role is made
            e = [x for x in e if not x.startswith(("docs.", "selftest."))]
        elif not os.path.isfile(p):
            errs.append(f"FAIL {n}: no roles/{n}/manifest.toml")
            continue
        else:
            m, e = load_one(p, n, docs)
        errs += [f"FAIL {n}: {x}" for x in e]
        if m is not None and not e and n != "_template":
            ms.append(m)
    viewers = {}
    for m in ms:
        for v in m["viewers"]:
            if v["name"] in viewers:
                errs.append(f"FAIL {m['name']}: viewer {v['name']!r} is also declared by {viewers[v['name']]}")
            viewers[v["name"]] = m["name"]
    ordered, oerrs = order(ms)
    return ordered, errs + oerrs


def main(argv):
    if len(argv) < 2 or argv[1] not in ("check", "json", "list"):
        sys.stderr.write(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "json":
        if len(argv) < 3:
            sys.stderr.write(__doc__)
            return 2
        out, names = argv[2], argv[3:]
    else:
        out, names = None, argv[2:]
    for n in names:
        if n != "_template" and not re.fullmatch(NAME_RE, n):
            sys.stderr.write(f"roles.py: {n!r} is not a role name\n")
            return 2
    try:
        ms, errs = discover(names=names or None)
    except OSError as e:
        sys.stderr.write(f"roles.py: {e}\n")
        return 2
    for e in errs:
        print(e)
    if cmd == "list":
        for m in ms:
            print(m["name"])
    elif cmd == "json" and not errs:
        tmp = out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 1, "roles": ms}, f, indent=1, sort_keys=True)
            f.write("\n")
        os.replace(tmp, out)
    if cmd == "check" and not errs:
        print(f"roles.py: {len(ms) + names.count('_template')} manifest(s) valid" +
              (f": {' '.join(m['name'] for m in ms)}" if ms else " (no role is migrated yet: roles/<name>/manifest.toml)"))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
