#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Secrets never reach golden-diff's output.

usage: python3 -I tools/test-golden-diff-mask.py

1. mask() on sample lines: OpenCanary honeycreds (inline and multi-line), passlib hashes,
   WireGuard keys, ZNC Hash/Salt, defcon's discord/ntfy values, webhook URLs; ordinary
   config lines (addresses, ports) are left alone.
2. End to end: config.example.toml rendered, a fake snapshot made from it with fake secrets
   in honey/opencanary.conf and host/wg0.conf, golden-diff run over it: none of the fake
   secrets appears in its output, <masked> does, and the differences are still reported.

Exit: 0 passed · 1 failed.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("golden_diff", os.path.join(ROOT, "tools", "golden-diff.py"))
gd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gd)

FAKES = {
    "pw": "Fake-Pw-9q8w7e",
    "user": "fakeuser-x41",
    "hash": "$pbkdf2-sha512$25000$FAKEsaltFAKE$FAKEhashFAKEhashFAKEhash",
    "wgkey": "FAKEwgKEYfakeWGkeyFAKEwgKEYfakeWGkeyFAKEwgK=",
    "token": "FAKE.discord.token.value",
    "topic": "https://ntfy.sh/fake-topic-x41",
    "hook": "https://discord.com/api/webhooks/123/FAKEhook",
    "znchash": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
}
FAILED = []


N_CHECKS = [0]
EXPECTED_CHECKS = 19   # a run with another number of checks is a FAIL


def check(cond, msg):
    print(("PASS  " if cond else "FAIL  ") + msg)
    N_CHECKS[0] += 1
    if not cond:
        FAILED.append(msg)


def unit():
    secret_lines = [
        f'    "telnet.honeycreds": [ {{ "username": "{FAKES["user"]}", "password": "{FAKES["pw"]}" }} ],',
        f'            "username": "{FAKES["user"]}",',
        f'            "password": "{FAKES["pw"]}"',
        f'            "password": "{FAKES["hash"]}"',
        f'PrivateKey = {FAKES["wgkey"]}',
        f'PresharedKey = {FAKES["wgkey"]}',
        f'\t\tHash = {FAKES["znchash"]}',
        f'\t\tSalt = {FAKES["pw"]}',
        f'discord_token   = "{FAKES["token"]}"',
        f'ntfy_url        = "{FAKES["topic"]}"',
        f'notify = "{FAKES["hook"]}"',
        f'# key in a comment: {FAKES["wgkey"]}',
    ]
    for line in secret_lines:
        out = gd.mask(line)
        leaked = [k for k, v in FAKES.items() if v in out]
        check(not leaked and gd.MASK in out, f"mask: {line.strip()[:28]}... -> {out.strip()[:40]}")
    for line in ['    listen-on    { 10.110.10.221; };', 'define LOGMON = 10.10.10.224',
                 '    ip saddr $CANARY drop', 'honey_out_ignore_ports = [53, 123]']:
        check(gd.mask(line) == line, f"unchanged: {line.strip()[:40]}")


def end_to_end():
    with tempfile.TemporaryDirectory() as tmp:
        ren, snap, out = (os.path.join(tmp, d) for d in ("ren", "snap", "out"))
        subprocess.run([sys.executable, "-I", "-B", "lib/render.py", "--serial", "2026010101",
                        "config.example.toml", ren], cwd=ROOT, check=True, capture_output=True)
        oc = open(os.path.join(ren, "honey/etc/opencanaryd/opencanary.conf")).read()
        creds = ('[\n        {\n            "username": "%s",\n            "password": "%s"\n        },\n'
                 '        {\n            "username": "admin",\n            "password": "%s"\n        }\n    ]'
                 % (FAKES["user"], FAKES["pw"], FAKES["hash"]))
        oc = oc.replace(gd_placeholder(), creds)
        wg = open(os.path.join(ren, "host/etc/wireguard/wg0.conf")).read()
        wg = wg.replace("[Interface]\n", f"[Interface]\nPrivateKey = {FAKES['wgkey']}\n", 1)
        os.makedirs(os.path.join(snap, "honey"))
        os.makedirs(os.path.join(snap, "host"))
        open(os.path.join(snap, "honey/opencanary.conf"), "w").write(oc)
        open(os.path.join(snap, "host/wg0.conf"), "w").write(wg)
        p = subprocess.run([sys.executable, "-I", "-B", "tools/golden-diff.py", "--serial", "2026010101",
                            "config.example.toml", snap, out], cwd=ROOT, capture_output=True, text=True)
        text = p.stdout + p.stderr
        leaked = [k for k, v in FAKES.items() if v in text]
        check(not leaked, f"golden-diff output contains none of the fake secrets (leaked: {leaked or 'none'})")
        check(gd.MASK in text, "golden-diff output shows <masked>")
        check(p.returncode == 1 and "DIFF   honey/opencanary.conf" in text and "DIFF   host/wg0.conf" in text,
              "the differences are still reported (exit 1, both files DIFF)")


def gd_placeholder():
    return '[ { "username": "REPLACED_AT_INSTALL", "password": "REPLACED_AT_INSTALL" } ]'


if __name__ == "__main__":
    unit()
    end_to_end()
    if N_CHECKS[0] != EXPECTED_CHECKS:
        check(False, f"{N_CHECKS[0]} checks ran, expected {EXPECTED_CHECKS}")
    print(f"FAILED: {len(FAILED)}" if FAILED else f"all checks passed ({N_CHECKS[0]})")
    sys.exit(1 if FAILED else 0)
