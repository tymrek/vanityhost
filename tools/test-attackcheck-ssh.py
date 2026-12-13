#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline tests for attackcheck's correlated SSH failure counter using verbatim Debian 13 lines."""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TPL = ROOT / "templates/host/usr/local/bin/attackcheck"


def extract_parser() -> str:
    text = TPL.read_text()
    m = re.search(r"python3 -I -c '\n(.*?)\n'\)", text, re.S)
    if not m:
        raise SystemExit(f"FAIL: could not extract python parser from {TPL}")
    return m.group(1)


def run_parser(code: str, lines: list[str]) -> int:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", code],
        input="\n".join(lines) + ("\n" if lines else ""),
        text=True,
        capture_output=True,
        check=True,
    )
    return int(proc.stdout.strip())


def main() -> None:
    code = extract_parser()
    cases = [
        (
            "empty log -> 0",
            [],
            0,
        ),
        (
            "refused publickey then accepted (same conn/PID) -> 0",
            [
                '2026-12-13T06:29:29+00:00 irc sshd-session[77486]: Connection from 10.20.0.2 port 44914 on 10.20.0.2 port 22 rdomain ""',
                "2026-12-13T06:29:29+00:00 irc sshd-session[77486]: Failed publickey for admin from 10.20.0.2 port 44914 ssh2: ED25519 SHA256:bad1",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77486]: Failed publickey for admin from 10.20.0.2 port 44914 ssh2: RSA SHA256:bad2",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77486]: Postponed publickey for admin from 10.20.0.2 port 44914 ssh2 [preauth]",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77486]: Accepted publickey for admin from 10.20.0.2 port 44914 ssh2: ED25519 SHA256:good1",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77486]: pam_unix(sshd:session): session opened for user admin(uid=1000) by admin(uid=0)",
            ],
            0,
        ),
        (
            "refused publickey with no accept -> 1",
            [
                '2026-12-13T06:29:29+00:00 irc sshd-session[77498]: Connection from 10.20.0.2 port 44918 on 10.20.0.2 port 22 rdomain ""',
                "2026-12-13T06:29:29+00:00 irc sshd-session[77498]: Failed publickey for admin from 10.20.0.2 port 44918 ssh2: ED25519 SHA256:bad1",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77498]: Connection closed by authenticating user admin 10.20.0.2 port 44918 [preauth]",
                "2026-12-13T06:29:29+00:00 irc sshd[748]: srclimit_penalise: ipv4: new 10.20.0.2/32 deferred penalty of 5 seconds for penalty: failed authentication",
            ],
            1,
        ),
        (
            "invalid user -> 1",
            [
                '2026-12-13T06:29:29+00:00 irc sshd-session[77501]: Connection from 10.20.0.2 port 44920 on 10.20.0.2 port 22 rdomain ""',
                "2026-12-13T06:29:29+00:00 irc sshd-session[77501]: Invalid user nosuchuser99 from 10.20.0.2 port 44920",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77501]: Failed publickey for invalid user nosuchuser99 from 10.20.0.2 port 44920 ssh2: ED25519 SHA256:bad1",
                "2026-12-13T06:29:29+00:00 irc sshd-session[77501]: Connection closed by invalid user nosuchuser99 10.20.0.2 port 44920 [preauth]",
            ],
            1,
        ),
        (
            "password failure -> 1",
            [
                "2026-12-13T06:29:29+00:00 irc sshd-session[77510]: Failed password for admin from 203.0.113.10 port 51000 ssh2",
            ],
            1,
        ),
        (
            "AllowUsers refusal -> 1",
            [
                "2026-12-13T06:29:29+00:00 irc sshd-session[77511]: User root from 203.0.113.11 not allowed because not listed in AllowUsers",
            ],
            1,
        ),
        (
            "interleaved mix: 2 accepted-after-refused + 1 refused-only + 1 invalid + 1 password -> 3",
            [
                "2026-12-13T06:29:29+00:00 irc sshd-session[80001]: Failed publickey for admin from 10.20.0.2 port 50001 ssh2: ED25519 SHA256:bad1",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80002]: Failed publickey for admin from 10.20.0.2 port 50002 ssh2: ED25519 SHA256:bad2",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80003]: Failed publickey for admin from 10.20.0.2 port 50003 ssh2: ED25519 SHA256:bad3",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80004]: Invalid user root2 from 203.0.113.20 port 50004",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80001]: Accepted publickey for admin from 10.20.0.2 port 50001 ssh2: ED25519 SHA256:good1",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80005]: Failed password for admin from 203.0.113.21 port 50005 ssh2",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80002]: Connection closed by authenticating user admin 10.20.0.2 port 50002 [preauth]",
                "2026-12-13T06:29:29+00:00 irc sshd-session[80003]: Accepted publickey for admin from 10.20.0.2 port 50003 ssh2: ED25519 SHA256:good3",
            ],
            3,
        ),
    ]
    failed = 0
    for name, lines, want in cases:
        got = run_parser(code, lines)
        if got == want:
            print(f"PASS  {name}: got {got}")
        else:
            print(f"FAIL  {name}: got {got}, want {want}")
            failed += 1
    if failed:
        sys.exit(1)
    print(f"test-attackcheck-ssh: {len(cases)}/{len(cases)} passed")


if __name__ == "__main__":
    main()
