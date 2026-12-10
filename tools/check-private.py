#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Refuse real infrastructure values in anything git would publish.

usage (from the git hooks in .githooks/):
  python3 -I tools/check-private.py staged            # pre-commit: the index
  python3 -I tools/check-private.py message FILE      # commit-msg: the message
  python3 -I tools/check-private.py push              # pre-push: stdin from git
  python3 -I tools/check-private.py commits REV...    # any commits (trees + messages)

The blocklist is derived at run time from the git-ignored private.toml, by comparing it
with config.example.toml:
  * addresses: every IPv4 address or CIDR in private.toml (comments included) that the
    example doesn't also contain. A CIDR blocks every address inside it. Shared defaults
    (backnet ranges, Hurricane Electric, 8.8.8.8, ...) are therefore allowed.
  * words: identifying values whose private.toml setting differs from the example's:
    site.domain and its first label, host.admin_user, admin.workstation_wg_interface,
    and WireGuard peer public keys. They're matched case-insensitively as substrings,
    in file contents, file paths and commit messages. A word that also appears anywhere
    in the example is skipped, so generic values can't block everything.
Nothing real is stored in this script. Author and committer identities aren't checked.

Fails closed: if private.toml is missing, nothing can be verified and the check fails.
Exit: 0 clean · 1 real values found, or unable to verify.
"""
import ipaddress
import os
import re
import subprocess
import sys
import tomllib

IPV4 = re.compile(rb"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
ZERO = "0" * 40
WORD_KEYS = [("site", "domain"), ("host", "admin_user"), ("admin", "workstation_wg_interface")]
MIN_WORD = 4


def git(*args, input=None):
    return subprocess.run(["git", *args], check=True, capture_output=True, input=input).stdout


def root():
    return git("rev-parse", "--show-toplevel").decode().strip()


def fail_closed(msg):
    print(f"check-private: {msg}", file=sys.stderr)
    print("check-private: commit/push blocked (use --no-verify only if you're sure)", file=sys.stderr)
    sys.exit(1)


def literals(data):
    """Yield (address_text, network) for every IPv4 literal / CIDR in bytes."""
    for m in IPV4.finditer(data):
        a, plen = m.group(1).decode(), m.group(2)
        try:
            ipaddress.ip_address(a)
            n = ipaddress.ip_network(f"{a}/{plen.decode()}" if plen else a, strict=False)
        except ValueError:
            continue
        yield (m.group(0).decode(), n)


def get(d, path):
    for k in path:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def blocklist(top):
    real_p = os.path.join(top, "private.toml")
    example_p = os.path.join(top, "config.example.toml")
    try:
        real_b = open(real_p, "rb").read()
        real = tomllib.loads(real_b.decode("utf-8"))
    except OSError:
        fail_closed(f"{real_p} not found: can't tell which values are real")
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        fail_closed(f"{real_p} unreadable: {e}")
    try:
        example_b = open(example_p, "rb").read()
        example = tomllib.loads(example_b.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        example_b, example = b"", {}

    nets = {n for _, n in literals(real_b)} - {n for _, n in literals(example_b)}

    words = set()
    for path in WORD_KEYS:
        v, ex = get(real, path), get(example, path)
        if isinstance(v, str) and v and v != ex:
            words.add(v.lower())
            if path == ("site", "domain") and "." in v:
                words.add(v.split(".")[0].lower())
    for p in get(real, ("wireguard", "peers")) or []:
        k = p.get("public_key", "")
        if k and k not in {q.get("public_key") for q in get(example, ("wireguard", "peers")) or []}:
            words.add(k.lower())
    ex_text = example_b.decode("utf-8", "replace").lower()
    words = {w for w in words if len(w) >= MIN_WORD and w not in ex_text}

    if not nets and not words:
        fail_closed("private.toml has nothing beyond config.example.toml: refusing to guess")
    return nets, sorted(words, key=len, reverse=True)


def hits_in(data, bl):
    nets, words = bl
    out = []
    for lineno, line in enumerate(data.split(b"\n"), 1):
        for text, n in literals(line):
            if any(n.subnet_of(f) for f in nets):
                out.append((lineno, text))
        low = line.decode("utf-8", "replace").lower()
        for w in words:
            if w in low:
                out.append((lineno, w))
    return out


def path_hits(name, bl):
    low = name.lower()
    return [(0, w) for w in bl[1] if w in low]


def report(where, hits):
    for lineno, text in hits:
        loc = f"{where}:{lineno}" if lineno else f"{where} (path)"
        print(f"  {loc}: {text}", file=sys.stderr)


def scan_blob(where, name, data, bl):
    h = path_hits(name, bl)
    if b"\0" not in data[:8000]:  # skip binary contents, still check the path
        h += hits_in(data, bl)
    report(where, h)
    return len(h)


def scan_index(bl):
    names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split(b"\0")
    bad = 0
    for name in filter(None, names):
        n = name.decode(errors="replace")
        bad += scan_blob(n, n, git("show", b":" + name), bl)
    return bad


def scan_commits(revs, bl):
    bad = 0
    for c in revs:
        short = c[:7]
        h = hits_in(git("log", "-1", "--format=%B", c), bl)
        report(f"{short} (commit message)", h)
        bad += len(h)
        names = git("ls-tree", "-r", "-z", "--name-only", c).split(b"\0")
        for name in filter(None, names):
            n = name.decode(errors="replace")
            bad += scan_blob(f"{short}:{n}", n, git("show", f"{c}:".encode() + name), bl)
    return bad


def push_revs():
    revs = []
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        _, local, _, remote = parts
        if local == ZERO:
            continue  # deleting a remote ref publishes nothing
        rng = [local, "--not", "--remotes"] if remote == ZERO else [f"{remote}..{local}"]
        revs += git("rev-list", *rng).decode().split()
    return list(dict.fromkeys(revs))


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    mode = sys.argv[1]
    bl = blocklist(root())
    if mode == "staged":
        bad, what = scan_index(bl), "staged files"
    elif mode == "message" and len(sys.argv) == 3:
        h = hits_in(open(sys.argv[2], "rb").read(), bl)
        report("commit message", h)
        bad, what = len(h), "the commit message"
    elif mode == "push":
        revs = push_revs()
        bad, what = scan_commits(revs, bl), f"{len(revs)} commit(s) being pushed"
    elif mode == "commits" and len(sys.argv) > 2:
        revs = git("rev-list", *sys.argv[2:]).decode().split()
        bad, what = scan_commits(revs, bl), f"{len(revs)} commit(s)"
    else:
        sys.exit(__doc__)
    if bad:
        print(f"check-private: {bad} real value(s) from private.toml in {what} (above).", file=sys.stderr)
        print("check-private: use the example.com / 198.51.100.216/29 placeholders; keep real "
              "values in private.toml or docs/private/.", file=sys.stderr)
        sys.exit(1)
    print(f"check-private: clean: {what}, {len(bl[0])} address range(s) and "
          f"{len(bl[1])} word(s) from private.toml checked.")


if __name__ == "__main__":
    main()
