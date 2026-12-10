#!/usr/bin/env python3
"""role-rule-samples.py: the forged-line test for every defcon rule a role ships
(docs/design/role-template.md, policy 2026-12-10). Each [[defcon_rules]] sample is replayed,
alone, through the real defcon (--replay, sends nothing) with a rendered defcon.toml; the
rule must fire at one of its declared levels. A positive control (a vh-updates PIN-STALE
line -> pin-stale DEFCON 3) runs first, so a broken replay can't pass by finding nothing.

usage: tools/role-rule-samples.py DEFCON_BINARY DEFCON_TOML [ROOT]   (ROOT: a repo copy, for tests)
exit: 0 every sample raised its rule · 1 a sample didn't · 2 usage or the control failed
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import roles as R  # noqa: E402

CONTROL = ("2026-12-10T12:00:00+00:00 irc vh-updates:  PIN-STALE role=vccontrol pin=vccontrol "
           "version=1 pinned=2020-01-01 age_days=2535 threshold_days=180", "pin-stale", [3])


def fired(binary, cfg, line):
    """{(level, rule)} the replay of this one line raised"""
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
        f.write(line + "\n")
    try:
        out = subprocess.run([binary, "--config", cfg, "--replay", f.name],
                             capture_output=True, text=True, timeout=30, check=True).stdout
    finally:
        os.unlink(f.name)
    table = out.split("level  rule", 1)[1] if "level  rule" in out else ""
    return {(int(m[1]), m[2]) for m in re.finditer(r"^\s*(\d)\s+(\S+)\s+\d+$", table, re.M)}


def main():
    if len(sys.argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    binary, cfg = sys.argv[1:3]
    root = sys.argv[3] if len(sys.argv) == 4 else R.ROOT
    line, rule, levels = CONTROL
    try:
        got = fired(binary, cfg, line)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"role-rule-samples: control: defcon --replay failed: {e}", file=sys.stderr)
        return 2
    if not any((lv, rule) in got for lv in levels):
        print(f"role-rule-samples: control: {rule} not raised ({sorted(got)}): the replay proves nothing", file=sys.stderr)
        return 2
    ms, errs = R.discover(root, [n for n in R.role_dirs(root) if n != "_template"])
    if not R.role_dirs(root):
        ms, errs = [], []
    if errs:
        print("role-rule-samples: manifests don't validate: " + "; ".join(errs[:3]), file=sys.stderr)
        return 1
    n, bad = 0, []
    for m in ms:
        for r in m["defcon_rules"]:
            for s in r["samples"]:
                n += 1
                got = fired(binary, cfg, s)
                if not any((lv, r["id"]) in got for lv in r["levels"]):
                    bad.append(f"{m['name']}: {r['id']} (levels {r['levels']}) not raised by {s!r}: got {sorted(got)}")
    for b in bad:
        print("FAIL  " + b)
    print(f"role-rule-samples: control ok; {n - len(bad)} of {n} sample(s) raised their rule"
          + ("" if n else " (no migrated role ships a rule yet)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
