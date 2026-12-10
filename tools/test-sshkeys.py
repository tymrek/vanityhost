#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""test-sshkeys.py: lib/sshkeys.py against real keys from ssh-keygen (SR-26, SR-35).
usage: python3 -I tools/test-sshkeys.py      Exit 0 all passed · 1 a check failed."""
import os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "lib", "sshkeys.py")
passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1; print(f"PASS  {name}")
    else:
        failed += 1; print(f"FAIL  {name} {detail}")


with tempfile.TemporaryDirectory() as d:
    def key(kind, bits=None):
        p = os.path.join(d, f"{kind}{bits or ''}")
        subprocess.run(["ssh-keygen", "-q", "-t", kind, *(["-b", str(bits)] if bits else []), "-N", "", "-C", f"test-{kind}", "-f", p], check=True)
        return open(p + ".pub").read().strip()
    ed, r2048, r3072, ec = key("ed25519"), key("rsa", 2048), key("rsa", 3072), key("ecdsa", 256)

    def run(lines, *flags):
        src, out = os.path.join(d, "src"), os.path.join(d, "out")
        open(src, "w").write("\n".join(lines) + "\n")
        if os.path.exists(out):
            os.remove(out)
        p = subprocess.run([sys.executable, "-I", TOOL, *flags, 'restrict,command="/x"', src, out], capture_output=True, text=True)
        return p.returncode, p.stderr, (open(out).read() if os.path.exists(out) else None)

    rc, err, out = run(["# comment", "", ed, r3072, ec])
    check("ed25519, RSA 3072, ECDSA accepted, options put in front", rc == 0 and out.count('restrict,command="/x" ') == 3, err)
    rc, err, out = run([ed, r2048])
    check("RSA 2048 refused with its size, nothing written", rc == 1 and "2048 bits" in err and out is None, err)
    kind, blob, *_ = r3072.split()
    rc, err, out = run([f"{kind} {blob[:200]} truncated"])
    check("a truncated RSA blob: a refusal, not a traceback", rc == 1 and "Traceback" not in err and "line 1:" in err, err)
    rc, err, out = run([f"ssh-rsa {ed.split()[1]} wrong-type"])
    check("an ed25519 blob labelled ssh-rsa refused", rc == 1 and "isn't a ssh-rsa key" in err, err)
    rc, err, out = run(["ssh-ed25519 !!!notbase64"])
    check("invalid base64 refused", rc == 1 and "line 1:" in err and "Traceback" not in err, err)
    rc, err, out = run([f'command="/bin/sh" {ed}'])
    check("options in the source refused", rc == 1 and "not a bare public key" in err, err)
    rc, err, out = run([r2048, "garbage", f"{kind} {blob[:40]}"])
    check("every bad line reported, not only the first", rc == 1 and all(f"line {n}:" in err for n in (1, 2, 3)), err)
    rc, err, out = run(["# only a comment"], "--need-one")
    check("--need-one refuses an empty result", rc == 1 and "no usable key" in err, err)
    rc, err, out = run(["# only a comment"])
    check("without --need-one an empty result is written", rc == 0 and out == "", err)

want = 9
if passed + failed != want:
    failed += 1; print(f"FAIL  ran {passed + failed - 1} checks, expected {want}")
print(f"test-sshkeys: {passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
