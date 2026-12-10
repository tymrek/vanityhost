#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""sshkeys.py: turn an operator's authorized_keys source into forced-command lines (SR-26, SR-35).

usage: python3 -I lib/sshkeys.py [--need-one] OPTIONS SRC OUT
  OPTIONS  the options put before every key, e.g. restrict,command="/usr/local/bin/vh-view"
  SRC      the source file: bare public keys, one per line (# comments and blank lines skipped;
           options in the file are refused: they are added here, not taken from the file)
  OUT      written only if every line is usable
  --need-one  refuse an empty result
Refused, with the line number, all lines reported (not only the first): anything but a bare
ed25519, ECDSA, security-key or RSA public key; a key blob that isn't valid base64 or isn't
the key type its line says; an RSA key under 3072 bits (ed25519 preferred).
Exit: 0 written · 1 refused (nothing written) · 2 usage.
"""
import base64, binascii, re, sys

KEY = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|"
                 r"sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/]+={0,2})(\s+.*)?$")
RSA_MIN = 3072


def fields(blob):
    """The SSH wire-format strings of a public key blob (uint32 length + bytes each), or None
    if a length runs past the end."""
    out = []
    while blob:
        if len(blob) < 4:
            return None
        k = int.from_bytes(blob[:4], "big")
        if k > len(blob) - 4:
            return None
        out.append(blob[4:4 + k]); blob = blob[4 + k:]
    return out


def check(kind, b64):
    """None if the blob is usable, else the reason."""
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return "the key isn't valid base64"
    f = fields(blob)
    if not f or f[0] != kind.encode():
        return f"the key blob isn't a {kind} key"
    if kind == "ssh-rsa":
        if len(f) != 3:
            return "a malformed RSA key"
        bits = int.from_bytes(f[2], "big").bit_length()
        if bits < RSA_MIN:
            return f"an RSA key of {bits} bits: use ed25519 (or RSA >= {RSA_MIN})"
    return None


def convert(text, options):
    keys, errors = [], []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = KEY.match(line)
        if not m:
            errors.append(f"line {n}: not a bare public key (options are added here, not taken from the file)")
            continue
        why = check(m.group(1), m.group(2))
        if why:
            errors.append(f"line {n}: {why}")
            continue
        keys.append(f"{options} {m.group(1)} {m.group(2)}{m.group(3) or ''}")
    return keys, errors


def main(argv):
    need = "--need-one" in argv
    argv = [a for a in argv if a != "--need-one"]
    if len(argv) != 3:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    options, src, out = argv
    try:
        text = open(src, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as e:
        print(f"{src}: {e}", file=sys.stderr)
        return 1
    keys, errors = convert(text, options)
    for e in errors:
        print(e, file=sys.stderr)
    if errors or (need and not keys):
        if not errors:
            print("no usable key", file=sys.stderr)
        return 1
    with open(out, "w", encoding="utf-8") as f:
        f.write("".join(k + "\n" for k in keys))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
