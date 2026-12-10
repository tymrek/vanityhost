#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate lab/lab.toml from private.toml + lab/lab.override.toml.

usage: python3 -I lab/mkconfig.py [BASE] [OVERRIDE] [OUT]
       defaults: private.toml lab/lab.override.toml lab/lab.toml

Text-level merge, so comments survive:
  * Address ranges. If the override sets uplink.block, backnet.cidr, honeynet.cidr or
    wireguard.address, every IPv4 literal inside the base range moves to the same host
    offset in the new range (prefix lengths must match). Comments are remapped too.
  * Every other override key must be a scalar or a one-line list of scalars. A key in the
    base is replaced in place (after the remap, so an override can set an address
    explicitly); a key the base leaves at its default must exist in config.example.toml
    and is inserted under its table header.
  * [[wireguard.peers]] in the override replaces the base's peers entirely (the lab VM
    should trust the lab tunnel, not production keys). A peer may give public_key_file
    (relative to the repo) instead of public_key; it's read now. A peer whose key file is
    missing is dropped with a warning; if none is left, the base peers stay.
The result is re-parsed and checked before it is written: the override values are in
place, and no address from a remapped base range is left.
"""
import os
import ipaddress
import re
import sys
import tomllib

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")

# key -> how to read a network from its value
RANGES = {
    ("uplink", "block"): lambda v: ipaddress.ip_network(v, strict=True),
    ("backnet", "cidr"): lambda v: ipaddress.ip_network(v, strict=True),
    ("honeynet", "cidr"): lambda v: ipaddress.ip_network(v, strict=True),
    ("wireguard", "address"): lambda v: ipaddress.ip_interface(v).network,
}


EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.example.toml")


def die(msg):
    print(f"mkconfig: {msg}", file=sys.stderr)
    sys.exit(1)


def toml_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if isinstance(v, list) and not any(isinstance(x, (list, dict)) for x in v):
        return "[" + ", ".join(toml_scalar(x) for x in v) + "]"
    die(f"override values must be scalars or one-line lists of scalars, got {type(v).__name__}")


def leaves(d, prefix=()):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from leaves(v, prefix + (k,))
        else:
            yield prefix + (k,), v


def get(d, path):
    for k in path:
        d = d[k]
    return d


def add_scalar(text, path, value):
    """Insert `key = value` right after the header of table [path[:-1]], for a key the
    base config leaves at its default (it must exist in config.example.toml)."""
    table, key = ".".join(path[:-1]), path[-1]
    lines = text.split("\n")
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("[") and not s.startswith("[[") and s.split("]")[0].lstrip("[").strip() == table:
            lines.insert(i + 1, f"{key} = {toml_scalar(value)}   # lab override (default in config.example.toml)")
            return "\n".join(lines)
    # a table the base config doesn't have at all (a section newer than it, e.g. [backup]):
    # appended at the end; the key itself was checked against config.example.toml
    if not table:
        die(f"{key}: a top-level key the base config doesn't have")
    return text.rstrip("\n") + f"\n\n[{table}]   # lab override: not in the base config\n" \
        + f"{key} = {toml_scalar(value)}   # lab override (default in config.example.toml)\n"


def set_scalar(text, path, value):
    """Replace `key = ...` inside table [path[:-1]] (no dotted keys, no inline tables)."""
    table, key = ".".join(path[:-1]), path[-1]
    lines = text.split("\n")
    in_table = table == ""
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("[["):
            in_table = False
            continue
        if s.startswith("["):
            in_table = s.split("]")[0].lstrip("[").strip() == table
            continue
        m = re.match(rf"^(\s*{re.escape(key)}\s*=\s*)(\[[^\]]*\]|\"[^\"]*\"|[^\s#]+)(.*)$", line)
        if in_table and m:
            lines[i] = m.group(1) + toml_scalar(value) + m.group(3)
            return "\n".join(lines)
    die(f"{'.'.join(path)} not found in base config")


def replace_peers(text, peers, base_p):
    """Swap every [[wireguard.peers]] block for the override's peers."""
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    blocks = []
    for p in peers:
        p = dict(p)
        kf = p.pop("public_key_file", None)
        if kf:
            path = os.path.join(root, kf)
            try:
                p["public_key"] = open(path, encoding="ascii").read().strip()
            except OSError:
                print(f"mkconfig: warning: {kf} missing: peer {p.get('name', '?')} left out "
                      f"(sudo {os.path.join(root, 'lab', 'wg-lab.sh')} up writes it)", file=sys.stderr)
                continue
        if set(p) - {"name", "public_key", "address", "forward"} or not {"name", "public_key", "address"} <= set(p):
            die(f"override peer {p}: needs name, public_key(_file), address")
        blocks.append("[[wireguard.peers]]\n" + "".join(
            f"{k:<10} = {toml_scalar(p[k])}\n" for k in ("name", "public_key", "address")))
    if not blocks:
        print(f"mkconfig: no override peer left: keeping the peers from {base_p}", file=sys.stderr)
        return text
    lines, out, i, first = text.split("\n"), [], 0, None
    while i < len(lines):
        if lines[i].strip() == "[[wireguard.peers]]":
            if first is None:
                first = len(out)
            i += 1
            while i < len(lines) and not lines[i].lstrip().startswith("["):
                i += 1
            while out and out[-1].strip() == "":   # drop the blank line that preceded it
                out.pop()
            continue
        out.append(lines[i])
        i += 1
    if first is None:
        die("base has no [[wireguard.peers]] block to replace")
    first = min(first, len(out))
    out[first:first] = [""] + "\n".join(blocks).split("\n")
    return "\n".join(out)


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def main():
    base_p, over_p, out_p = (sys.argv[1:] + [None] * 3)[:3]
    base_p = base_p or "private.toml"
    over_p = over_p or "lab/lab.override.toml"
    out_p = out_p or "lab/lab.toml"

    text = open(base_p, encoding="utf-8").read()
    base = tomllib.loads(text)
    over = tomllib.load(open(over_p, "rb"))

    peers = over.get("wireguard", {}).pop("peers", None)
    example = tomllib.load(open(EXAMPLE, "rb"))
    added = []   # keys private.toml leaves at their default: inserted, not replaced
    for path, _ in leaves(over):
        try:
            get(base, path)
        except (KeyError, TypeError):
            try:
                get(example, path)
            except (KeyError, TypeError):
                die(f"{'.'.join(path)} is not a key in {base_p} or config.example.toml")
            added.append(path)

    # ---- range remaps
    maps = []
    for path, parse in RANGES.items():
        try:
            new_v = get(over, path)
        except KeyError:
            continue
        try:
            old, new = parse(get(base, path)), parse(new_v)
        except ValueError as e:
            die(f"{'.'.join(path)}: {e}")
        if old.prefixlen != new.prefixlen:
            die(f"{'.'.join(path)}: range sizes differ ({old} vs {new})")
        maps.append((".".join(path), old, new))
    olds = [m[1] for m in maps] + []
    news = [m[2] for m in maps]
    for i, a in enumerate(news):
        for b in news[i + 1:]:
            if a.overlaps(b):
                die(f"new ranges overlap: {a} / {b}")
    for o in olds:
        for n in news:
            if o.overlaps(n):
                die(f"new range {n} overlaps base range {o}: the lab would collide with production")

    def remap(m):
        s = m.group(1)
        if not is_ip(s):
            return s
        a = ipaddress.ip_address(s)
        for _, old, new in maps:
            if a in old:
                return str(new.network_address + (int(a) - int(old.network_address)))
        return s

    text = IPV4.sub(remap, text)

    # ---- scalar overrides (range keys are already correct after the remap, but set them
    # anyway so an explicit value such as wireguard.address = "x.x.x.5/24" wins)
    for path, value in leaves(over):
        if path in added:
            text = add_scalar(text, path, value)
        else:
            text = set_scalar(text, path, value)

    if peers is not None:
        text = replace_peers(text, peers, base_p)

    text = (f"# GENERATED by lab/mkconfig.py from {base_p} + {over_p}. Do not edit;\n"
            f"# change the override and re-run.\n#\n") + text

    result = tomllib.loads(text)
    for path, value in leaves(over):
        if get(result, path) != value:
            die(f"internal: {'.'.join(path)} did not take")
    leftover = sorted({a for a in IPV4.findall(text) if is_ip(a)
                       and any(ipaddress.ip_address(a) in old for _, old, _ in maps)})
    if leftover:
        die(f"internal: base-range addresses left: {', '.join(leftover)}")

    with open(out_p, "w", encoding="utf-8") as f:
        f.write(text)
    for name, old, new in maps:
        print(f"remapped {name}: {old} -> {new}")
    print(f"wrote {out_p}")


if __name__ == "__main__":
    main()
