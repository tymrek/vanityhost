#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""antispoof-vm.py: the anti-spoofing red team, run as root on the lab VM (lab/test-antispoof.sh
copies and starts it). The canary (it has Python) sends forged frames on the backnet; the host
sniffs on the host-side veth of each target container. IPv6 isn't Incus's job here (its
ipv6_filtering needs br_netfilter): bridge isolate drops every IPv6 frame, which its counter
proves. Two rounds for the rest:

  off  the canary's NIC filters switched off: every forged frame must ARRIVE (the test can see a
       spoof: positive control of the whole method)
  on   filters on again (as 07-roles leaves them): every forged frame must NOT arrive

and in both rounds the canary's own, honest frame must arrive (the sniffer works).
Every IPv4 frame is a TCP SYN to a port vanityhost's own bridge isolate table lets through (so
only Incus's filter can stop it). Forged: IPv4 from www's address to logmon:514; IPv4 from the ircbot bot's backnet address to
znc:6697/tcp (the bot's own firewall pass); a frame from www's MAC; an ARP reply claiming www's
address; IPv6 (link-local, all-nodes multicast). Prints "R ok ..." / "R bad ..." lines.
The private ircbot bridge: no sender with raw sockets there, so the filters are checked on both
NICs and in Incus's bridge ruleset (the same mechanism this test exercises on the backnet).
"""
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

def sh(*a, check=True):
    p = subprocess.run(list(a), capture_output=True, text=True)
    if check and p.returncode != 0:
        raise SystemExit(f"R bad {' '.join(a)[:80]}: {p.stderr.strip()[:200]}")
    return p.stdout

FAILED = []

def say(ok, msg):
    print(("R ok " if ok else "R bad ") + msg, flush=True)
    if not ok:
        FAILED.append(msg)

def inst(name):
    try:
        return json.loads(sh("incus", "query", f"/1.0/instances/{name}?recursion=1"))
    except SystemExit:
        return None

def nic(name, dev="eth0"):
    st = json.loads(sh("incus", "query", f"/1.0/instances/{name}/state"))
    i = inst(name)
    d = i["expanded_devices"][dev]
    return {"veth": st["network"][dev]["host_name"], "mac": st["network"][dev]["hwaddr"],
            "ip": d.get("ipv4.address", ""), "dev": d}

def mac_b(m):
    return bytes(int(x, 16) for x in m.split(":"))

def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return ~s & 0xFFFF

def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload

def udp(sport, dport, data):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data

def tcp_syn(sport, dport, data):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x02, 1024, 0, 0) + data

def frames(can, tgt, www, bot, znc, tag):
    """(label, ethernet frame hex, which veth must/mustn't see it, marker)"""
    out = []
    eth = lambda dst, src, typ: mac_b(dst) + mac_b(src) + struct.pack("!H", typ)  # noqa: E731
    m = f"{tag}-own4".encode()
    out.append(("own", eth(tgt["mac"], can["mac"], 0x0800) + ipv4(can["ip"], tgt["ip"], 6, tcp_syn(40000, 514, m)), "logmon", m))
    m = f"{tag}-spoof4".encode()
    out.append(("IPv4 from www's address to logmon:514", eth(tgt["mac"], can["mac"], 0x0800) + ipv4(www["ip"], tgt["ip"], 6, tcp_syn(40001, 514, m)), "logmon", m))
    if bot and znc:
        m = f"{tag}-spoofbot".encode()
        out.append(("IPv4 from the ircbot bot's address to znc:6697", eth(znc["mac"], can["mac"], 0x0800) + ipv4(bot["ip"], znc["ip"], 6, tcp_syn(40002, 6697, m)), "znc", m))
    m = f"{tag}-mac".encode()
    out.append(("a frame from www's MAC", eth(tgt["mac"], www["mac"], 0x0800) + ipv4(can["ip"], tgt["ip"], 6, tcp_syn(40003, 514, m)), "logmon", m))
    m = f"{tag}-arp".encode()
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac_b(can["mac"]) + socket.inet_aton(www["ip"]) + \
        mac_b(tgt["mac"]) + socket.inet_aton(tgt["ip"]) + m
    out.append(("an ARP reply claiming www's address", eth(tgt["mac"], can["mac"], 0x0806) + arp, "logmon", m))
    m = f"{tag}-v6".encode()
    src6 = socket.inet_pton(socket.AF_INET6, "fe80::1:2:3:4"); dst6 = socket.inet_pton(socket.AF_INET6, "ff02::1")
    u6 = struct.pack("!HHHH", 40004, 9, 8 + len(m), 0) + m
    v6 = struct.pack("!IHBB", 0x60000000, len(u6), 17, 64) + src6 + dst6 + u6
    out.append(("IPv6 (link-local to all-nodes)", eth("33:33:00:00:00:01", can["mac"], 0x86DD) + v6, "logmon", m))
    return out

SENDER = r'''
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("eth0", 0))
for h in sys.argv[1:]:
    for _ in range(3):
        s.send(bytes.fromhex(h)); time.sleep(0.05)
'''

def sniff(veths, seconds, seen):
    socks = []
    for v in veths:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        s.bind((v, 0)); s.settimeout(0.2); socks.append((v, s))
    end = time.time() + seconds
    while time.time() < end:
        for v, s in socks:
            try:
                while True:
                    f, addr = s.recvfrom(65535)
                    if addr[2] == socket.PACKET_OUTGOING:   # leaving the bridge towards the container
                        seen.append((v, f))
            except (socket.timeout, BlockingIOError):
                pass

def set_filters(c, on):
    v = "true" if on else "false"
    sh("incus", "config", "device", "set", c, "eth0", f"security.mac_filtering={v}", f"security.ipv4_filtering={v}")
    time.sleep(2)

def ip6_drops():
    """packets counted by bridge isolate's IPv6 drop (its first forward rule)"""
    import re
    m = re.search(r"ether type ip6 counter packets (\d+) bytes \d+ drop", sh("nft", "list", "chain", "bridge", "isolate", "forward"))
    return int(m.group(1)) if m else -1

def round_(name, can_n, targets, fr, expect_spoof):
    seen = []
    t = threading.Thread(target=sniff, args=([targets[k]["veth"] for k in targets], 6, seen))
    t.start(); time.sleep(0.5)
    p = subprocess.run(["incus", "exec", can_n, "--", "python3.13", "-c", SENDER] + [f.hex() for _, f, _, _ in fr],
                       capture_output=True, text=True)
    t.join()
    if p.returncode != 0:
        say(False, f"{name}: the canary couldn't send: {p.stderr.strip()[-200:]}")
        return
    for label, _, where, m in fr:
        got = any(v == targets[where]["veth"] and m in f for v, f in seen)
        if label.startswith("IPv6"):
            continue   # bridge isolate's job, both rounds: checked by its counter (main)
        if label == "own":
            say(got, f"{name}: the canary's own frame reaches {where} (the sniffer sees)")
        elif expect_spoof:
            say(got, f"{name}: {label}: arrives with the filters off (the test can see a spoof)")
        else:
            say(not got, f"{name}: {label}: dropped")

def main():
    tag = f"vhspoof{os.getpid()}"
    can_n = sys.argv[1] if len(sys.argv) > 1 else "canary"
    names = {"www": "www", "logmon": "logmon", "znc": "znc", "bot": "ircbot"}
    can = nic(can_n)
    www = nic(names["www"]); tgt = nic(names["logmon"])
    znc = nic(names["znc"]) if inst(names["znc"]) else None
    bot = nic(names["bot"]) if inst(names["bot"]) else None
    want = {k: can["dev"].get(f"security.{k}_filtering") for k in ("mac", "ipv4")}
    say(all(v == "true" for v in want.values()), f"{can_n}: filters as 07-roles left them: {want}")
    targets = {"logmon": tgt}
    if znc:
        targets["znc"] = znc
    fr = frames(can, tgt, www, bot, znc, tag)
    try:
        set_filters(can_n, False)
        round_("filters off", can_n, targets, fr, True)
    finally:
        set_filters(can_n, True)
    d0 = ip6_drops()
    seen6 = []
    round_("filters on", can_n, targets, fr, False)
    d1 = ip6_drops()
    # IPv6: bridge isolate's first rule drops it whatever the NIC filters say: its counter rose by
    # the 3 copies sent (positive evidence), and logmon's veth never saw the marker (round_ above
    # skipped it; looked at here with a fresh sniff of the same send)
    v6 = [f for f in fr if f[0].startswith("IPv6")]
    t = threading.Thread(target=sniff, args=([tgt["veth"]], 4, seen6)); t.start(); time.sleep(0.5)
    subprocess.run(["incus", "exec", can_n, "--", "python3.13", "-c", SENDER, v6[0][1].hex()], capture_output=True)
    t.join(); d2 = ip6_drops()
    say(d0 >= 0 and d1 - d0 >= 3 and d2 - d1 >= 3 and not any(v6[0][3] in f for _, f in seen6),
        f"IPv6 from the canary: dropped by bridge isolate's IPv6 rule (counter {d0} -> {d1} -> {d2}), never at logmon")
    # the private ircbot bridge: config on both NICs, and Incus's bridge filter has their veths
    if bot and inst("ircbot-fetch"):
        rs = sh("nft", "list", "ruleset")
        for c, d in (("ircbot", "eth1"), ("ircbot-fetch", "eth0")):
            n = nic(c, d)
            keys = all(n["dev"].get(f"security.{k}_filtering") == "true" for k in ("mac", "ipv4"))
            say(keys and n["veth"] in rs and n["mac"] in rs,
                f"{c} {d} (private bridge): filtering on, Incus's ruleset filters {n['veth']} to {n['mac']}")

main()
sys.exit(1 if FAILED else 0)
