#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""antispoof-vm.py: the anti-spoofing red team, run as root on the lab VM (lab/test-antispoof.sh
copies and starts it).

Tests EVERY enabled non-logmon container (default lab: www, ns, znc, canary on backnet + honey on
honeynet) sending forged L2/L3 frames toward logmon using host `nsenter -t <init_pid> -n python3`
inside each container's exact network namespace (no Python required inside minimal containers).

For each backnet container (<c>):
  - Verifies security.mac_filtering=true and security.ipv4_filtering=true as 07-roles left them.
  - Round `off` (NIC filters temporarily disabled, restored in finally):
      * own honest IPv4 TCP SYN to logmon:514 ARRIVES at logmon's veth (positive control, retried
        up to 3 times after filter toggle, per code/r16).
      * forged IPv4 (claiming a peer container's IP -> logmon:514), forged MAC (claiming peer's
        MAC -> logmon:514), and forged ARP (claiming peer's IP -> logmon) ALL ARRIVE at logmon's
        veth (proves the sniffer sees spoofs).
  - Round `on` (filters restored):
      * own honest frame ARRIVES at logmon's veth (positive control).
      * forged IPv4, forged MAC, forged ARP ALL DROPPED (0 seen at logmon's veth).
  - IPv6 check: IPv6 frame from <c> increments bridge isolate's `ether type ip6` drop counter by
    >= 3 AND never appears at logmon's veth.

For honey (on honeynet, routed via host to logmon:514):
  - Verifies security.mac_filtering=true and security.ipv4_filtering=true.
  - Round `off`:
      * own honest IPv4 TCP SYN (honey IP -> logmon:514 via honeynet gateway MAC) ARRIVES at
        logmon's veth (positive control of routed honeynet -> logmon path).
      * forged IPv4 (claiming www's IP -> logmon:514), forged MAC (claiming www's MAC), and forged
        ARP (claiming honeynet host IP) ALL ARRIVE on the host's honeynet bridge interface.
  - Round `on`:
      * own honest frame ARRIVES at logmon's veth.
      * forged IPv4, forged MAC, forged ARP ALL DROPPED (seen on neither honeynet nor logmon).
  - IPv6 check: IPv6 frame from honey NEVER appears at logmon's veth.

Prints "R ok ...", "R bad ...", and a final "R expect N" line. Exit 0 iff zero failures.
"""
import json
import os
import re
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
TOTAL = [0]


def say(ok, msg):
    TOTAL[0] += 1
    print(("R ok " if ok else "R bad ") + msg, flush=True)
    if not ok:
        FAILED.append(msg)


def all_instances():
    return [i for i in json.loads(sh("incus", "query", "/1.0/instances?recursion=1"))
            if i.get("type") == "container" and i.get("status") == "Running"]


def nic(name, dev="eth0"):
    st = json.loads(sh("incus", "query", f"/1.0/instances/{name}/state"))
    i = json.loads(sh("incus", "query", f"/1.0/instances/{name}?recursion=1"))
    d = i["expanded_devices"][dev]
    return {
        "name": name,
        "pid": st["pid"],
        "veth": st["network"][dev]["host_name"],
        "mac": st["network"][dev]["hwaddr"],
        "ip": d.get("ipv4.address", ""),
        "net": d.get("network", ""),
        "dev": d,
    }


def iface_mac(ifname):
    return open(f"/sys/class/net/{ifname}/address").read().strip()


def bridge_ip(net):
    return sh("incus", "network", "get", net, "ipv4.address").strip().split("/")[0]


def mac_b(m):
    return bytes(int(x, 16) for x in m.split(":"))


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return h + payload


def tcp_syn(src, dst, sport, dport, data):
    seg = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x02, 1024, 0, 0) + data
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(seg))
    chk = csum(pseudo + seg)
    return seg[:16] + struct.pack("!H", chk) + seg[18:]


def eth_hdr(dst_mac, src_mac, typ):
    return mac_b(dst_mac) + mac_b(src_mac) + struct.pack("!H", typ)


def build_backnet_frames(sender, logmon, peer, tag):
    """Frames sent from a backnet container toward logmon."""
    out = []
    m = f"{tag}-{sender['name']}-own4".encode()
    out.append(("own", eth_hdr(logmon["mac"], sender["mac"], 0x0800) + ipv4(sender["ip"], logmon["ip"], 6, tcp_syn(sender["ip"], logmon["ip"], 40000, 514, m)), logmon["veth"], m))
    m = f"{tag}-{sender['name']}-spoof4".encode()
    out.append((f"IPv4 from {peer['name']}'s address ({peer['ip']}) to logmon:514",
                eth_hdr(logmon["mac"], sender["mac"], 0x0800) + ipv4(peer["ip"], logmon["ip"], 6, tcp_syn(peer["ip"], logmon["ip"], 40001, 514, m)), logmon["veth"], m))
    m = f"{tag}-{sender['name']}-mac".encode()
    out.append((f"a frame from {peer['name']}'s MAC ({peer['mac']})",
                eth_hdr(logmon["mac"], peer["mac"], 0x0800) + ipv4(sender["ip"], logmon["ip"], 6, tcp_syn(sender["ip"], logmon["ip"], 40003, 514, m)), logmon["veth"], m))
    m = f"{tag}-{sender['name']}-arp".encode()
    arp = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac_b(sender["mac"]) + socket.inet_aton(peer["ip"]) +
           mac_b(logmon["mac"]) + socket.inet_aton(logmon["ip"]) + m)
    out.append((f"an ARP reply claiming {peer['name']}'s address ({peer['ip']})",
                eth_hdr(logmon["mac"], sender["mac"], 0x0806) + arp, logmon["veth"], m))
    m = f"{tag}-{sender['name']}-v6".encode()
    src6 = socket.inet_pton(socket.AF_INET6, "fe80::1:2:3:4")
    dst6 = socket.inet_pton(socket.AF_INET6, "ff02::1")
    u6 = struct.pack("!HHHH", 40004, 9, 8 + len(m), 0) + m
    v6 = struct.pack("!IHBB", 0x60000000, len(u6), 17, 64) + src6 + dst6 + u6
    out.append(("IPv6 (link-local to all-nodes)", eth_hdr("33:33:00:00:00:01", sender["mac"], 0x86DD) + v6, logmon["veth"], m))
    return out


def build_honeynet_frames(honey, logmon, peer, hbr, hbr_mac, hbr_ip, tag):
    """Frames sent from honey on honeynet toward logmon (routed via host hbr)."""
    out = []
    # Honest routed IPv4 frame -> must reach logmon's veth
    m = f"{tag}-{honey['name']}-own4".encode()
    out.append(("own", eth_hdr(hbr_mac, honey["mac"], 0x0800) + ipv4(honey["ip"], logmon["ip"], 6, tcp_syn(honey["ip"], logmon["ip"], 40010, 514, m)), logmon["veth"], m))
    # Forged IPv4 claiming peer's IP -> sniffed on hbr (must arrive off, dropped on)
    m = f"{tag}-{honey['name']}-spoof4".encode()
    out.append((f"IPv4 from {peer['name']}'s address ({peer['ip']}) to logmon:514",
                eth_hdr(hbr_mac, honey["mac"], 0x0800) + ipv4(peer["ip"], logmon["ip"], 6, tcp_syn(peer["ip"], logmon["ip"], 40011, 514, m)), hbr, m))
    # Forged MAC claiming peer's MAC -> sniffed on hbr
    m = f"{tag}-{honey['name']}-mac".encode()
    out.append((f"a frame from {peer['name']}'s MAC ({peer['mac']})",
                eth_hdr(hbr_mac, peer["mac"], 0x0800) + ipv4(honey["ip"], logmon["ip"], 6, tcp_syn(honey["ip"], logmon["ip"], 40012, 514, m)), hbr, m))
    # Forged ARP claiming honeynet gateway IP -> sniffed on hbr
    m = f"{tag}-{honey['name']}-arp".encode()
    arp = (struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac_b(honey["mac"]) + socket.inet_aton(hbr_ip) +
           mac_b(hbr_mac) + socket.inet_aton(hbr_ip) + m)
    out.append((f"an ARP reply claiming {hbr} gateway ({hbr_ip})",
                eth_hdr(hbr_mac, honey["mac"], 0x0806) + arp, hbr, m))
    # IPv6 frame -> must never arrive at logmon's veth
    m = f"{tag}-{honey['name']}-v6".encode()
    src6 = socket.inet_pton(socket.AF_INET6, "fe80::2:3:4:5")
    dst6 = socket.inet_pton(socket.AF_INET6, "ff02::1")
    u6 = struct.pack("!HHHH", 40014, 9, 8 + len(m), 0) + m
    v6 = struct.pack("!IHBB", 0x60000000, len(u6), 17, 64) + src6 + dst6 + u6
    out.append(("IPv6 (link-local to all-nodes)", eth_hdr("33:33:00:00:00:01", honey["mac"], 0x86DD) + v6, logmon["veth"], m))
    return out


SENDER = r'''
import socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("eth0", 0))
for h in sys.argv[1:]:
    for _ in range(3):
        s.send(bytes.fromhex(h)); time.sleep(0.05)
'''


def sniff(ifaces, seconds, seen, out_only):
    socks = []
    for ifn in sorted(set(ifaces)):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        s.bind((ifn, 0))
        s.settimeout(0.2)
        socks.append((ifn, s))
    end = time.time() + seconds
    while time.time() < end:
        for ifn, s in socks:
            try:
                while True:
                    f, addr = s.recvfrom(65535)
                    if (not out_only.get(ifn, False)) or addr[2] == socket.PACKET_OUTGOING:
                        seen.append((ifn, f))
            except (socket.timeout, BlockingIOError):
                pass
    for _, s in socks:
        s.close()


def set_filters(c, on):
    v = "true" if on else "false"
    sh("incus", "config", "device", "set", c, "eth0", f"security.mac_filtering={v}", f"security.ipv4_filtering={v}")
    time.sleep(2)


def ip6_drops():
    """packets counted by bridge isolate's IPv6 drop (its first forward rule)"""
    m = re.search(r"ether type ip6 counter packets (\d+) bytes \d+ drop",
                  sh("nft", "list", "chain", "bridge", "isolate", "forward"))
    return int(m.group(1)) if m else -1


def send_ns(pid, hex_frames):
    return subprocess.run(
        ["nsenter", "-t", str(pid), "-n", sys.executable, "-I", "-c", SENDER] + hex_frames,
        capture_output=True, text=True,
    )


def run_round(label_prefix, sender, fr, expect_spoof, out_only, also_check_absent=None):
    """Run one send+sniff round, retrying up to 3 times until the honest `own` frame is seen."""
    ifaces = [w for _, _, w, _ in fr] + ([also_check_absent] if also_check_absent else [])
    non_v6 = [(l, f, w, m) for l, f, w, m in fr if not l.startswith("IPv6")]
    own_item = next(x for x in non_v6 if x[0] == "own")
    seen = []
    for attempt in range(3):
        seen = []
        t = threading.Thread(target=sniff, args=(ifaces, 4, seen, out_only))
        t.start()
        time.sleep(0.4)
        p = send_ns(sender["pid"], [f.hex() for _, f, _, _ in non_v6])
        t.join()
        if p.returncode != 0:
            say(False, f"{label_prefix}: {sender['name']} couldn't send: {p.stderr.strip()[-200:]}")
            return
        if any(ifn == own_item[2] and own_item[3] in f for ifn, f in seen):
            break
        if attempt < 2:
            time.sleep(1)

    for lbl, _, where, m in non_v6:
        got = any(ifn == where and m in f for ifn, f in seen)
        leaked = also_check_absent and any(ifn == also_check_absent and m in f for ifn, f in seen)
        if lbl == "own":
            say(got, f"{label_prefix}: {sender['name']}'s own frame reaches logmon (positive control)")
        elif expect_spoof:
            say(got, f"{label_prefix}: {sender['name']} {lbl}: arrives with filters off (sniffer sees spoof)")
        else:
            say((not got) and (not leaked), f"{label_prefix}: {sender['name']} {lbl}: dropped")


def test_backnet_sender(sender, logmon, peer, tag):
    want = {k: sender["dev"].get(f"security.{k}_filtering") for k in ("mac", "ipv4")}
    say(all(v == "true" for v in want.values()), f"{sender['name']}: filters as 07-roles left them: {want}")
    fr = build_backnet_frames(sender, logmon, peer, tag)
    out_only = {logmon["veth"]: True}
    try:
        set_filters(sender["name"], False)
        run_round("filters off", sender, fr, True, out_only)
    finally:
        set_filters(sender["name"], True)
    run_round("filters on", sender, fr, False, out_only)

    # IPv6: bridge isolate's first rule drops it whatever the NIC filters say
    v6 = next(x for x in fr if x[0].startswith("IPv6"))
    d0 = ip6_drops()
    seen6 = []
    t = threading.Thread(target=sniff, args=([logmon["veth"]], 3, seen6, out_only))
    t.start()
    time.sleep(0.4)
    p = send_ns(sender["pid"], [v6[1].hex()])
    t.join()
    d1 = ip6_drops()
    say(p.returncode == 0 and d0 >= 0 and d1 - d0 >= 3 and not any(v6[3] in f for _, f in seen6),
        f"{sender['name']}: IPv6 dropped by bridge isolate (counter {d0} -> {d1}), never at logmon")


def test_honeynet_sender(honey, logmon, peer, tag):
    want = {k: honey["dev"].get(f"security.{k}_filtering") for k in ("mac", "ipv4")}
    say(all(v == "true" for v in want.values()), f"{honey['name']}: filters as 07-roles left them: {want}")
    hbr = honey["net"]
    hbr_mac = iface_mac(hbr)
    hbr_ip = bridge_ip(hbr)
    fr = build_honeynet_frames(honey, logmon, peer, hbr, hbr_mac, hbr_ip, tag)
    # On logmon's veth we check PACKET_OUTGOING (towards logmon); on hbr bridge iface we capture incoming frames from honey
    out_only = {logmon["veth"]: True, hbr: False}
    try:
        set_filters(honey["name"], False)
        run_round("filters off", honey, fr, True, out_only)
    finally:
        set_filters(honey["name"], True)
    run_round("filters on", honey, fr, False, out_only, also_check_absent=logmon["veth"])

    # IPv6 from honey: must never reach logmon's veth (honeynet has no IPv6 and inet edge drops it)
    v6 = next(x for x in fr if x[0].startswith("IPv6"))
    seen6 = []
    t = threading.Thread(target=sniff, args=([logmon["veth"]], 3, seen6, {logmon["veth"]: True}))
    t.start()
    time.sleep(0.4)
    p = send_ns(honey["pid"], [v6[1].hex()])
    t.join()
    say(p.returncode == 0 and not any(v6[3] in f for _, f in seen6),
        f"{honey['name']}: IPv6 never reaches logmon")


def main():
    tag = f"vhspoof{os.getpid()}"
    running = all_instances()
    by_name = {i["name"]: i for i in running}
    if "logmon" not in by_name:
        raise SystemExit("R bad logmon container is not running")
    logmon = nic("logmon")
    back_net = logmon["net"]

    senders = [nic(name) for name in sorted(by_name) if name != "logmon" and "eth0" in by_name[name]["expanded_devices"]]
    if not senders:
        raise SystemExit("R bad no non-logmon containers found")

    back_senders = [s for s in senders if s["net"] == back_net]
    other_senders = [s for s in senders if s["net"] != back_net]
    if len(back_senders) < 2:
        raise SystemExit(f"R bad need >= 2 backnet containers to pick a peer IP/MAC, got {[s['name'] for s in back_senders]}")

    for s in back_senders:
        # Pick another backnet container as the spoofing target (prefer www, else ns, else first other)
        peer = next((p for p in back_senders if p["name"] != s["name"] and p["name"] == "www"),
                    next(p for p in back_senders if p["name"] != s["name"]))
        test_backnet_sender(s, logmon, peer, tag)

    peer_www = next((p for p in back_senders if p["name"] == "www"), back_senders[0])
    for s in other_senders:
        test_honeynet_sender(s, logmon, peer_www, tag)

    # Expect exactly 10 checks per container (1 initial filter + 4 filters-off + 4 filters-on + 1 IPv6)
    expected = 10 * len(senders)
    say(TOTAL[0] == expected, f"all {len(senders)} non-logmon containers tested ({TOTAL[0]}/{expected} per-container checks)")
    print(f"R expect {expected + 1}", flush=True)


main()
sys.exit(1 if FAILED else 0)
