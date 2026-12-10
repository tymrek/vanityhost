#!/usr/bin/python3 -I
# SPDX-License-Identifier: MIT OR Apache-2.0
"""stale-secondary.py ADDR ZONE SERIAL SECONDS: a DNS server on ADDR:53/udp that answers SOA
queries for ZONE with SERIAL (older than the primary's), for SECONDS, then exits. The
coverage harness's row 19b-stale (SR-13): the host's real `dnscheck --syslog` asks it (one of
the zone's NS names pointed at ADDR in /etc/hosts for the row) and finds a stale secondary.
LAB ONLY. Answers nothing else (REFUSED)."""
import socket
import struct
import sys
import time


def labels(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".") if p) + b"\0"


def main():
    addr, zone, serial, secs = sys.argv[1], sys.argv[2].strip(".").lower(), int(sys.argv[3]), int(sys.argv[4])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    s.settimeout(1)
    end = time.time() + secs
    print("ready", flush=True)
    while time.time() < end:
        try:
            q, peer = s.recvfrom(512)
        except socket.timeout:
            continue
        if len(q) < 12:
            continue
        qid, flags = struct.unpack(">HH", q[:4])
        i, parts = 12, []
        while i < len(q) and q[i]:
            parts.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
            i += 1 + q[i]
        qend = i + 5
        qname = ".".join(parts).lower()
        qtype = struct.unpack(">H", q[i + 1:i + 3])[0] if len(q) >= i + 3 else 0
        question = q[12:qend]
        if qname == zone and qtype == 6:
            rdata = labels("ns1." + zone) + labels("hostmaster." + zone) + struct.pack(">IIIII", serial, 3600, 600, 1209600, 300)
            ans = b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 300, len(rdata)) + rdata
            hdr = struct.pack(">HHHHHH", qid, 0x8400 | (flags & 0x0100), 1, 1, 0, 0)   # QR AA, RD copied
            s.sendto(hdr + question + ans, peer)
        else:
            s.sendto(struct.pack(">HHHHHH", qid, 0x8005 | (flags & 0x0100), 1, 0, 0, 0) + question, peer)
    return 0


if __name__ == "__main__":
    sys.exit(main())
