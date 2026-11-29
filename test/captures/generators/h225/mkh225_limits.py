#!/usr/bin/env python3
# Generates test/captures/h225_ras_dup_list.pcap and
# test/captures/h225_faststart_label.pcap (gzip them with "gzip -n" to commit)
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reproducers of two H.225.0 limits in packet-h225.c.

h225_ras_dup_list.pcap: RAS UnregistrationRequests with one sequence number
1801 s apart, some answered by an UnregistrationConfirm, so that the list of
requests with identical keys is built; the last request is repeated after
5 s (a duplicate) and answered.
h225_faststart_label.pcap: one Exported PDU record for the h225 dissector,
a Progress message whose fastStart holds 400 empty items, so that the
label of the tap frame stays short.  Usage: mkh225_limits.py <outdir>"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


class Bits:
    def __init__(self):
        self.b = []

    def put(self, val, n):
        for i in range(n - 1, -1, -1):
            self.b.append((val >> i) & 1)

    def align(self):
        while len(self.b) % 8:
            self.b.append(0)

    def raw(self, data):
        self.align()
        for c in data:
            self.put(c, 8)

    def length(self, n):
        self.align()
        if n < 128:
            self.put(n, 8)
        else:
            self.put(0x8000 | n, 16)

    def bytes(self):
        self.align()
        return bytes(int(''.join(map(str, self.b[i:i + 8])), 2) for i in range(0, len(self.b), 8))


def progress_uuie(n):
    b = Bits()
    b.put(0, 1)                    # extension bit
    b.put(0b00001, 5)              # only fastStart present
    oid = bytes([0x00, 0x08, 0x91, 0x4a, 0x00, 0x04])   # 0.0.8.2250.0.4
    b.length(len(oid))
    b.raw(oid)
    b.put(0, 1); b.put(0, 6); b.put(0, 1); b.put(0, 1)  # EndpointType
    b.put(0, 1); b.raw(bytes(range(16)))                # CallIdentifier
    b.length(n)                    # fastStart: n empty OCTET STRINGs
    for _ in range(n):
        b.length(0)
    p = b.bytes()
    u = Bits()
    u.put(0, 1); u.put(0, 1)       # H323-UserInformation: ext, no user-data
    u.put(0, 1); u.put(0, 1)       # H323-UU-PDU: ext, no nonStandardData
    u.put(1, 1); u.put(0, 1); u.put(0, 6)   # body: extension alternative 0 = progress
    u.length(len(p))
    u.raw(p)
    return u.bytes()


def udp_frame(payload, reverse=False):
    src, dst = (cg.IP4_B, cg.IP4_A) if reverse else (cg.IP4_A, cg.IP4_B)
    seg = cg.udp(payload, 1719, 1719, src, dst)
    return cg.eth(cg.ipv4(seg, 17, src=src, dst=dst), 0x0800,
                  dst=cg.MAC_A if reverse else cg.MAC_B, src=cg.MAC_B if reverse else cg.MAC_A)


def main(outdir):
    urq = bytes([0x18, 0x00, 0x00, 0x01, 0x00])   # unregistrationRequest, seq 2
    ucf = bytes([0x1c, 0x00, 0x01])               # unregistrationConfirm, seq 2
    # (seconds, message): three answered requests, then unanswered requests
    # each 1801 s after the previous one, a duplicate 5 s after the last
    # one and finally its confirm
    events = [(0, urq), (1, ucf), (1801, urq), (1802, ucf), (3602, urq), (3603, ucf)]
    t = 3603
    for _ in range(8):
        t += 1801
        events.append((t, urq))
    events += [(t + 5, urq), (t + 6, ucf)]
    cg.write_pcap(os.path.join(outdir, 'h225_ras_dup_list.pcap'),
                  [udp_frame(m, m is ucf) for _, m in events],
                  ts=lambda i: (cg.TS_BASE + events[i][0], 0))
    rec = cg.exported_pdu(progress_uuie(400), proto='h225')
    cg.write_pcap(os.path.join(outdir, 'h225_faststart_label.pcap'), [rec],
                  linktype=cg.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
