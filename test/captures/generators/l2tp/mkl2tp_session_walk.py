#!/usr/bin/env python3
# Generates test/captures/l2tp_session_walk.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""L2TP: the sessions of an L2TPv3 tunnel were kept in a list that was
walked for every control message and every data packet, which made a
tunnel with many sessions quadratic ("L2TP: Look up L2TPv3 sessions in
per-tunnel hash tables"). Every packet is built here with struct; nothing
comes from a real network.

Frame 1:       SCCRQ of the tunnel (control connection ID 0x1234).
Frames 2-201:  200 ICRQs of that tunnel with distinct Local Session IDs
               (0x10000+i). Each carries a Pseudowire Type AVP: 5 (Ethernet)
               for an even i, 4 (Ethernet VLAN) for an odd one.
Frames 202-206: L2TPv3 data packets over UDP, towards the sender of the
               ICRQs (no cookie, no L2-specific sublayer), for the sessions
               of ICRQ 0, 5, 100 and 199 and for a session ID no ICRQ used.

Usage: mkl2tp_session_walk.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap

SESSIONS = 200
CCID = 0x1234


def control(msgtype, avps=b'', ns=0):
    body = struct.pack('!HHHH', 0x8008, 0, 0, msgtype) + avps
    return struct.pack('!HHIHH', 0xC803, 12 + len(body), CCID, ns, 0) + body


def frame(payload, src='192.0.2.1', dst='192.0.2.2'):
    return eth(ipv4(udp(payload, 1701, 1701), 17, src=src, dst=dst), 0x0800)


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [frame(control(1))]
    for i in range(SESSIONS):
        # ICRQ with a Local Session ID (63) and a Pseudowire Type (68) AVP
        avps = (struct.pack('!HHHI', 0x800a, 0, 63, 0x10000 + i)
                + struct.pack('!HHHH', 0x8008, 0, 68, 5 - (i & 1)))
        frames.append(frame(control(10, avps, (i + 1) & 0xffff)))
    for session in (0x10000, 0x10005, 0x10000 + 100, 0x10000 + 199, 0xfffffff0):
        frames.append(frame(struct.pack('!HHI', 0x0003, 0, session) + bytes(16),
                            src='192.0.2.2', dst='192.0.2.1'))
    write_pcap(os.path.join(out, 'l2tp-session-walk.pcap'), frames)
