#!/usr/bin/env python3
# Generates test/captures/gtp_session_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""GTP session tracking with more TEIDs and addresses than it follows.
Usage: mkgtp_session_limits.py <outdir>   (writes gtp-session-limits.pcap)

Frame 1 is a GTPv1 Create PDP Context Request with 40 TEID Data I IEs and
40 GSN Address IEs (the session lists hold 32).  Frames 2-4 are GTPv2
Create Session Requests, each with 10 F-TEIDs that share TEID 0x1234 and
have different addresses (the session map was hashed by the TEID alone).
Every packet is built here; nothing comes from a real network."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

A, B = '192.0.2.1', '192.0.2.2'


def gtp_frame(payload):
    u = cg.udp(payload, 2123, 2123, src=A, dst=B)
    return cg.eth(cg.ipv4(u, 17, src=A, dst=B), 0x0800)


def create_pdp_context(n):
    ies = b''
    for i in range(n):
        ies += struct.pack('!BI', 0x10, 0x10000 + i)                          # TEID Data I
    for i in range(n):
        ies += struct.pack('!BH', 0x85, 4) + bytes([10, 1, i >> 8, i & 0xff])  # GSN Address
    body = struct.pack('!HBB', 1, 0, 0) + ies
    return struct.pack('!BBHI', 0x32, 16, len(body), 0) + body


def create_session(p, k):
    ies = b''
    for j in range(k):
        n = p * k + j
        # F-TEID: type 87, V4 flag, S11 MME interface, TEID, IPv4 address
        ies += struct.pack('!BHBBI', 87, 9, 0, 0x80 | 10, 0x1234) + bytes([10, 2, n >> 8, n & 0xff])
    body = struct.pack('!I', 0) + struct.pack('!I', (p + 1) << 8) + ies
    return struct.pack('!BBH', 0x48, 32, len(body)) + body


def main(out):
    frames = [gtp_frame(create_pdp_context(40))]
    for p in range(3):
        frames.append(gtp_frame(create_session(p, 10)))
    cg.write_pcap(os.path.join(out, 'gtp-session-limits.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1])
