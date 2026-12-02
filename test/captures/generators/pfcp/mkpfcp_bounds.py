#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the synthetic PFCP capture pfcp-bounds.pcap (committed as
# test/captures/pfcp_bounds.pcap.gz).
#
# Frames 1-100: 50 Heartbeat Request/Response pairs that all use sequence
# number 0 (the reproducer of "PFCP: Hash request and response matching by
# frame as well"). Frame 101: a Session Establishment Request with six
# F-SEID IEs (the per-message cap on tracked F-SEIDs is four).
# Addresses are from 192.0.2.0/24.
# Usage: mkpfcp_bounds.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

A, B = '192.0.2.1', '192.0.2.2'
PAIRS = 50
FSEIDS = 6


def frame(src, dst, payload):
    udp = cg.udp(payload, 8805, 8805, src, dst)
    return cg.eth(cg.ipv4(udp, 17, src, dst), 0x0800)


def heartbeat(msgtype, seq):
    # version 1, no SEID; length 4 = sequence number (3) + spare (1)
    return struct.pack('!BBH', 0x20, msgtype, 4) + struct.pack('!I', seq << 8)


def fseid(n):
    # F-SEID (57): flags V4, SEID, IPv4 10.0.0.n
    body = b'\x02' + struct.pack('!Q', n) + bytes([10, 0, 0, n])
    return struct.pack('!HH', 57, len(body)) + body


def session_establishment(seq):
    ies = b''.join(fseid(n) for n in range(1, FSEIDS + 1))
    body = struct.pack('!Q', 0) + struct.pack('!I', seq << 8) + ies
    return struct.pack('!BBH', 0x21, 50, len(body)) + body


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for _ in range(PAIRS):
        frames.append(frame(A, B, heartbeat(1, 0)))
        frames.append(frame(B, A, heartbeat(2, 0)))
    frames.append(frame(A, B, session_establishment(1)))
    cg.write_pcap(os.path.join(outdir, 'pfcp-bounds.pcap'), frames)


main()
