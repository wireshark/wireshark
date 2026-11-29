#!/usr/bin/env python3
# Generates test/captures/gtpv2_seqmatch.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""GTPv2-C request/response matching with one sequence number.
Usage: mkgtpv2_seqmatch.py <outdir>   (writes gtpv2-seqmatch.pcap)

100 Create Session Request/Response pairs that all use sequence number 7
on one conversation (the matched map used to hash only the sequence
number).  Every packet is built here; nothing comes from a real network."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

A, B = '192.0.2.1', '192.0.2.2'


def gtpv2(msg, seq):
    body = struct.pack('!I', 0x1000) + struct.pack('!I', seq << 8)   # TEID, sequence number, spare
    return struct.pack('!BBH', 0x48, msg, len(body)) + body          # version 2, T flag


def pkt(src, dst, msg, seq):
    u = cg.udp(gtpv2(msg, seq), 2123, 2123, src=src, dst=dst)
    return cg.eth(cg.ipv4(u, 17, src=src, dst=dst), 0x0800)


def main(out):
    frames = []
    for _ in range(100):
        frames += [pkt(A, B, 32, 7), pkt(B, A, 33, 7)]   # Create Session Request / Response
    cg.write_pcap(os.path.join(out, 'gtpv2-seqmatch.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1])
