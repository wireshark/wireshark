#!/usr/bin/env python3
# Generates test/captures/gtp_seqmatch.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""GTPv1-C request/response matching with one sequence number.
Usage: mkgtp_seqmatch.py <outdir>   (writes gtp-seqmatch.pcap)

Frame 1 is a Version Not Supported with sequence number 5, frames 2 and 3 an
Echo Request/Response pair with that number (the lookup of the Version Not
Supported message used to match any entry of its sequence number on the
second pass).  Frames 4-203 are 100 Echo Request/Response pairs that all
use sequence number 7 (the matched map used to hash only the sequence
number).  Every packet is built here; nothing comes from a real network."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

A, B = '192.0.2.1', '192.0.2.2'


def gtpv1(msg, seq):
    body = struct.pack('!HBB', seq, 0, 0)      # sequence, N-PDU number, next extension
    return struct.pack('!BBHI', 0x32, msg, len(body), 0) + body   # version 1, PT, S flag


def pkt(src, dst, msg, seq):
    u = cg.udp(gtpv1(msg, seq), 2123, 2123, src=src, dst=dst)
    return cg.eth(cg.ipv4(u, 17, src=src, dst=dst), 0x0800)


def main(out):
    frames = [pkt(A, B, 3, 5), pkt(A, B, 1, 5), pkt(B, A, 2, 5)]
    for _ in range(100):
        frames += [pkt(A, B, 1, 7), pkt(B, A, 2, 7)]
    cg.write_pcap(os.path.join(out, 'gtp-seqmatch.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1])
