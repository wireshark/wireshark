#!/usr/bin/env python3
# Generates test/captures/icq_multi_fanout.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ICQv5 SRV_MULTI entries (packet-icq.c), the reproducer of the fan-out
fix scaled down.

Usage: mkicq_fanout.py <outdir>
Writes <outdir>/icq-multi-fanout.pcap (UDP port 4000, two frames):
 frame 1: a SRV_MULTI with three consistent entries (each pktSz is the exact
          size of an entry, the entries do not overlap)
 frame 2: a SRV_MULTI tree of depth 4 in which every header says num=2 and
          pktSz=0x0800, so the entries of different parents overlap in the
          same bytes; the entries must fit in the data that is left
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap


def frame(payload, ident):
    return eth(ipv4(udp(payload, 4000, 4000), 17, ident=ident), 0x0800)


def header(cmd):
    h = bytearray(24)
    h[0] = 5
    h[2] = 1                      # non-zero "unknown" dword: server packet
    h[7] = cmd & 0xff
    h[8] = cmd >> 8
    return bytes(h)


def consistent():
    entry = header(0)             # an unknown command: a leaf
    body = bytearray(header(0x0212))
    body[21] = 3                  # three entries
    return bytes(body[:22]) + b''.join(struct.pack('<H', len(entry)) + entry for _ in range(3))


def fanout(depth):
    step = 2074                   # 2 + 0x0800 + 24
    size = step * depth + 64
    buf = bytearray(size)
    for i in range(0, size, 2):   # every pktSz read from filler is 0x0800
        buf[i] = 0x00
        buf[i + 1] = 0x08

    def put(p, multi):
        if multi:
            buf[p + 7] = 0x12
            buf[p + 8] = 0x02
            buf[p + 21] = 0x02
            buf[p + 22] = 0x00
            buf[p + 23] = 0x08
        else:
            buf[p + 7] = 0x00
            buf[p + 8] = 0x00
    for level in range(depth + 1):
        for a in range(level + 1):
            put(24 * a + step * (level - a), level < depth)
    buf[0] = 0x05
    buf[1] = 0x00
    buf[2] = 0x01
    return bytes(buf)


def main(outdir):
    write_pcap(os.path.join(outdir, 'icq-multi-fanout.pcap'),
               [frame(consistent(), 1), frame(fanout(4), 2)])


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
