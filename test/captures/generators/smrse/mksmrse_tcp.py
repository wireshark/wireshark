#!/usr/bin/env python3
# Generates test/captures/smrse_tcp.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMRSE: PDUs over TCP and long octet-format addresses.

Usage: mksmrse_tcp.py <outdir>   (writes smrse-tcp.pcap)

TCP port 4321.  Frame 1: a Bind whose sc-address octet-format has 14 octets
(more than the 10 that are shown: expert info).  Frame 2: a two byte segment
on a new connection (not SMRSE, not malformed).  Frames 3-4: a Bind split
over two segments (reassembled in frame 4).  Frame 5: two Bind PDUs in one
segment.  Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


def T(tag, val):
    return bytes([tag, len(val)]) + val


def bind(addr_len):
    addr = T(0x02, b'\x01') + T(0x02, b'\x01') + T(0x04, bytes(range(0x10, 0x10 + addr_len)))
    body = T(0x30, T(0x30, addr) + T(0x13, b'secret'))
    return b'\x7e' + struct.pack('>H', len(body) + 4) + b'\x03' + body


def build(out):
    f1, f2, f3, f4 = (cg.TcpFlow(40000 + i, 4321) for i in range(4))
    short = bind(5)
    frames = [f1.send(bind(14)), f2.send(b'\x7e\x00'),
              f3.send(short[:10]), f3.send(short[10:]),
              f4.send(short + short)]
    cg.write_pcap(os.path.join(out, 'smrse-tcp.pcap'), frames)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
