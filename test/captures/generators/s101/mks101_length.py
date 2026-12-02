#!/usr/bin/env python3
# Generates test/captures/s101_length.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""S101 variant 2 (0xF8) frames whose message length does not fit the data.

Every frame is one TCP segment to port 9000 on a connection of its own:
  1  length 1 (smaller than the 9 byte header data) followed by a good frame
  2  length 8, the same
  3  first fragment flag with a length (100) larger than the bytes present
  4  a length of length of 0 (no length field) followed by a good frame
  5  a good frame (reference)
Usage: mks101_length.py <outdir>; writes s101-length.pcap (committed
gzipped as s101_length.pcap.gz).
"""
import os
import sys

from pcaplib import Pcap, eth, ipv4, tcp

GLOW = b'\x60\x03\x02\x01\x00'
PORT = 9000


def v2(payload, length=None, flags=0xc0, lensize=2):
    # slot, Ember message, Ember command, version, flags, DTD Glow, 2 app bytes
    hdr = bytes([0x00, 0x0e, 0x00, 0x01, flags, 0x01, 0x02, 0x00, 0x00])
    n = len(hdr) + len(payload) if length is None else length
    return bytes([0xf8, lensize]) + (n.to_bytes(lensize, 'big') if lensize else b'') + hdr + payload


def main(outd):
    p = Pcap()
    good = v2(GLOW)
    tests = [
        v2(b'', length=1),
        v2(b'', length=8) + good,
        v2(GLOW, length=100, flags=0x80),
        v2(GLOW, lensize=0) + good,
        good,
    ]
    for i, data in enumerate(tests):
        p.add(eth(ipv4(tcp(data, 40000 + i, PORT, 1000), 6, '192.0.2.1', '192.0.2.2')))
    p.write(os.path.join(outd, 's101-length.pcap'))


main(sys.argv[1] if len(sys.argv) > 1 else '.')
