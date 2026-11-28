#!/usr/bin/env python3
# Generates test/captures/cisco_fp_mim_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the nesting limit of the Cisco
FabricPath dissector (packet-cisco-fp-mim.c).

A FabricPath frame carries an Ethernet frame, which the fp_eth heuristic
takes again if it starts with a FabricPath header. The capture holds one
frame that nests 100 FabricPath headers, which reaches the layer limit
when the maximum tree depth is lowered to 100 (it takes about 240 levels
with the default of 500), and a frame with three levels that decodes in
full. Every packet is built from scratch with
struct; no captured traffic is used.

Usage: mkcisco-fp-mim-nesting.py <output directory>

Writes:
  cisco-fp-mim-nesting.pcap   a frame with 100 nested FabricPath headers,
                              a frame with three
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import ipv4, udp, write_pcap  # noqa: E402

DST = bytes.fromhex('020000000002')
SRC = bytes.fromhex('020000000001')
# Outer FabricPath header: destination and source HMAC, FP tag (0x8903, FTAG, TTL)
FP = DST + SRC + struct.pack('>HH', 0x8903, 0x0001)
INNER = DST + SRC + b'\x08\x00' + ipv4(udp(b'x', 40000, 9, src='192.0.2.1', dst='192.0.2.2'), 17)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'cisco-fp-mim-nesting.pcap'),
               [FP * 100 + INNER, FP * 3 + INNER])


if __name__ == '__main__':
    main()
