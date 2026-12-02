#!/usr/bin/env python3
# Generates test/captures/rohc_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ROHC reproducer of the robustness fixes: mkrohc_fixes55.py <outdir>.

Ethernet frames with ethertype 0x22F1 and CID 0:
  1  IR packet, UDP profile (10.0.0.1:1000 -> 10.0.0.2:2000), no dynamic chain
  2  packet type 1 (R-1) with a 3 byte payload
  3  FEEDBACK-2 that selects the unidirectional mode
The feedback changed the mode in the context shared by all frames, so on a
second pass frame 2 was decoded with the mode of frame 3 (as UO-1).
Nothing is captured from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, write_pcap

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

ir = b'\xfc\x02\x00' + b'\x40' + bytes([17]) + bytes([10, 0, 0, 1, 10, 0, 0, 2]) + struct.pack('>HH', 1000, 2000)
type1 = b'\x85\x12\x34\x56'
fb2 = b'\xf3' + b'\x10\x00\x00'
write_pcap(os.path.join(OUT, 'rohc_robustness.pcap'), [eth(p, 0x22f1) for p in (ir, type1, fb2)])
