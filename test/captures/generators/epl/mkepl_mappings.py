#!/usr/bin/env python3
# Generates test/captures/epl_zero_length_mappings.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the active PDO ObjectMapping bound of the
Ethernet POWERLINK dissector (packet-epl.c).

Usage: mkepl_mappings.py <output directory>

Writes epl_zero_length_mappings.pcap:
  - one SDO Write Multiple Parameter by Index to the CN 1 TPDO mapping
    object 0x1A00 with eight ObjectMappings of 0 bits (never recorded, an
    expert info each), then four mappings of 8 bits at the same bit offset
    in the same frame (each retires the one before it),
  - a second SDO write of the same kind to CN 2,
  - three PRes of CN 1 and one of CN 2 with an 8 octet payload.

Every packet is built from scratch; nothing is captured from a real
network. The helpers come from mkepl.py.
"""

import os
import struct
import sys

from mkepl import MN, sdo, cmd, multi_entries, mapping, pres


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for cn in (1, 2):
        es = []
        for i in range(8):
            es.append((0x1A00, 1 + i, mapping(0x2000 + i, 0, 0, 0)))
        for i in range(4):
            es.append((0x1A00, 9 + i, mapping(0x2100 + i, 0, 0, 8)))
        frames.append(sdo(MN, cn, cmd(0x31, multi_entries(es))))
    for cn in (1, 1, 1, 2):
        frames.append(pres(cn, bytes(range(1, 9))))
    with open(os.path.join(out, 'epl_zero_length_mappings.pcap'), 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack('<IIII', 1700000000 + i, 0, len(fr), len(fr)))
            f.write(fr)


if __name__ == '__main__':
    main()
