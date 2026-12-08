#!/usr/bin/env python3
# Generates test/captures/zbee-zcl-ha_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the decoding fixes of packet-zbee-zcl-ha.c:
#   frame 1       Appliance Identification, Report Attributes with the Basic
#                 Identification attribute (7 bytes) and one more attribute
#   frame 2       Appliance Statistics Log Queue Response with 8 Log IDs
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-ha-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

APPL_IDT, APPL_STATS = 0x0b00, 0x0b03


def build():
    f = zf.Frames()
    # attribute 0, type 0x3e (56 bit): company, brand, product type, spec version
    basic = struct.pack('<HBHHHB', 0x0000, 0x3e, 0x1234, 0x0056, 0x0078, 0x09)
    other = struct.pack('<HBH', 0x0001, 0x21, 0xabcd)
    f.add(APPL_IDT, bytes([0x08, 1, 0x0a]) + basic + other)
    f.add(APPL_STATS, zf.zcl_cmd(0x02, bytes([8]) + b''.join(
        struct.pack('<I', 0x100 + i) for i in range(8)), True))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-ha-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee-zcl-ha_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
