#!/usr/bin/env python3
# Generates test/captures/zbee-zcl_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the decoding fixes of packet-zbee-zcl.c:
#   frame 1       SCoP over TCP, two PDUs in one segment: a truncated array
#                 nested 15 deep (throws), then a two level array
#   frames 2-3    Report Attributes with a 64-bit signed integer
#   frames 4-5    Read Attributes Structured, Write Attributes Structured
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

CLUSTER = 0x0fff    # no cluster descriptor: the core attribute decoding


def scop_bridge(wpan):
    """SCoP PDU, transport TCP, service bridge."""
    body = b'\x01' + wpan
    return struct.pack('!BBH', 2, 1, 4 + len(body)) + body


def rec(attr, typ, data):
    return struct.pack('<HB', attr, typ) + data


def build():
    f = zf.Frames()
    # frame 1: two SCoP PDUs in one TCP segment
    hdr = bytes([0x00, 0x01, 0x02]) + struct.pack('<H', 0x0001) + b'\x48'   # Write Attributes, ARRAY
    deep = hdr + b'\x48\x01\x00' * 15 + b'\x48\x01'      # count of the 16th level cut short
    shallow = hdr + b'\x48\x01\x00' + b'\x20\x02\x00' + b'\x05\x06'
    pdus = b''.join(scop_bridge(zf.wpan_nwk_aps(i + 1, CLUSTER, zcl))
                    for i, zcl in enumerate((deep, shallow)))
    f.tcp(pdus, 17755)
    # frames 2-3: a 64-bit signed integer, negative and positive
    f.add(CLUSTER, bytes([0x08, 2, 0x0a]) + rec(1, 0x2f, struct.pack('<q', -2)))
    f.add(CLUSTER, bytes([0x08, 3, 0x0a]) + rec(1, 0x2f, struct.pack('<q', 5000000000)))
    # frame 4: Read Attributes Structured, selectors with 2 and 0 indexes
    f.add(CLUSTER, bytes([0x00, 4, 0x0e]) + struct.pack('<HBHH', 0x0001, 2, 7, 8)
          + struct.pack('<HB', 0x0002, 0))
    # frame 5: Write Attributes Structured, two records
    f.add(CLUSTER, bytes([0x00, 5, 0x0f]) + struct.pack('<HBH', 0x0001, 1, 3) + b'\x20\x05'
          + struct.pack('<HB', 0x0002, 0) + b'\x21\x06\x07')
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee-zcl_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
