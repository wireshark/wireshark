#!/usr/bin/env python3
# Generates test/captures/zbee-zcl-meas-sensing_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the formatting fixes of
# packet-zbee-zcl-meas-sensing.c, one Report Attributes frame per value:
#   frames 1-3    Pressure Measurement, Measured Value -15, 0x8000 (invalid)
#                 and 1013
#   frames 4-6    Pressure Measurement, Min Measured Value -15, Max
#                 Measured Value 20 and Tolerance 25
#   frame 7       Temperature Measurement, Tolerance 105
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-meas-sensing-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

TEMP, PRESS = 0x0402, 0x0403
INT16, UINT16 = 0x29, 0x21


def report(f, cluster, attr, typ, fmt, value):
    f.add(cluster, bytes([0x08, 1, 0x0a]) + struct.pack('<HB' + fmt, attr, typ, value))


def build():
    f = zf.Frames()
    report(f, PRESS, 0x0000, INT16, 'h', -15)
    report(f, PRESS, 0x0000, INT16, 'H', 0x8000)
    report(f, PRESS, 0x0000, INT16, 'h', 1013)
    report(f, PRESS, 0x0001, INT16, 'h', -15)
    report(f, PRESS, 0x0002, INT16, 'h', 20)
    report(f, PRESS, 0x0003, UINT16, 'H', 25)
    report(f, TEMP, 0x0003, UINT16, 'H', 105)
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-meas-sensing-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee-zcl-meas-sensing_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
