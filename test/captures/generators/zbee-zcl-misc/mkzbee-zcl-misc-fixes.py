#!/usr/bin/env python3
# Generates test/captures/zbee-zcl-misc_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the thermostat setpoint fix of
# packet-zbee-zcl-misc.c: Setpoint Raise/Lower with the amounts 15, -25
# and 0 (steps of 0.1 degrees Celsius).
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-misc-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

THERMOSTAT = 0x0201


def build():
    f = zf.Frames()
    for mode, amount in ((0, 15), (2, -25), (1, 0)):
        f.add(THERMOSTAT, zf.zcl_cmd(0x00, struct.pack('<Bb', mode, amount)))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-misc-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee-zcl-misc_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
