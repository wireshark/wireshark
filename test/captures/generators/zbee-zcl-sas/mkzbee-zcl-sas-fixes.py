#!/usr/bin/env python3
# Generates test/captures/zbee-zcl-sas_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the decoding fixes of packet-zbee-zcl-sas.c:
#   frame 1       IAS ACE Get Zone Status Response, 2 records with Zone Status
#   frames 2-3    IAS ACE Arm with Arm/Disarm Code and Zone ID, and without
#   frames 4-5    IAS ACE Bypass with an Arm/Disarm Code, and without
#   frame 6       IAS ACE Get Zone Information Response with EUI-64 and label
#   frame 7       IAS ACE Get Zone Information Response without a label
#   frames 8-9    IAS WD Start Warning with Strobe Duty Cycle and Strobe
#                 Level, and without (ZCL revision 5 and earlier)
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-sas-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

IAS_ACE, IAS_WD = 0x0501, 0x0502
EUI64 = bytes((0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77))


def lstr(s):
    return bytes([len(s)]) + s


def build():
    f = zf.Frames()
    f.add(IAS_ACE, zf.zcl_cmd(0x08, bytes([1, 2]) + struct.pack('<BH', 1, 0x0021)
                              + struct.pack('<BH', 2, 0x0004), True))
    f.add(IAS_ACE, zf.zcl_cmd(0x00, bytes([1]) + lstr(b'1234') + bytes([3])))
    f.add(IAS_ACE, zf.zcl_cmd(0x00, bytes([2])))
    f.add(IAS_ACE, zf.zcl_cmd(0x01, bytes([2, 1, 2]) + lstr(b'4321')))
    f.add(IAS_ACE, zf.zcl_cmd(0x01, bytes([1, 5])))
    f.add(IAS_ACE, zf.zcl_cmd(0x02, bytes([1]) + struct.pack('<H', 0x0015) + EUI64
                              + lstr(b'Front door'), True))
    f.add(IAS_ACE, zf.zcl_cmd(0x02, bytes([2]) + struct.pack('<H', 0x0015) + EUI64, True))
    f.add(IAS_WD, zf.zcl_cmd(0x00, bytes([0x15]) + struct.pack('<H', 60) + bytes([5, 2])))
    f.add(IAS_WD, zf.zcl_cmd(0x00, bytes([0x15]) + struct.pack('<H', 60)))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-sas-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee-zcl-sas_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
