#!/usr/bin/env python3
# Generates test/captures/zbee_zcl_se_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the decoding fixes of packet-zbee-zcl-se.c:
#   frame 1       Calendar Publish Seasons, start dates in 2022 and 1999
#   frame 2       Prepayment Change Debt with a label
#   frame 3       Prepayment Publish Top Up Log, 31 entries
#   frame 4       Prepayment Publish Debt Log, 31 entries
#   frame 5       Events Publish Event Log, 101 entries
#   frames 6-7    Key Establishment Initiate and Terminate, to server, with
#                 no payload at all
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-se-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

PP, CAL, EVT, KE = 0x0705, 0x0707, 0x0709, 0x0800
T0 = 0x2c1f0000      # a ZigBee UTC time (seconds since 2000-01-01)


def lstr(s):
    return bytes([len(s)]) + s


def date(year, month, day, weekday=0xff):
    """A ZCL SE date; the year is the offset from 1900."""
    return bytes([year - 1900, month, day, weekday])


def build():
    f = zf.Frames()
    u32 = lambda v: struct.pack('<I', v)
    f.add(CAL, zf.zcl_cmd(0x03, u32(1) + u32(2) + u32(3) + bytes([0, 2])
          + date(2022, 1, 1) + bytes([1]) + date(1999, 6, 1) + bytes([2]), True), zf.SE)
    f.add(PP, zf.zcl_cmd(0x02, u32(0x11) + lstr(b'Debt1') + u32(1000) + bytes([1, 2])
          + u32(T0) + struct.pack('<H', 60) + bytes([2]) + u32(500) + bytes([10])), zf.SE)
    top_up = b''.join(lstr(b'code%02d' % i) + u32(100 + i) + u32(T0 + i) for i in range(31))
    f.add(PP, zf.zcl_cmd(0x05, bytes([0, 1]) + top_up, True), zf.SE)
    debt = b''.join(u32(T0 + i) + u32(10 + i) + bytes([i % 3]) + u32(1000 - i) for i in range(31))
    f.add(PP, zf.zcl_cmd(0x06, bytes([0, 1]) + debt, True), zf.SE)
    events = b''.join(bytes([i]) + struct.pack('<H', 0x1000 + i) + u32(T0 + i) + lstr(b'e%d' % i)
                      for i in range(101))
    f.add(EVT, zf.zcl_cmd(0x01, struct.pack('<H', 101) + bytes([0, 1, 101]) + events, True), zf.SE)
    f.add(KE, zf.zcl_cmd(0x00), zf.SE)
    f.add(KE, zf.zcl_cmd(0x03), zf.SE)
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-se-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee_zcl_se_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
