#!/usr/bin/env python3
# Generates test/captures/zbee_zcl_general_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Regression capture for the decoding fixes of packet-zbee-zcl-general.c:
#   frame 1       GP Notification whose embedded GPD command is cut short
#                 (the Info column must end with [Malformed Packet])
#   frame 2       GP Notification with a complete GPD command (normal Info)
#   frame 3       Touchlink Get Endpoint List Response, endpoint count 2 of 5
#   frame 4       Power Profile Energy Phases Schedule Notification, 20 phases
#   frame 5       Power Profile Notification, 18 transferred phases
#   frame 6       Partition Multiple ACK, 20 nack ids
#   frame 7       Appliance Control Write Functions, 35 functions
# Synthetic ZigBee frames (made-up addresses, no security).
#   usage: mkzbee-zcl-general-fixes.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import zbee_zclfix as zf

PART, PWRPROF, APPLCTRL, GP, TOUCHLINK = 0x0016, 0x001a, 0x001b, 0x0021, 0x1000
ZLL = 0xc05e


def gp_notification(gpd_cmd, payload):
    """GP Notification: options 0 (SrcID), SrcID, frame counter, GPD
    command id, payload length and payload."""
    body = struct.pack('<HIIBB', 0x0000, 0x01020304, 1, gpd_cmd, len(payload)) + payload
    return zf.zcl_cmd(0x00, body)


def build():
    f = zf.Frames()
    f.add(GP, gp_notification(0xe0, b'\x05'))
    f.add(GP, gp_notification(0x20, b'\x05'))
    recs = b''.join(struct.pack('<HBHHB', 0x1001 + i, 1 + i, 0x0104, 0x0100, 2) for i in range(2))
    f.add(TOUCHLINK, zf.zcl_cmd(0x42, bytes([5, 0, 2]) + recs, True), ZLL)
    f.add(PWRPROF, zf.zcl_cmd(0x04, bytes([1, 20]) + b''.join(
        struct.pack('<BH', i + 1, 100 + i) for i in range(20))))
    f.add(PWRPROF, zf.zcl_cmd(0x00, bytes([1, 1, 18]) + b''.join(
        struct.pack('<BBHHHH', i + 1, 0, 60 + i, 100, 200, 5) for i in range(18)), True))
    f.add(PART, zf.zcl_cmd(0x00, bytes([0, 1]) + bytes(range(10, 30)), True))
    f.add(APPLCTRL, zf.zcl_cmd(0x02, b''.join(
        struct.pack('<HBH', i, 0x21, 60 + i) for i in range(35))))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    path = os.path.join(out, 'zbee-zcl-general-fixes.pcapng')
    build().write(path)
    with open(path, 'rb') as src, gzip.GzipFile(os.path.join(out, 'zbee_zcl_general_fixes.pcapng.gz'), 'wb', mtime=0) as g:
        g.write(src.read())


if __name__ == '__main__':
    main()
