#!/usr/bin/env python3
# Generates test/captures/etw_bound.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ETW records whose properties and address TLVs all point at one large
string. Every item used to convert that string again, so the work grew with
the square of the record size; the strings read from absolute offsets are
now bounded by the length of the record (etw.bound_exceeded).

Usage: mketw_bound.py <output directory>
  etw-bound.pcapng  frame 1: 244 properties whose key is the whole record
                    frame 2: 40 SRC_ADDR TLVs whose string is half of the
                              record
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

HDR = 92
SIZE = 2048


def props():
    n = (SIZE - HDR) // 8
    hdr = bytearray(HDR)
    hdr[88:92] = struct.pack('<I', n)            # properties count
    prop = struct.pack('<IHH', 0, SIZE - 2, 0)   # key at offset 0, empty value
    pkt = bytes(hdr) + prop * n
    return pkt + b'\0' * (SIZE - len(pkt))


def tlvs():
    n = (SIZE - HDR) // 48
    hdr = bytearray(HDR)
    hdr[86:88] = struct.pack('<H', n)            # TLV count
    # SRC_ADDR (3): the string after the TLVs
    tlv = struct.pack('<III', 3, HDR + 12 * n, SIZE - HDR - 12 * n)
    pkt = bytes(hdr) + tlv * n
    return pkt + b'A' * (SIZE - len(pkt))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = capgen.Pcapng()
    ifid = w.interface(305)
    for i, d in enumerate((props(), tlvs())):
        w.packet(ifid, d, ts=capgen.ts_seconds(i))
    w.write(os.path.join(out, 'etw-bound.pcapng'))


main()
