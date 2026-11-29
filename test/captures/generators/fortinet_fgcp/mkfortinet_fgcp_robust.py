#!/usr/bin/env python3
# Generates test/captures/fortinet_fgcp_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic FGCP heartbeats for two fixes.

Usage: mkfortinet_fgcp_robust.py <outdir>
Writes fortinet-fgcp-robust.pcap with
  frame 1  an interface inventory of 40 entries whose decompressed buffer
           has no NUL byte except the last (names fill the 16 byte field)
  frame 2  TLVs whose lengths differ from the size of their value
           (VCLUSTER_ID of 3 bytes, OVERRIDE of 0 bytes, HA_CHECKSUM of
           10 bytes), each followed by a well formed TLV
Everything is built with struct and zlib.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, write_pcap

HB = 0x8890


def hb_header(port='ha1', sn='FGT60E0000000001'):
    h = struct.pack('<H', 0x2a2a) + bytes([2, 0]) + b'cluster-1'.ljust(32, b'\0')
    h += struct.pack('<H', 0x1000)
    h += struct.pack('<H', 7)
    h += b''.join(struct.pack('<H', 0x1001 + i) for i in range(6))
    h += port.encode().ljust(16, b'\0')
    h += struct.pack('<HH', 3, 0xbeef)
    h += sn.encode().ljust(16, b'\0')
    assert len(h) == 88
    return h


def tlv(t, v):
    return struct.pack('<HH', t, len(v)) + v


ENTRIES = 40
D = 23 * ENTRIES
inv = tlv(0x2a, struct.pack('<H', ENTRIES) + zlib.compress(b'A' * (D - 1) + b'\0', 9))

odd = (tlv(0x0b, b'\x07\x08\x09')           # VCLUSTER_ID, 3 bytes
       + tlv(0x0c, b'\x55')                 # PRIORITY
       + tlv(0x3c, bytes(range(10)))        # HA_CHECKSUM, 10 bytes instead of 48
       + tlv(0x0d, b'')                     # OVERRIDE, no value
       + tlv(0x0d, b'\x01'))                # OVERRIDE true

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [eth(hb_header() + inv, HB), eth(hb_header(port='ha2') + odd, HB)]
    write_pcap(os.path.join(out, 'fortinet-fgcp-robust.pcap'), frames)
