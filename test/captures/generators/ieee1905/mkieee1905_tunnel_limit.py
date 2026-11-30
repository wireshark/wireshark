#!/usr/bin/env python3
# Generates test/captures/ieee1905_tunnel_limit.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IEEE 1905: a CMDU with more Tunneled TLVs than the dissector decodes.

Usage: mkieee1905_tunnel_limit.py <outdir>

Writes ieee1905-tunnel-limit.pcap (Ethernet): one CMDU with a Tunneled message
type TLV (Association Request) and 70 Tunneled TLVs, each holding an 802.11
association request body with an empty SSID element.  Addresses are made up.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, write_pcap  # noqa: E402

COUNT = 70


def tlv(t, v):
    return struct.pack('>BH', t, len(v)) + v


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    body = tlv(0xC1, b'\x00') + tlv(0xC2, b'\x01\x00\x0a\x00\x00\x00') * COUNT + tlv(0x00, b'')
    cmdu = struct.pack('>BBHHBB', 0, 0, 0x8000, 1, 0, 0x80) + body
    frame = eth(cmdu, 0x893a, dst=bytes.fromhex('020000000001'), src=bytes.fromhex('020000000002'))
    write_pcap(os.path.join(outdir, 'ieee1905-tunnel-limit.pcap'), [frame])


main()
