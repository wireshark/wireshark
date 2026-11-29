#!/usr/bin/env python3
# Generates test/captures/geonw_stale_sec_tvb.pcap.gz
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# GeoNetworking: the secured payload tvb kept as proto data is per frame, not
# per layer. An inner secured GeoNW layer whose secured message sets no
# payload used to pick up the payload of the outer layer and dissect it again
# (GeoNW, IPv6, EtherIP, Ethernet, GeoNW) down to the depth limit.
# Usage: mkgeonw_stale_sec_tvb.py <outdir>
# Everything is built with struct; nothing comes from a real network.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def build():
    # inner secured GeoNW: basic header (secured) and a secured message of version 0
    inner_gnw = bytes([0x02, 0x00, 0x50, 0x01]) + b'\x00'
    loop = capgen.ipv6(b'\x30\x00' + capgen.eth(inner_gnw, 0x8947), 97)
    # common header: NH=IPv6, HT=TSB single hop; source position vector; payload
    so_pv = bytes.fromhex('8c00020000000001') + struct.pack('>IiiHH', 1, 0, 0, 0, 0)
    ch = bytes([0x30, 0x50, 0x00, 0x00]) + struct.pack('>H', len(loop)) + bytes([1, 0])
    inner_payload = ch + so_pv + b'\x00\x00\x00\x00' + loop
    assert len(inner_payload) < 0x80
    # outer secured message v2: no header fields, unsecured payload, no trailer
    sec = bytes([0x02, 0x00, 0x00, len(inner_payload)]) + inner_payload + b'\x00'
    outer = bytes([0x02, 0x00, 0x50, 0x01]) + sec
    return [capgen.eth(outer, 0x8947)]


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    capgen.write_pcap(os.path.join(outdir, 'geonw_stale_sec_tvb.pcap'), build())
