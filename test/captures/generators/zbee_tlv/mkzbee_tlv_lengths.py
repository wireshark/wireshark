#!/usr/bin/env python3
# Generates test/captures/zbee_tlv_lengths.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic capture of ZigBee TLVs whose length is short, long or odd.

usage: mkzbee_tlv_lengths.py [outdir]

Writes zbee_tlv_lengths.pcapng.gz (gzip of the pcapng, no timestamp in the
gzip header).  Exported PDU frames naming the "zbee_tlv" dissector carry
global TLVs, IEEE 802.15.4 frames carry NWK, APS and ZDP commands with
local TLVs.  Every frame with a TLV that is too short is followed by a TLV
that must still be decoded.  Nothing is captured and there is no key or
other secret in it.
"""
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from zbeelib import (
    LT_EXPORTED_PDU,
    LT_IEEE802_15_4_NOFCS,
    Pcapng,
    aps_cmd,
    nwk,
    tlv,
    wpan_data,
    zdp,
)

EX, WP = LT_EXPORTED_PDU, LT_IEEE802_15_4_NOFCS
EXPDU = struct.pack('>HH', 12, 8) + b'zbee_tlv' + struct.pack('>HH', 0, 0)
NEXT_PAN = tlv(67, b'\x62\x1a')                          # global Next PAN ID TLV
NEXT_CHAN = tlv(68, struct.pack('<I', 1 << 15))          # global Next Channel Change TLV


def build():
    p = Pcapng()

    def e(payload):
        p.add(EX, EXPDU + payload)

    seq = [0]

    def w(payload):
        seq[0] += 1
        p.add(WP, wpan_data(payload, seq=seq[0]))

    # 1: ten Manufacturer Specific TLVs with length byte 0 (a value of one
    # octet, no room for the manufacturer id), then a Next PAN ID TLV
    e(tlv(64, b'\x34') * 10 + NEXT_PAN)
    # 2: an unknown TLV of 256 octets (length byte 255), then a Next PAN ID
    e(tlv(100, b'\x43' * 256) + NEXT_PAN)
    # 3, 4: Joiner (72) and Beacon Appendix (73) encapsulation of one TLV,
    # followed by a sibling TLV at the top level
    e(tlv(72, NEXT_PAN) + NEXT_CHAN)
    e(tlv(73, NEXT_PAN) + NEXT_CHAN)
    # 5: ZDP Start Key Negotiation request, public point TLV of 3 octets
    # (the EUI64 does not fit), then a Next PAN ID TLV
    w(nwk(zdp(0x0040, tlv(0, b'\x01\x02\x03') + NEXT_PAN, counter=1, seq=1), seq=1))
    # 6: APS Relay Message Downstream, relay TLV of 4 octets (the joiner
    # IEEE address does not fit)
    w(nwk(aps_cmd(0x11, tlv(0, b'\x01\x02\x03\x04'), counter=2), seq=2))
    # 7-9: NWK Route Request with an extended route information TLV of 2
    # octets and a concentrator information TLV of 1 octet, each followed
    # by a TLV that decodes
    rreq = bytes([0x01, 0x00, 0x07, 0x34, 0x12, 0x05])
    w(nwk(rreq + tlv(0, b'\x10\x00') + tlv(1, b'\x0a\x08'), cmd=True, seq=3))
    w(nwk(rreq + tlv(1, b'\x0a') + tlv(0, b'\x10\x00\x05'), cmd=True, seq=4))
    # a concentrator information TLV longer than its decoder reads: the
    # surplus is a value and the next TLV is still found
    w(nwk(rreq + tlv(1, b'\x0a\x08\x77\x77') + tlv(0, b'\x10\x00\x05'), cmd=True, seq=5))
    # 10: NWK Route Reply with an extended route information TLV of 1 octet
    rrep = bytes([0x02, 0x00, 0x07, 0x34, 0x12, 0x01, 0x00, 0x03])
    w(nwk(rrep + tlv(0, b'\x20') + tlv(0, b'\x20\x00'), cmd=True, seq=6))
    # 11: NWK Status with an extended route information TLV of 1 octet
    w(nwk(bytes([0x03, 0x01, 0x34, 0x12]) + tlv(0, b'\x30') + tlv(0, b'\x30\x00'), cmd=True, seq=7))
    return p


def main(outdir):
    p = build()
    tmp = os.path.join(outdir, 'zbee_tlv_lengths.pcapng')
    p.write(tmp)
    with open(tmp, 'rb') as i, gzip.GzipFile(os.path.join(outdir, 'zbee_tlv_lengths.pcapng.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(tmp)
    print(f'zbee_tlv_lengths: {len(p)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
