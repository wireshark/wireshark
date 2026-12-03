#!/usr/bin/env python3
# UBX Galileo I/NAV OSNMA DSM two pass capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""UBX Galileo I/NAV: OSNMA DSM-KROOT re-assembly on later passes.

Six OSNMA subframes (15 UBX-RXM-SFRBX Galileo pages each, one SVID) carry the HKROOT
messages with the blocks 0..5 of the DSM-KROOT of DSM ID 1 (NB_DK code 0, 6 blocks).
The DSM is complete only at the last page (frame 90). The blocks are stored while the
first pass runs, and a later pass used to count the blocks stored by later frames,
showing "DSM-KROOT (re-assembled)" in every frame that completes an HKROOT message
(15, 30, ... 90). One pass and two passes must show it in frame 90 only.

Exported PDU (linktype 252) for the dissector "ubx".

Usage: mkubx_galileo_dsm.py [<output directory>]

Writes ubx_galileo_dsm_2pass.pcap. Every packet is built here; nothing comes from a
real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap


def ubx(cls_id, payload):
    body = struct.pack('>H', cls_id) + struct.pack('<H', len(payload)) + payload
    a = b = 0
    for x in body:
        a = (a + x) & 0xff
        b = (b + a) & 0xff
    return b'\xb5\x62' + body + bytes([a, b])


def gal_page(inav_type, hkroot, mack):
    page = bytearray(32)
    page[0] = inav_type & 0x3f              # even page, nominal
    page[16] = 0x80                         # odd page, nominal
    w = (hkroot << 54) | ((mack & 0xffffffff) << 22)
    page[18:26] = w.to_bytes(8, 'big')
    return bytes(page)


def sfrbx(svid, page):
    hdr = bytes([2, svid, 1, 0, len(page) // 4, 0, 2, 0])  # gnssId 2 = Galileo, version 2
    words = b''.join(struct.pack('<I', struct.unpack('>I', page[i:i + 4])[0])
                     for i in range(0, len(page), 4))
    return ubx(0x0213, hdr + words)


def main(out):
    frames = []
    dsm_id = 1
    for blk_id in range(6):
        blk = bytes([0x01] + [0x10 + blk_id] * 12)         # block 0: NB_DK code 0 (6 blocks)
        hk = bytes([0x40, (dsm_id << 4) | blk_id]) + blk    # NMA header, DSM header, 13 byte block
        assert len(hk) == 15
        for part in range(15):
            itype = 2 if part == 0 else 4
            frames.append(exported_pdu(sfrbx(5, gal_page(itype, hk[part], 0x11111111 + part)),
                                       proto='ubx'))
    write_pcap(os.path.join(out, 'ubx_galileo_dsm_2pass.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
