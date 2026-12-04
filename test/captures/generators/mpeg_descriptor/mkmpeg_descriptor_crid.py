#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for mpeg_descriptor_crid.pcap (committed as
test/captures/mpeg_descriptor_crid.pcap.gz).

Usage: mkmpeg_descriptor_crid.py <outdir>

One Exported PDU frame for the mpeg_sect dissector: a PMT whose program info
loop holds a content identifier descriptor (tag 0x76) with two CRIDs, both
with crid_location 1 (a 2 byte crid_ref instead of the CRID bytes): type 1
ref 0x1234 and type 2 ref 0x5678. The dissector has to skip the reference
so that the second CRID is decoded from its own bytes.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import mpeglib


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    crid = bytes([(1 << 2) | 1, 0x12, 0x34, (2 << 2) | 1, 0x56, 0x78])
    descs = mpeglib.descr(0x76, crid)
    body = (struct.pack('>H', 1) + bytes([0xc1, 0, 0]) + struct.pack('>H', 0xe100)
            + struct.pack('>H', 0xf000 | len(descs)) + descs)
    frame = mpeglib.exp_pdu('mpeg_sect', mpeglib.section(0x02, body))
    mpeglib.write_pcap(os.path.join(outdir, 'mpeg_descriptor_crid.pcap'), [frame],
                       mpeglib.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
