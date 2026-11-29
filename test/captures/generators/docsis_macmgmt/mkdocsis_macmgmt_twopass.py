#!/usr/bin/env python3
# Generates test/captures/docsis_macmgmt_twopass.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Build a synthetic DOCSIS capture (LINKTYPE_DOCSIS = 143) with a DBC-REQ
# and a REG-RSP-MP message, each sent in two fragments. The "Reassembled
# TLV" item must be in the frame that completes the message and in no
# other frame, in one and two passes.
#
# Every packet is built with struct; nothing comes from a real network.
#
# Usage: mkdocsis_macmgmt_twopass.py <outdir>
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

CM = bytes.fromhex("020000000002")
CMTS = bytes.fromhex("020000000001")


def mgmt(mtype, payload):
    """MAC management frame: FC, MAC_PARM, LEN, HCS, then the management
    header (DA, SA, MSG LEN, DSAP, SSAP, control, version, type, rsvd)."""
    mh = CM + CMTS + struct.pack('>HBBBBBB', len(payload) + 6, 0, 0, 3, 1, mtype, 0)
    body = mh + payload
    hdr = struct.pack('>BBH', 0xC2, 0, len(body))
    return hdr + struct.pack('<H', capgen_crc16(hdr)) + body


def capgen_crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    tlv = bytes([1, 4, 0, 0, 0, 1, 3, 1, 1])        # two small TLVs
    frames = [
        # DBC-REQ (36): transaction id, number of fragments, fragment sequence
        mgmt(36, struct.pack('>HBB', 0x1234, 2, 1) + tlv[:4]),
        mgmt(36, struct.pack('>HBB', 0x1234, 2, 2) + tlv[4:]),
        # REG-RSP-MP (45): transaction id, response, number of fragments, sequence
        mgmt(45, struct.pack('>HBBB', 0x0005, 0, 2, 1) + tlv[:4]),
        mgmt(45, struct.pack('>HBBB', 0x0005, 0, 2, 2) + tlv[4:]),
    ]
    capgen.write_pcap(os.path.join(out, 'docsis_macmgmt_twopass.pcap'), frames,
                      linktype=143)


if __name__ == '__main__':
    main()
