#!/usr/bin/env python3
# Generates test/captures/mcpe_batch_wrap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the MCPE dissector with Batch messages whose record
length does not fit the inflated data. Exported PDU frames (dissector name
"mcpe"):
  1: record length 0xFFFFFFFC (the offset arithmetic used to wrap)
  2: the same, with a nested Batch as the record data
  3: record length one more than the data that follows
  4: a Batch whose one record fits the data (no record length expert)

Usage: mkmcpe_batch_wrap.py <output directory>   (writes mcpe_batch_wrap.pcap)"""
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap  # noqa: E402


def batch(body):
    comp = zlib.compress(body, 9)
    # 0xFE wrapper, 0x06 Batch, big endian length, zlib body
    return b'\xfe\x06' + struct.pack('>I', len(comp)) + comp


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    inner = batch(struct.pack('>I', 8) + b'\x00' * 8)
    inner_rec = inner[1:]   # record: Batch id 0x06 + length + zlib body
    bodies = [
        struct.pack('>I', 0xFFFFFFFC) + b'\x00' * 8,
        struct.pack('>I', 0xFFFFFFFC) + inner_rec,
        struct.pack('>I', 9) + b'\x00' * 8,
        struct.pack('>I', 8) + b'\x00' * 8,
    ]
    frames = [exported_pdu(batch(b), proto='mcpe') for b in bodies]
    write_pcap(os.path.join(out, 'mcpe_batch_wrap.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main()
