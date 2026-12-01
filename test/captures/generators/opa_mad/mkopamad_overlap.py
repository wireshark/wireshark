#!/usr/bin/env python3
# Generates test/captures/opa_mad_sa_overlap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the confinement of OPA MAD SA records.

Two Omni-Path FE PDUs (TCP port 3245) carry an SA GetTable response for
VLArbitrationTableRecord (0x0036):
  1. AttributeOffset 1 (8-byte records) over 400 bytes of zeros: the
     records overlap, each one used to dissect a whole 260-byte structure
     on the complete payload; now a record only sees its own 8 bytes;
  2. AttributeOffset 33 (264-byte records) with two valid records.

Usage: mkopamad_overlap.py <output directory>
Writes opa-mad-sa-overlap.pcap.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def fe_pdu(attr_offset, records):
    mad = struct.pack('>BBBBHH', 0x80, 0x03, 0x80, 0x92, 0, 0)       # SA, GetTableResp
    mad += struct.pack('>QHHI', 1, 0x0036, 0, 0)                      # TID, AttributeID
    mad += struct.pack('>BBBBII', 1, 0, 0, 0, 0, 0)                   # RMPP header
    mad += struct.pack('>QHHQ', 0, attr_offset, 0, 0)                 # SA header
    mad += records
    return struct.pack('>IIII', 0x5afe, 24 + len(mad), 1, len(mad)) + bytes(8) + mad


def record(vl_weight):
    # VLArbitrationTableRecord: LID, OutputPort, BlockNum, then 4-byte entries
    rec = struct.pack('>HBBI', 1, 1, 0, 0) + bytes([vl_weight, 0x0a]) * 128
    return rec[:264].ljust(264, b'\0')


flow = TcpFlow(sport=40002, dport=3245)
frames = flow.handshake()
frames.append(flow.send(fe_pdu(1, bytes(400))))
frames.append(flow.send(fe_pdu(33, record(1) + record(2))))
write_pcap(os.path.join(out, 'opa-mad-sa-overlap.pcap'), frames)
