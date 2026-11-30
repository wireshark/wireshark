#!/usr/bin/env python3
# Generates test/captures/isis_null_data.pcap.gz and
# test/captures/isis_subtlv_fanout.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# isis_null_data: Exported PDUs that hand an IS-IS PDU to the dissector
# table isis.type with values 15..27 (the wrappers that are called without
# the isis_data_t state, so with data == NULL).
# isis_subtlv_fanout: an LSP whose Extended IS Reachability TLV has
# sub-TLV 16 (Application-Specific Link Attributes) blocks that each claim
# more bytes than their parent has left.
# Every packet is built here; nothing is captured traffic.
#
# Usage: mkisis_robust.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'

# 8 byte common header (discriminator, header length 27, version, ...)
# then zeros
pdu = bytes([0x83, 27, 1, 0, 20, 1, 0, 0]) + bytes(40)
frames = [capgen.exported_pdu(pdu, table='isis.type', table_value=v)
          for v in (15, 16, 17, 18, 20, 24, 25, 26, 27)]
capgen.write_pcap(os.path.join(out, 'isis_null_data.pcap'), frames, linktype=252)

# F = [16][255][0][0] claims 253 bytes of nested sub-TLVs, S = [16][10][0][0]
# is short, so the parent visits a second child after S.
blocks = 10
pattern = bytes([16, 255, 0, 0, 16, 10, 0, 0]) * blocks + bytes(300)
subclvs_len = 4
clv = (bytes([22, 11 + subclvs_len]) + bytes([0x02, 0, 0, 0, 0, 1, 0]) +
       b'\x00\x00\x0a' + bytes([subclvs_len]))
hdr_len = 27
isis = bytes([0x83, hdr_len, 1, 0, 20, 1, 0, 0])
isis += struct.pack('>HH', hdr_len + len(clv) + subclvs_len, 0)  # PDU length, lifetime 0
isis += bytes([0x02, 0, 0, 0, 0, 1, 0, 0])                       # LSP ID
isis += struct.pack('>IH', 1, 0) + b'\x03'                       # sequence, checksum, type block
isis += clv + pattern
frame = capgen.eth(isis, 0x22F4, dst=bytes.fromhex('0180c2000015'))
capgen.write_pcap(os.path.join(out, 'isis_subtlv_fanout.pcap'), [frame])
