#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generates test/captures/lbmpdm_array_and_offsets.pcap.gz
# Usage: lbmpdm_array_and_offsets.py [outdir]
#
# LBMPDM messages over TCP port 14371 (heuristic):
#  frame 1  definition with a variable length timestamp array of 1000
#           elements whose second element length (0xFFFFFFF4) wraps the
#           offset backwards
#  frame 2  definition with a 16-bit field 0, an offset table with ids 0,
#           65534 and 65535 and 20 two byte data segments (the dissector once
#           walked all 65536 slots of the table for each data segment)
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'
PDM_TYPE_UINT16 = 3
PDM_TYPE_TIMESTAMP_ARR = 31


def seg(next_hdr, data):
    return struct.pack('>BBHI', next_hdr, 0, 0, len(data)) + data


def message(body):
    return struct.pack('>4sBBBBII', bytes([0xA7, 0x1C, 0xCA, 0xFE]), 0x10, 2, 1, 0, 1, 16 + len(body)) + body


# Frame 1: array element lengths 4 (advance +8) and 0xFFFFFFF4 (wraps to -8).
fields = struct.pack('>IIIIBBiiH', 0, 8, 0, 1000, 0, 0, 0, 0, PDM_TYPE_TIMESTAMP_ARR)
defn = struct.pack('>iiBBBBII', 1, 1, 1, 1, 1, 0, 0, len(fields)) + fields
ofst = struct.pack('>II', 0, 0)
data = struct.pack('>IIIi', 0, 4, 0, -12) + b'\0' * 8
msg1 = message(seg(1, defn) + seg(0, ofst) + seg(0xFF, data))

# Frame 2: offset table with the largest id 65535, then 20 data segments.
NSEGS = 20
fields = struct.pack('>IIIIBBiiH', 0, 1, 0, 0, 0, 1, 0, 0, PDM_TYPE_UINT16)
defn = struct.pack('>iiBBBBII', 1, 1, 1, 1, 1, 0, 0, len(fields)) + fields
ofst = b''.join(struct.pack('>II', i, o) for i, o in ((0, 0), (65534, 0), (65535, 0)))
body = seg(1, defn) + seg(0, ofst)
for k in range(NSEGS):
    body += seg(0 if k < NSEGS - 1 else 0xFF, struct.pack('>H', k + 1))
msg2 = message(body)

frames = []
seq = 1000
for m, sport in ((msg1, 51000), (msg2, 51002)):
    frames.append(capgen.eth(
        capgen.ipv4(capgen.tcp(m, sport, 14371, seq=seq, ack=1, src=capgen.IP4_A, dst=capgen.IP4_B),
                    6, capgen.IP4_A, capgen.IP4_B), 0x0800, dst=capgen.MAC_B, src=capgen.MAC_A))
capgen.write_pcap(os.path.join(out, 'lbmpdm_array_and_offsets.pcap'), frames)
