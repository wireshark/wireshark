#!/usr/bin/env python3
# Generates test/captures/mrp_mvrp_events.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MRP-MVRP (ethertype 0x88f5) ThreePackedEvent octets.

Three events are packed into one octet as a base 6 number, so the octets
216 to 255 are not valid. The dissector flagged them with no warning and
showed a first event above 5 ("MRP-MVRP: Flag ThreePackedEvent bytes above
215"); it reports mrp-mvrp.three_packed_event.invalid now.

Usage: mkmrp_mvrp_events.py [<output directory>]

Writes mrp-mvrp-events.pcap, one MVRP PDU per frame (VID attribute type 1,
value length 2, three values so one octet of events and one vector):
  1  event octet 0x00 (0, 0, 0)
  2  event octet 0xd7 = 215 (5, 5, 5), the largest valid one
  3  event octet 0xd8 = 216, the first invalid one (first event 6)
  4  event octet 0xff = 255 (first event 7)
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

import capgen

DST = bytes.fromhex('0180c2000021')    # Customer VLAN registration address


def mvrp(events):
    """ProtocolVersion 0, one message: AttributeType 1, AttributeLength 2,
    one VectorAttribute with LeaveAll/NumberOfValues 3, FirstValue 100, one
    ThreePackedEvent octet, vector EndMark, message EndMark, PDU EndMark."""
    vec = struct.pack('>HH', 3, 100) + bytes([events]) + b'\x00\x00'
    msg = bytes([1, 2]) + vec
    return bytes([0]) + msg + b'\x00\x00'


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [capgen.eth(mvrp(e), 0x88f5, dst=DST) for e in (0x00, 0xd7, 0xd8, 0xff)]
    capgen.write_pcap(os.path.join(outdir, 'mrp-mvrp-events.pcap'), frames)


main()
