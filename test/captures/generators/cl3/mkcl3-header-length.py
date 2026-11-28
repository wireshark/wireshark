#!/usr/bin/env python3
# Generates test/captures/cl3_header_length.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the header length check of the
CableLabs Layer-3 Protocol dissector (packet-cl3.c).

The low nibble of the first octet is the header length in 32 bit words.
A length beyond the captured frame used to make the payload length wrap,
and a length of zero was accepted. The capture holds frames with a header
length of 60 octets in a 14 octet frame (version 2 and version 1), with a
zero length, and a good frame. Every frame is built from scratch with
struct; no captured traffic is used.

Usage: mkcl3-header-length.py <output directory>

Writes:
  cl3-header-length.pcap   two frames with a header length beyond the
                           frame, one with length zero, one good frame
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import write_pcap  # noqa: E402

STA = bytes.fromhex('020000000001')
AP = bytes.fromhex('020000000002')


def eth(payload):
    return AP + STA + struct.pack('>H', 0xB4E3) + payload


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        eth(bytes([0x2F, 0x00, 0x00, 0xDC]) + b'\x11' * 10),   # version 2, 60 octets
        eth(bytes([0x1F, 0x00, 0x00, 0xDC]) + b'\x11' * 10),   # version 1, 60 octets
        eth(bytes([0x10, 0x00, 0x00, 0xDC]) + b'\x11' * 10),   # version 1, length 0
        eth(bytes([0x11, 0x00, 0x12, 0x34]) + b'\x11' * 10),   # version 1, good
    ]
    write_pcap(os.path.join(out, 'cl3-header-length.pcap'), frames)


if __name__ == '__main__':
    main()
