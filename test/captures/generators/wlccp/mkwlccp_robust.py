#!/usr/bin/env python3
# Generates test/captures/wlccp_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "WLCCP: Reject TLVs shorter than
their header" (packet-wlccp.c).

Version 0xC1 RRM messages on UDP port 2887 (the TLV flag is always set
for this SAP) whose TLV list has TLVs with a length below the 4 octet
TLV header:

  1  TLVs of length 0, 1, 2 and 3 between valid IPv4 address TLVs
  2  60 TLVs of length 3 (group 0, type 0) in a row, each followed by
     the next TLV 4 octets later (the length is not 4 + 3)

Usage: mkwlccp_robust.py <output directory>
Writes wlccp-robust.pcap. Every packet is built with struct; nothing
comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from wlccp_common import udp_frame, write_pcap


def ipv4_tlv(addr):
    return struct.pack('>HH', 0x0009, 8) + bytes([192, 0, 2, addr])


def message(tlvs):
    """RRM message: version, SAP, 2 octets, length, then the 19 octet header."""
    body = b'\x01' + b'\x00' * 19 + tlvs
    return bytes([0xc1, 0x02, 0x00, 0x00]) + struct.pack('>H', 6 + len(body)) + body


def main(out):
    bad = b''.join(struct.pack('>HH', 0x0009, n) for n in (0, 1, 2, 3))
    frames = [
        udp_frame(message(ipv4_tlv(1) + bad + ipv4_tlv(2)), 2887, 2887,
                  src='198.51.100.1', dst='198.51.100.2'),
        udp_frame(message(struct.pack('>HH', 0x0000, 3) * 60), 2887, 2887,
                  src='198.51.100.1', dst='198.51.100.2'),
    ]
    write_pcap(os.path.join(out, 'wlccp-robust.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
