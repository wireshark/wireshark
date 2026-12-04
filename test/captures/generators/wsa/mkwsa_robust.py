#!/usr/bin/env python3
# Generates test/captures/wsa_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "WSA: Add a data source only for
unaligned extension values" (packet-wsa.c).

One WSA (IEEE 1609.3 Service Advertisement) in an Exported PDU record
naming the "wsa" dissector: version 3, header extensions present, and 40
header extensions of the unknown id 200 with a one octet value. Every
extension value is octet aligned, so none of them gets a copy or a
"WSA extension value" data source (each one used to).

Usage: mkwsa_robust.py <output directory>
Writes wsa-robust.pcap. The frame is built with struct; nothing comes
from a real network.
"""
import os
import struct
import sys


def tlv(tag, val):
    return struct.pack('>HH', tag, len(val)) + val


def wsa(n):
    p = bytes([0x38, 0x00])                 # version 3, header extensions present, id 0, count 0
    p += bytes([n])                         # UPER length determinant: the extension count
    p += bytes([200, 1, 0x55]) * n          # unknown extension id 200, length 1, one octet
    return p


def main(out):
    pdu = tlv(12, b'wsa') + tlv(0, b'') + wsa(40)
    with open(os.path.join(out, 'wsa-robust.pcap'), 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 252))
        f.write(struct.pack('<IIII', 1700000000, 0, len(pdu), len(pdu)) + pdu)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
