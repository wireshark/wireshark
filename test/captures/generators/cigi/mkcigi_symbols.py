#!/usr/bin/env python3
# CIGI 3.3 Symbol Circle and Line Definition packets of any length
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""The CIGI 3.3 Symbol Circle Definition and Symbol Line Definition
dissectors are registered in the "cigi3.packet_id" dissector table. They
asserted that the number of circles (24 octets each, at most 9 registered
fields) and of vertices (8 octets each, at most 29) computed from the
length of the tvb fit the field arrays, which holds for a CIGI datagram
(the packet size is one octet) but not for an Exported PDU record that
names the table.

Usage: mkcigi_symbols.py [<output directory>]

Writes cigi-symbols.pcapng with an Exported PDU record per frame:
  1  "cigi" dissector: a CIGI 3.3 IG Control (sets the minor version)
  2  table cigi3.packet_id 31 (circles): 9 circles
  3  table cigi3.packet_id 31: 10 circles
  4  table cigi3.packet_id 31: 200 circles
  5  table cigi3.packet_id 32 (lines): 29 vertices
  6  table cigi3.packet_id 32: 30 vertices
  7  table cigi3.packet_id 32: 1000 vertices
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import Pcapng  # noqa: E402

LT_EXP_PDU = 252     # Wireshark Exported PDU

# CIGI 3.3 IG Control, 24 octets: packet id 1, size 24, version 3, minor
# version 3 in the high nibble of octet 4, byte swap magic 0x8000 at 6
IG_CONTROL = bytes([1, 24, 3, 0, 0x30, 0]) + struct.pack('>H', 0x8000) + bytes(16)


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def by_name(name, payload):
    return tag(12, name.encode()) + tag(0, b'') + payload


def by_table(table, value, payload):
    return (tag(14, table.encode()) + tag(32, struct.pack('>I', value)) +
            tag(0, b'') + payload)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    exp = w.interface(LT_EXP_PDU)
    frames = [by_name('cigi', IG_CONTROL)]
    # 14 octets of header (id, size, symbol id, ...) and 24 per circle
    for n in (9, 10, 200):
        frames.append(by_table('cigi3.packet_id', 31, bytes(14) + bytes(24 * n)))
    # 8 octets of header and 8 per vertex
    for n in (29, 30, 1000):
        frames.append(by_table('cigi3.packet_id', 32, bytes(14) + bytes(8 * n)))
    for i, f in enumerate(frames):
        w.packet(exp, f, ts=(1700000000 + i, 0))
    w.write(os.path.join(out, 'cigi-symbols.pcapng'))


if __name__ == '__main__':
    main()
