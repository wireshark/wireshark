#!/usr/bin/env python3
# TNEF counted values capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""TNEF: the counted values of a MAPI property (PT_STRING8, PT_BINARY).
Every value has a 32-bit length taken from the packet; a length of
0xFFFFFFFF used to reach proto_tree_add_item() as -1 ("to the end") while
the offset advanced by 3 bytes, so a few KB of 0xFF bytes made one string
item per 3 bytes, each converted to the end of the buffer.

Exported PDU frames for the "tnef" dissector:
  1  valid: PR_SUBJECT with one string, PR_DISPLAY_NAME with one binary value
  2  PR_SUBJECT with the value count 0xFFFFFFFF followed by 0xFF bytes
  3  PR_SUBJECT with one value of length 0xFFFFFFFF
  4  PR_BODY_HTML (PT_BINARY) with two values, the second one too long
  5  named property with a name length of 0xFFFFFFFF

Usage: mktnef_values.py [<output directory>]

Writes tnef_counted_values.pcap. Every packet is built here; nothing comes
from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap

SIG = 0x223E9F78
FF = 2000


def tnef(mapi):
    t = struct.pack('<IH', SIG, 0x0001)
    t += struct.pack('<BII', 2, 0x00069003, len(mapi))      # ATT_MAPI_PROPS
    return t + mapi + struct.pack('<H', 0)


def prop(tag, body):
    p = struct.pack('<I', tag) + body
    return p + b'\0' * (-len(p) % 4)


def counted(values):
    return struct.pack('<I', len(values)) + b''.join(struct.pack('<I', len(v)) + v for v in values)


def mapi(*props):
    return struct.pack('<I', len(props)) + b''.join(props)


def main(out):
    good = mapi(prop(0x0037001E, counted([b'Hello\0'])),
                prop(0x3001001E, counted([b'Name\0'])),
                prop(0x30130102, counted([b'\x01\x02\x03'])))
    bad_count = mapi(prop(0x0037001E, b'\xff' * FF))
    bad_len = mapi(prop(0x0037001E, struct.pack('<II', 1, 0xffffffff) + b'\xff' * FF))
    bad_second = mapi(prop(0x10130102, struct.pack('<I', 2) + struct.pack('<I', 1) + b'A'
                           + struct.pack('<I', 0xffffffff) + b'\xff' * FF))
    guid = bytes(range(16))
    bad_name = mapi(struct.pack('<HH', 0x1e, 0x8000) + guid + struct.pack('<II', 1, 0xffffffff) + b'\xff' * FF)
    frames = [exported_pdu(tnef(m), proto='tnef')
              for m in (good, bad_count, bad_len, bad_second, bad_name)]
    write_pcap(os.path.join(out, 'tnef_counted_values.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
