#!/usr/bin/env python3
# Generates test/captures/erldp_depth.pcap.gz
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# ErlDP: the nesting of external term format terms was bounded only by the
# dissection depth assertion, and the depth leaked when a PDU threw.
# Frame 1: 6 PDUs, each 90 nested tuples and then truncated (the depth leaked
#          from one PDU to the next).
# Frame 2: one PDU with 150 nested tuples (past ERLDP_MAX_NESTING, 100): the
#          erldp.too_deep expert info.
# Both frames are Exported PDU naming the "erldp" dissector.
# Usage: mkerldp_depth.py <outdir>
# Everything is built with struct; nothing comes from a real network.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def pdu(depth, close):
    # 'p' pass-through, 0x83 version magic, then nested {X} tuples
    term = b'h\x01' * depth + (b'j' if close else b'')    # 'j' = NIL_EXT
    body = b'p\x83' + term
    return struct.pack('>I', len(body)) + body


def build():
    return [capgen.exported_pdu(pdu(90, False) * 6, proto='erldp'),
            capgen.exported_pdu(pdu(150, True), proto='erldp')]


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    capgen.write_pcap(os.path.join(outdir, 'erldp_depth.pcap'), build(),
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
