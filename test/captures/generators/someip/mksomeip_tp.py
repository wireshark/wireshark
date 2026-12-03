#!/usr/bin/env python3
# Generates test/captures/someip_tp_keys.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SOME/IP-TP: messages that differ only in the message type or the interface version.

Usage: mksomeip_tp.py <outdir>   (writes someip-tp-keys.pcap)

Exported PDU records naming the "someip" dissector (no addresses or ports).
Three TP messages have the same service, method, client and session ID and
differ only in the message type (0x20 and 0x21) or the interface version (1
and 2).  Their segments are interleaved: first segments of all three, then
the last segments.  Each message must be reassembled on its own (24 bytes
of its own fill byte).  Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


def someip(mtype, iver, tp_header, payload):
    body = struct.pack('>I', tp_header) + payload
    return struct.pack('>HHIHHBBBB', 0x1234, 1, 8 + len(body), 1, 1, 1, iver, mtype, 0) + body


def build(out):
    msgs = [(0x20, 1, b'\xaa'), (0x21, 1, b'\xbb'), (0x20, 2, b'\xcc')]
    pdus = []
    for mtype, iver, fill in msgs:
        pdus.append(someip(mtype, iver, 0x00000001, fill * 16))        # offset 0, more segments
    for mtype, iver, fill in msgs:
        pdus.append(someip(mtype, iver, 0x00000010, fill * 8))         # offset 16, last segment
    frames = [cg.exported_pdu(p, proto='someip') for p in pdus]
    cg.write_pcap(os.path.join(out, 'someip-tp-keys.pcap'), frames, linktype=cg.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
