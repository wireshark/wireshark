#!/usr/bin/env python3
# Generates test/captures/obex_setpath_long.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the OBEX SetPath long name capture.

Usage: mkobex_setpath.py <outdir>

Writes obex_setpath_long.pcap (Exported PDU frames naming obex, with the
P2P direction tag): three successful SetPath requests that each enter a
folder with a 600 character name, and the responses. The current path
becomes unknown ("?") once it would exceed 1024 bytes.
Synthetic: nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

N = 3
L = 600
P2P_SENT, P2P_RECV = 0, 1
TAG_P2P_DIRECTION = 35


def epdu(direction, pdu):
    return capgen.exported_pdu(pdu, proto='obex',
                               extra=capgen.exp_pdu_tag(TAG_P2P_DIRECTION, struct.pack('>i', direction)))


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
name = ('d' * L).encode('utf-16-be') + b'\0\0'
hdr = bytes([0x01]) + struct.pack('>H', 3 + len(name)) + name
body = bytes([0x02, 0x00]) + hdr
req = bytes([0x85]) + struct.pack('>H', 3 + len(body)) + body
rsp = bytes([0xa0, 0x00, 0x03])
frames = []
for _ in range(N):
    frames.append(epdu(P2P_SENT, req))
    frames.append(epdu(P2P_RECV, rsp))
capgen.write_pcap(os.path.join(outdir, 'obex_setpath_long.pcap'), frames, linktype=252)
