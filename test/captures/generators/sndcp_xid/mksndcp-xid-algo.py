#!/usr/bin/env python3
# Generates test/captures/sndcp_xid_algo.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SNDCP XID parameters, delivered through Exported PDU to "sndcpxid".
Frame 1 is a data compression field with the P bit clear (entity 0, only
the applicable NSAPIs), frame 2 sets the P bit and the algorithm V.44 for
entity 0, frame 3 clears the P bit again. Entity 0 has no algorithm in
frame 1, in one pass and in two passes: the algorithm of frame 2 is not
carried back to frame 1.

usage: mksndcp-xid-algo.py <outdir>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def dcomp(entity):
    return bytes([1, len(entity)]) + entity


# P bit clear, entity 0, length 2: applicable NSAPIs only
no_algo = dcomp(bytes([0x00, 0x02, 0x00, 0x20]))
# P bit set, entity 0, algorithm V.44 (1), length 3, DCOMP byte, NSAPI field
v44 = dcomp(bytes([0x80, 0x01, 0x03, 0x10, 0x00, 0x20]))
out = sys.argv[1] if len(sys.argv) > 1 else '.'
capgen.write_pcap(os.path.join(out, 'sndcp_xid_algo.pcap'),
                  [capgen.exported_pdu(f, proto='sndcpxid') for f in (no_algo, v44, no_algo)],
                  linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
