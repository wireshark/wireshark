#!/usr/bin/env python3
# Generates test/captures/osc_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the OSC bundle nesting capture.

Usage: mkosc_nesting.py <outdir>

Writes osc_nesting.pcap (Exported PDU frames naming osc.tcp). Frame 1 holds
two TCP PDUs whose bundles nest 40 deep and end in a size field with no
element behind it, which throws, and a valid message PDU; frame 2 is a
valid message. The nesting limit is 32 (osc.bundle.nesting).
Synthetic: nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

NEST = 40


def bundle(inner):
    return b'#bundle\x00' + struct.pack('>II', 0, 1) + inner


def deep_pdu():
    # The innermost bundle has an element size field and no element.
    b = bundle(struct.pack('>i', 4))
    for _ in range(NEST - 1):
        b = bundle(struct.pack('>i', len(b) + 64) + b)
    return struct.pack('>I', len(b)) + b


def message_pdu(value):
    msg = b'/ping\x00\x00\x00' + b',i\x00\x00' + struct.pack('>i', value)
    return struct.pack('>I', len(msg)) + msg


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
payloads = [deep_pdu() + deep_pdu() + message_pdu(7), message_pdu(8)]
frames = [capgen.exported_pdu(p, proto='osc.tcp') for p in payloads]
capgen.write_pcap(os.path.join(outdir, 'osc_nesting.pcap'), frames, linktype=252)
