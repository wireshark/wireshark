#!/usr/bin/env python3
# Generates test/captures/sapdiag_budget.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SAP Diag: the budget of decompressed bytes per frame.

Usage: mksapdiag_budget.py <outdir>   (writes sapdiag-budget.pcap)

Frame 1 holds one LZC compressed Diag message, frames 2 holds three of them in
one TCP segment (each reports 601 bytes), frame 3 one again.  With
-o sapdiag.max_uncompressed_size:1300 the first two messages of frame 2 are
decompressed and the third is not (the items of one frame share the budget).
Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from sapcov_lib import Cap, Flow, lzc_compress, ni


def message(n_items, user):
    body = b''.join(bytes([0x10, 4, 0x1c]) + struct.pack('!H', len(user)) + user for _ in range(n_items))
    comp = lzc_compress(body + bytes([0x0c]))
    return ni(bytes([0, 0x28, 0, 0, 1, 0, 0, 1]) + comp)


def build(out):
    c = Cap()
    f = Flow(c, '192.0.2.1', '192.0.2.2', 53100, 3200)
    f.syn()
    f.send(message(60, b'USERA'))
    f.send(message(60, b'USERB') * 3)
    f.send(message(60, b'USERC'))
    c.write(os.path.join(out, 'sapdiag-budget.pcap'))


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
