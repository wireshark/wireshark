#!/usr/bin/env python3
# Generates test/captures/saprfc_budget.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SAP RFC: the budget of decompressed bytes per frame.

Usage: mksaprfc_budget.py <outdir>   (writes saprfc-budget.pcap)

Frame 1 (after the handshake) has one APPC message with one LZC compressed
table, frame 2 has three tables in one message (each reports about 640 bytes).
With -o saprfc.max_uncompressed_size:1500 the first two tables of frame 2 are
decompressed and the third is not (the tables of one frame share the budget).
Everything is synthetic.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from mksaprfc import appc, ritem, table_items
from sapcov_lib import Cap, Flow


def build(out):
    c = Cap()
    f = Flow(c, '192.0.2.1', '192.0.2.2', 54100, 3300)
    f.syn()
    end = ritem(0xff, 0xff, b'')
    f.send(appc(0x07, payload=table_items('TABLE_ONE', 20, chunks=1) + end))
    f.send(appc(0x07, payload=table_items('TABLE_A', 20, chunks=1) + table_items('TABLE_B', 20, chunks=1) +
                table_items('TABLE_C', 20, chunks=1) + end))
    f.send(appc(0x07, payload=table_items('TABLE_TWO', 20, chunks=1) + end))
    c.write(os.path.join(out, 'saprfc-budget.pcap'))


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
