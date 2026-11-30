#!/usr/bin/env python3
# Generates test/captures/iuup_find_scan.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IuUP: find_iuup() tried the IuUP heuristic at every offset of the data.
All-zero data passes the header CRC6 at every offset and ends in a CRC10
over the rest of the buffer that fails, so a long buffer made the scan
quadratic ("IuUP: Bound the find_iuup resync scan"). The scan now stops
after 64 offsets. Every packet is an Exported PDU naming "find_iuup"; the
packets are built here, nothing comes from a real network.

Frame 1: 2000 zero bytes and a final 0x01 (no IuUP anywhere).
Frame 2: an IuUP rate control PDU at offset 10 (found).
Frame 3: the same PDU at offset 63, the last one tried (found).
Frame 4: the same PDU at offset 64 (not found any more).

Usage: mkiuup_find_scan.py <outdir>
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(HERE, '..', 'shared'))
sys.path.insert(1, HERE)

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap
from mkiuup import ctl_heur, ratectl_body

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    pdu = ctl_heur(0, 1, 0, ratectl_body([1, 1]), crc=True)
    frames = [b'\0' * 2000 + b'\x01']
    for offset in (10, 63, 64):
        frames.append(b'\xff' * offset + pdu)
    write_pcap(os.path.join(out, 'iuup-find-scan.pcap'),
               [exported_pdu(f, proto='find_iuup') for f in frames],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
