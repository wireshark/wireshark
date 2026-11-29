#!/usr/bin/env python3
# Generates test/captures/dect_nr_exppdu_null_ctx.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the DECT NR+ Exported PDU capture.

Usage: mkdect_nr_exppdu.py <outdir>

The dect_nr.mac_hdr (0-3) and dect_nr.msg_ie (16) table entries are
reachable from Exported PDU with data == NULL (no dect_nr_context_t).
The capture has one record per entry and nothing comes from a real network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))
from capgen import (LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap)  # noqa: E402

PAYLOAD = bytes(range(1, 33))
CASES = [('dect_nr.msg_ie', 0), ('dect_nr.mac_hdr', 0), ('dect_nr.mac_hdr', 1),
         ('dect_nr.mac_hdr', 2), ('dect_nr.mac_hdr', 3), ('dect_nr.msg_ie', 16)]

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [exported_pdu(PAYLOAD, table=t, table_value=v) for t, v in CASES]
    write_pcap(os.path.join(out, 'dect_nr_exppdu_null_ctx.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
