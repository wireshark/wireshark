#!/usr/bin/env python3
# Generates test/captures/f1ap_exppdu_stats_null.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the F1AP Exported PDU capture.

Usage: mkf1ap_exppdu.py <outdir>

The f1ap.proc.imsg, sout and uout tables are reached through Exported PDU
without dissect_f1ap() having run, so the per-packet private data has no
stats tap. One record per table, procedure code 1, with an empty
ProtocolIE-Container. Nothing comes from a real network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))
from capgen import (LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap)  # noqa: E402

BODY = b'\x00\x00\x00'
TABLES = ['f1ap.proc.imsg', 'f1ap.proc.sout', 'f1ap.proc.uout']

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [exported_pdu(BODY, table=t, table_value=1) for t in TABLES]
    write_pcap(os.path.join(out, 'f1ap_exppdu_stats_null.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
