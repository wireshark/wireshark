#!/usr/bin/env python3
# Generates test/captures/sna_fid2_twopass.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SNA FID2 BIU segments (first, last), delivered through Exported PDU to the
"sna" dissector. The reassembled BIU is shown in the last segment only, in
one pass and in two passes (the first segment frame used to show it too
on the second pass).

usage: mksna_twopass.py <outdir>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def th(mpf, snf):
    # FID2 transmission header: format 2, MPF, DAF 1, OAF 2, sequence number
    return bytes([0x20 | (mpf << 2), 0x00, 0x01, 0x02]) + snf.to_bytes(2, 'big')


out = sys.argv[1] if len(sys.argv) > 1 else '.'
frames = [
    capgen.exported_pdu(th(2, 7) + bytes([0x0b, 0x80, 0x00]) + b'FIRSTPART', proto='sna'),
    capgen.exported_pdu(th(1, 7) + b'LASTPART', proto='sna'),
]
capgen.write_pcap(os.path.join(out, 'sna_fid2_twopass.pcap'), frames,
                  linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
