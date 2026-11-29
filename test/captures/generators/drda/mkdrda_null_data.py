#!/usr/bin/env python3
# Generates test/captures/drda_null_data.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# DRDA: Exported PDU records that name the drda.opcode dissector table and a
# code point call the code point dissector with data == NULL, where it
# expects the per-PDU info.  TYPDEFNAM, CCSIDSBC, SQLSTT and SQLCARD used to
# dereference it.  Every packet is built here; nothing comes from a real
# network.
#
# Usage: mkdrda_null_data.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap

CASES = [
    (0x002F, b'QTDSQL370'),                       # TYPDEFNAM
    (0x119C, b'\x04\xb8'),                        # CCSIDSBC
    (0x2414, b'\x00\x00\x00\x04' + b'ABCD'),      # SQLSTT
    (0x2408, b'\xff'),                             # SQLCARD
]

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'drda-null-data.pcap'),
               [exported_pdu(pl, table='drda.opcode', table_value=v) for v, pl in CASES],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
