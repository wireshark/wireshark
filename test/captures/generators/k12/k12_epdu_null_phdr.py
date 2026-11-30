#!/usr/bin/env python3
# Generates test/captures/k12_epdu_null_phdr.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exported PDUs that hand data to the K12 dissector (synthetic).

Usage: k12_epdu_null_phdr.py <outdir>

Frame 1 names the dissector "k12"; frame 2 uses the dissector table
"wtap_encap" with the value 80 (WTAP_ENCAP_K12).  Exported PDUs carry no
K12 pseudo-header, so the K12 dissector must not use its input name.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap  # noqa: E402

payload = b'\0' * 16
write_pcap(os.path.join(sys.argv[1] if len(sys.argv) > 1 else '.', 'k12_epdu_null_phdr.pcap'), [
    exported_pdu(payload, proto='k12'),
    exported_pdu(payload, table='wtap_encap', table_value=80),
], linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
