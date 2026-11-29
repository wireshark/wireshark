#!/usr/bin/env python3
# Generates test/captures/dhcp_null_data.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# DHCP: Exported PDU records that name the dhcp.option dissector table and
# an option number call the option dissector with data == NULL.  Options
# 1, 52 and 90 used to dereference it.  Every packet is built here; nothing
# comes from a real network.
#
# Usage: mkdhcp_null_data.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap

CASES = [
    (1, bytes([255, 255, 255, 0])),                  # subnet mask
    (52, bytes([3])),                                # option overload
    # authentication: protocol 1 (delayed), algorithm 1, RDM 0, replay
    # detection (8), secret id (4) and HMAC (16)
    (90, bytes([1, 1, 0]) + b'\0' * 8 + b'\0' * 4 + b'\x11' * 16),
]

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'dhcp-null-data.pcap'),
               [exported_pdu(pl, table='dhcp.option', table_value=v) for v, pl in CASES],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
