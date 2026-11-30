#!/usr/bin/env python3
# Generates test/captures/ip_option_qs_null_data.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# IP: an Exported PDU record that names the ip.option dissector table and
# option 25 (Quick-Start) calls the option dissector with data == NULL.  The
# Rate Request used to dereference it as an IPv4 header.  Every packet is
# built here; nothing comes from a real network.
#
# Usage: mkip_option_qs_null_data.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap

# Quick-Start, length 8, function 0 (Rate Request), rate 0x05, TTL 0x40, nonce
OPT = bytes([25, 8, 0x05, 0x40]) + b'\0' * 4

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'ip-option-qs-null-data.pcap'),
               [exported_pdu(OPT, table='ip.option', table_value=25)],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
