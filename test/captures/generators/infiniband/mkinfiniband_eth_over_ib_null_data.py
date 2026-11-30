#!/usr/bin/env python3
# Generates test/captures/infiniband_eth_over_ib_null_data.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# InfiniBand: an Exported PDU record that names the eth_over_ib heuristic
# dissector calls it with data == NULL.  After the EtherType lookup
# dissect_eth_over_ib() used to dereference the payload tree of that data.
# Every packet is built here; nothing comes from a real network.
#
# Usage: mkinfiniband_eth_over_ib_null_data.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, ipv4, write_pcap

# EtherType IPv4, reserved 0, then an IPv4 packet with a zero UDP header
PDU = bytes.fromhex('0800') + b'\0\0' + ipv4(bytes(24), 17)

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'infiniband-eth-over-ib-null-data.pcap'),
               [exported_pdu(PDU, heur='eth_over_ib')],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
