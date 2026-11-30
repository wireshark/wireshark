#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generates test/captures/lbttcp_epdu_client_confusion.pcap.gz
# Usage: lbttcp_epdu_client_confusion.py [outdir]
#
# Two Exported PDUs without addresses. The first (LBMR TIR) creates an LBT-TCP
# transport on source port 14371 with no source address; the second (LBT-TCP,
# source port 14371, destination port 0) has the same conversation key as that
# transport, which the dissector once took for a client conversation.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'

# LBMR: TIR for topic "t" on a TCP transport (port 14371).
tir = b't\0' + struct.pack('!BBHI', 0x00, 6, 5, 7) + struct.pack('!IH', 0x0a000001, 14371)
lbmr = struct.pack('!BBH', 0x00, 0, 1) + tir
p1 = capgen.exported_pdu(lbmr, proto='lbmr')

# LBMC header with a DATA message; TCP port tags: type 2, src 14371, dst 0.
lbmc = struct.pack('!BBH', 0x00, 0x00, 16) + struct.pack('!IIHH', 0, 1, 0, 0)
ports = (capgen.exp_pdu_tag(24, struct.pack('>I', 2)) +
         capgen.exp_pdu_tag(25, struct.pack('>I', 14371)) +
         capgen.exp_pdu_tag(26, struct.pack('>I', 0)))
p2 = capgen.exported_pdu(lbmc, proto='lbttcp', extra=ports)

capgen.write_pcap(os.path.join(out, 'lbttcp_epdu_client_confusion.pcap'), [p1, p2], linktype=252)
