#!/usr/bin/env python3
# Generates test/captures/link16_tcpinfo.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Link 16: an Exported PDU names the dissector "link16" and carries a TCP
# info tag (tag 34), so the dissector is called with a struct tcpinfo as its
# data. It must not take that for its own state: the TCP sequence numbers
# must not show up in the Info column.
# Every packet is built here; nothing is captured traffic.
#
# Usage: mklink16.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'
# version 1, seq 1234, nxtseq 5678, lastackseq 9
tcpi = struct.pack('>HIIIBHH', 1, 1234, 5678, 9, 0, 0, 0)
word = struct.pack('<H', 0x0002)   # word format 2 = extension word
frame = capgen.exported_pdu(word, proto='link16', extra=capgen.exp_pdu_tag(34, tcpi))
capgen.write_pcap(os.path.join(out, 'link16_tcpinfo.pcap'), [frame, frame], linktype=252)
