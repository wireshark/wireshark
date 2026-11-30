#!/usr/bin/env python3
# Generates test/captures/li5g_regex_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# LI5G: PDUs with a Matched Target Identifier attribute (type 17) holding a
# SUPI, followed by a second type 17 attribute whose length runs past the
# packet, so the dissection of the later attribute throws after the SUPI
# regular expression has been compiled. Exported PDUs naming the dissector.
# Every packet is built here; nothing is captured traffic.
#
# Usage: mkli5g_regex_leak.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'
supi = b'<supiimsi>001010123456789</supiimsi>'
attrs = (struct.pack('!HH', 17, len(supi)) + supi +
         struct.pack('!HH', 17, 0x4000) + b'x' * 8)
hdr = struct.pack('!HHIIHH', 0x0001, 1, 40 + len(attrs), 0, 2, 0) + bytes(16) + bytes(8)
frames = [capgen.exported_pdu(hdr + attrs, proto='li5g')] * 3
capgen.write_pcap(os.path.join(out, 'li5g_regex_leak.pcap'), frames, linktype=252)
