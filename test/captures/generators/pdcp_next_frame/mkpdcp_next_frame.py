#!/usr/bin/env python3
# Generates test/captures/pdcp_next_frame.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Three consecutive user plane PDUs (SN 1, 2, 3) of PDCP-LTE and of PDCP-NR
# in the UDP framing of the heuristics, for the sequence analysis. The
# previous PDU shows a link to the next frame. usage: mkpdcp_next_frame.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
frames = []
for sn in (1, 2, 3):
    # LTE: no_header_pdu 0, plane 2 (user), rohc 0, SN length 12, direction 1,
    # ueid 1, channel id 3, then the PDU
    lte = (b'pdcp-lte' + bytes([0, 2, 0]) + bytes([0x02, 12, 0x03, 1]) + b'\x0e\x00\x01' +
           b'\x0d\x00\x03' + b'\x01' + struct.pack('!H', 0x8000 | sn) + b'\x00' * 8)
    frames.append(eth(ipv4(udp(lte, 40000, 40001), 17), 0x0800))
for sn in (1, 2, 3):
    # NR: plane 2 (user), SN length 12, direction 1, DRB 3, ueid 1
    nr = (b'pdcp-nr' + bytes([2]) + bytes([0x02, 12, 0x03, 1, 0x05, 3]) + b'\x06\x00\x01' +
          b'\x01' + struct.pack('!H', 0x8000 | sn) + b'\x00' * 8)
    frames.append(eth(ipv4(udp(nr, 40000, 40002), 17), 0x0800))
path = os.path.join(out, 'pdcp_next_frame.pcap')
write_pcap(path, frames)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
