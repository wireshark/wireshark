#!/usr/bin/env python3
# Generates test/captures/ldss_digest_end.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# LDSS: a broadcast offer announces a file with a TCP port, a TCP
# connection is opened to that port and the client sends a pull request
# whose digest line ("md5:" and hex digits) runs to the very end of the
# frame, so it is not followed by any byte the parser could stop at.
# Every packet is built here; nothing is captured traffic.
#
# Usage: mkldss.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'
PORT = 40000

frames = []
# Offer: WillSend, cookie != 0, size == offset > 0, TCP port PORT
b = struct.pack('!HBBI', 1, 1, 0, 0x11223344) + b'\0' * 32
b += struct.pack('!QQI', 100, 100, 0) + b'\0' * 4 + struct.pack('!HHHH', PORT, 0, 0, 0)
frames.append(capgen.eth(capgen.ipv4(capgen.udp(b, 6087, 6087), 17, dst='192.0.2.255'),
                         0x0800, dst=b'\xff' * 6))
flow = capgen.TcpFlow(33333, PORT, src=capgen.IP4_B, dst=capgen.IP4_A,
                      smac=capgen.MAC_B, dmac=capgen.MAC_A)
frames += flow.handshake()
frames.append(flow.send(b'md5:' + b'0123456789abcdef' * 3 + b'0123456789abcd'))
capgen.write_pcap(os.path.join(out, 'ldss_digest_end.pcap'), frames)
