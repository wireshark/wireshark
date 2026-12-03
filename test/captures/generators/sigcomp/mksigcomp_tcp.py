#!/usr/bin/env python3
# Generates test/captures/sigcomp_tcp.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SigComp over TCP (port 5555): messages framed with 0xFFFF.

mksigcomp_tcp.py <outdir> writes sigcomp-tcp.pcap. All data is synthetic.

- Connection 1: one message ("F8" header octet, 300 octets of 'A', 0xFFFF
  end marker) split over three TCP segments, so the end marker is searched
  again after each added segment, then a short message in one segment.
- Connection 2: one segment with 70 short messages (0xF8 0x00 0x00 0xFFFF).
  Only the first 64 get a data source of their own; all of them are
  dissected.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

frames = []
f1 = cg.TcpFlow(40000, 5555)
frames += f1.handshake()                                    # 1-3
msg = b'\xf8' + b'A' * 300 + b'\xff\xff'
frames.append(f1.send(msg[:100]))                           # 4
frames.append(f1.send(msg[100:200]))                        # 5
frames.append(f1.send(msg[200:]))                           # 6
frames.append(f1.send(b'\xf8\x00\x00\xff\xff'))             # 7
f2 = cg.TcpFlow(40001, 5555, isn_c=2000, isn_s=6000)
frames += f2.handshake()                                    # 8-10
frames.append(f2.send(b'\xf8\x00\x00\xff\xff' * 70))        # 11

out = sys.argv[1] if len(sys.argv) > 1 else '.'
cg.write_pcap(os.path.join(out, 'sigcomp-tcp.pcap'), frames)
