#!/usr/bin/env python3
# Generates test/captures/scylla_two_pdus.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Scylla RPC: several PDUs in one TCP segment, framed from their own offset.

mkscylla_two_pdus.py <outdir> writes scylla-two-pdus.pcap. All data is
synthetic. The dissector has no default port: use -d tcp.port==7000,scylla.

Connection 1 (port 7000): a negotiation PDU followed in the same segment by
a request (two PDUs), then a response followed by a second response in one
segment, then two requests with a payload of different lengths. The framing
of the second PDU of a segment used the first PDU's offset before the fix.
Responses carry the message ids of the requests, so the request/response
links are checked too.
"""
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(here, '..', 'shared'))
sys.path.insert(1, here)
import capgen as cg
import mkscylla as m

flow = cg.TcpFlow(40000, 7000)
frames = flow.handshake()                                                       # 1-3
frames.append(flow.send(m.nego(m.feat(0, b'lz4')) + m.req(m.GOSSIP_ECHO, 1, b'echo')))     # 4
frames.append(flow.recv(m.nego(m.feat(0)) + m.resp(1, b'\x11' * 6)))             # 5
frames.append(flow.send(m.req(m.READ_DIGEST, 2, b'abcd') + m.req(m.TRUNCATE, 3, b'ks.tbl.long.name')))  # 6
frames.append(flow.recv(m.resp(3, b'\x22' * 10) + m.resp(2, b'\x33' * 4)))       # 7

out = sys.argv[1] if len(sys.argv) > 1 else '.'
cg.write_pcap(os.path.join(out, 'scylla-two-pdus.pcap'), frames)
