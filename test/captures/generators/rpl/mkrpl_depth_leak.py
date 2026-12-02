#!/usr/bin/env python3
# Generates test/captures/rpl_depth_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RPL (802.3 + LLC DSAP 0xfc) inside rpcap PACKET records over TCP (rpcap
# heuristic). One TCP segment holds two records after an OPEN_REPLY:
#   record 1  RPL vectors nested 7 levels, the innermost one cut: the nested
#             container throws, rpcap goes on with the next record
#   record 2  a valid RPL vector holding a correlator
# Record 2 must be dissected as a normal RPL frame; the nesting level of
# record 1 used to be left raised, so it was reported as nested too deeply.
# usage: mkrpl_depth_leak.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def rpl_nested(depth):
    inner = struct.pack('>HH', 4, 0x4003)           # correlator, no value: cut
    for _ in range(depth):
        inner = struct.pack('>HH', 4 + len(inner), 0x0001) + inner
    return inner


def rpl_ok():
    return struct.pack('>HH', 12, 0x0001) + struct.pack('>HHI', 8, 0x4003, 0x11223344)


def eth8023(rpl):
    llc = b'\xfc\xfc\x03' + rpl
    return bytes([2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]) + struct.pack('>H', len(llc)) + llc


def rpcap_packet(frame, n):
    body = struct.pack('>IIIII', 1, 0, len(frame), len(frame), n) + frame
    return struct.pack('>BBHI', 0, 7, 0, len(body)) + body


open_reply = struct.pack('>BBHI', 0, 0x83, 0, 8) + struct.pack('>Ii', 1, 0)
flow = TcpFlow(sport=47000, dport=2002)
seg = rpcap_packet(eth8023(rpl_nested(7)), 1) + rpcap_packet(eth8023(rpl_ok()), 2)
path = os.path.join(out, 'rpl_depth_leak.pcap')
write_pcap(path, [flow.recv(open_reply), flow.recv(seg)])
with open(path, "rb") as f:
    data = f.read()
with open(path + ".gz", "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
