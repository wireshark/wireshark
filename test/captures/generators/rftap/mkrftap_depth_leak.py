#!/usr/bin/env python3
# Generates test/captures/rftap_depth_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RFtap inside rpcap PACKET records over TCP (rpcap heuristic). Frame 1 is
# the rpcap OPEN_REPLY (link type Ethernet), frame 2 holds two records in
# one TCP segment:
#   record 1  Eth/IPv4/UDP/RFtap(name=rftap) nested 8 times, the innermost
#             RFtap cut: the sub-dissector throws, rpcap goes on
#   record 2  Eth/IPv4/UDP/RFtap(name=felica) with a FeliCa polling request
# Record 2 must be dissected as FeliCa: the nesting depth of record 1 used
# to be left raised and RFtap stopped with "nesting too deep" at its first
# level.
# usage: mkrftap_depth_leak.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import IP4_A, IP4_B, TcpFlow, eth, ipv4, udp, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def rftap(name, payload):
    n = name.encode()
    tag = struct.pack('<HBB', 16, len(n), 255) + n
    tag += b'\0' * (-len(tag) % 4)
    return struct.pack('<IHH', 0x61744652, (8 + len(tag)) // 4, 0) + tag + payload


def udp_frame(payload):
    return eth(ipv4(udp(payload, 40000, 40001, IP4_A, IP4_B), 17, IP4_A, IP4_B), 0x0800)


def rpcap_packet(frame, n):
    body = struct.pack('>IIIII', 1, 0, len(frame), len(frame), n) + frame
    return struct.pack('>BBHI', 0, 7, 0, len(body)) + body


inner = struct.pack('<IHH', 0x61744652, 10, 0)      # claims 40 octets, only 8 present
for _ in range(8):
    inner = rftap('rftap', inner)
rec1 = udp_frame(inner)
rec2 = udp_frame(rftap('felica', b'\x00\xff\xff\x01\x00'))
open_reply = struct.pack('>BBHI', 0, 0x83, 0, 8) + struct.pack('>II', 1, 0)
flow = TcpFlow(sport=40300, dport=40301)
path = os.path.join(out, 'rftap_depth_leak.pcap')
write_pcap(path, [flow.send(open_reply), flow.send(rpcap_packet(rec1, 1) + rpcap_packet(rec2, 2))])
with open(path, "rb") as f:
    data = f.read()
with open(path + ".gz", "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
