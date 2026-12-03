#!/usr/bin/env python3
# Generates test/captures/stun_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for STUN robustness (packet-stun.c).

Usage: mkstun_robust.py <output directory>

Writes stun-robustness.pcap with one UDP datagram to port 3478 that holds
ten STUN Send indications. Each has a DATA attribute with an RTCP payload
(the RTCP-over-TURN heuristic is on by default): in messages 1 to 8 an
RTCP receiver report whose report count runs past the end, so RTCP throws,
in messages 9 and 10 a valid empty receiver report. The datagram is
followed by a second one with two Binding requests.

Addresses are from 192.0.2.0/24.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import IP4_A, IP4_B, MAC_A, MAC_B, eth, ipv4, udp, write_pcap

COOKIE = 0x2112A442


def message(mtype, attrs, n):
    return struct.pack('!HHI', mtype, len(attrs), COOKIE) + bytes([n]) * 12 + attrs


def data_attr(payload):
    return struct.pack('!HH', 0x0013, len(payload)) + payload   # DATA, payload padded by the caller


bad_rtcp = bytes([0x80 | 31, 201]) + struct.pack('!H', 1) + b'\x01\x02\x03\x04'
good_rtcp = bytes([0x80, 201]) + struct.pack('!H', 1) + b'\x01\x02\x03\x04'

datagram = b''
for i in range(10):
    datagram += message(0x0016, data_attr(bad_rtcp if i < 8 else good_rtcp), i)

softwr = struct.pack('!HH', 0x8022, 4) + b'test'
second = message(0x0001, softwr, 20) + message(0x0001, softwr, 21)


def frame(payload, n):
    return eth(ipv4(udp(payload, 50000, 3478), 17, src=IP4_B, dst=IP4_A, ident=n),
               0x0800, dst=MAC_A, src=MAC_B)


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(outdir, 'stun-robustness.pcap'), [frame(datagram, 1), frame(second, 2)])
