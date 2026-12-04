#!/usr/bin/env python3
# Generates test/captures/jxta_partial.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""JXTA messages over UDP that end in a partial message (synthetic).

Usage: mkjxta_partial.py <outdir>

Three JXTA-over-UDP datagrams (heuristic, any port), each holding a
complete JXTA message (versions 1, 1 and 2, with one element, one element
and no element), followed by
 1. a partial version 1 message that stops after the version byte,
 2. a version 2 message whose names table stops inside the second name,
 3. a version 2 message with a complete names table that stops before the
    element count.
The partial message is ignored: a UDP datagram cannot be reassembled.
Every packet is built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap


def element_v1(payload):
    return b'jxel' + bytes([0, 0]) + struct.pack('>H', 0) + struct.pack('>I', len(payload)) + payload


def message_v1(payload=b'abcd'):
    return b'jxmg' + bytes([0]) + struct.pack('>H', 0) + struct.pack('>H', 1) + element_v1(payload)


def message_v2():
    names = b'\x00\x02' + b'ab' + b'\x00\x01' + b'x'
    return b'jxmg' + bytes([1, 0]) + struct.pack('>H', 2) + names + struct.pack('>H', 0)


def jxta_udp(msg):
    hdr = b''
    for name, val in ((b'content-type', b'application/x-jxta-msg'),
                      (b'content-length', struct.pack('>Q', len(msg)))):
        hdr += bytes([len(name)]) + name + struct.pack('>H', len(val)) + val
    return b'JXTA' + hdr + b'\x00' + msg


partial_v1 = b'jxmg' + bytes([0])
partial_names = b'jxmg' + bytes([1, 0]) + struct.pack('>H', 3) + b'\x00\x02' + b'ab' + b'\x00\x0a' + b'xyz'
partial_elem_count = b'jxmg' + bytes([1, 0]) + struct.pack('>H', 1) + b'\x00\x01' + b'a'

frames = []
for i, msg in enumerate((message_v1() + partial_v1,
                         message_v1() + partial_names,
                         message_v2() + partial_elem_count)):
    frames.append(eth(ipv4(udp(jxta_udp(msg), 34567 + i, 45678), 17), 0x0800))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(out, 'jxta_partial.pcap'), frames)
