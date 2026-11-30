#!/usr/bin/env python3
# Generates test/captures/ipp_setof_quadratic.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IPP attributes with many values (synthetic).

Usage: ipp_setof_quadratic.py <outdir>

One HTTP POST (Content-Type application/ipp) per frame with a 1setOf
integer attribute of 500 values, one with 500 octetString values and
one with 500 name values; the values are distinct so that the summary
of the attribute is long.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap  # noqa: E402

N = 500


def attr(tag, name, value):
    return bytes([tag]) + struct.pack('>H', len(name)) + name + struct.pack('>H', len(value)) + value


def body(tag, mkvalue):
    b = struct.pack('>HHI', 0x0101, 0x0002, 1) + b'\x01'
    b += attr(tag, b'values', mkvalue(0))
    for i in range(1, N):
        b += attr(tag, b'', mkvalue(i))
    return b + b'\x03'


kinds = [
    (0x21, lambda i: struct.pack('>i', 1000 + i)),                  # integer
    (0x30, lambda i: ('octets%d' % i).encode()),                    # octetString
    (0x42, lambda i: ('name%d' % i).encode()),                      # nameWithoutLanguage
]
frames = []
for n, (tag, mk) in enumerate(kinds):
    bd = body(tag, mk)
    hdr = ('POST /ipp/print HTTP/1.1\r\nHost: 192.0.2.2\r\nContent-Type: application/ipp\r\n'
           'Content-Length: %d\r\n\r\n' % len(bd)).encode()
    flow = TcpFlow(sport=40000 + n, dport=80)
    frames += flow.handshake()
    frames.append(flow.send(hdr + bd))
write_pcap(os.path.join(sys.argv[1] if len(sys.argv) > 1 else '.', 'ipp_setof_quadratic.pcap'), frames)
