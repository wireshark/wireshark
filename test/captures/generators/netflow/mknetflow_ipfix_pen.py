#!/usr/bin/env python3
# IPFIX: enterprise-specific elements for the ipfix_enterprise_fields table
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""An IPFIX capture of enterprise-specific Information Elements, all of the
documentation PEN 32473 (RFC 5612), for the user table that names and
decodes them (ipfix_enterprise_fields). Each frame is one message with a
template set and a data set of one record.

Usage: mknetflow_ipfix_pen.py [<output directory>]

Writes netflow-ipfix-pen.pcap (192.0.2.1 -> 192.0.2.2, UDP 4739):
  1  template 256, data types: 1 string "AB1CD" (variable length),
     2 unsignedInteger 4309041296 in 5 octets, 3 integer -12 in 1 octet,
     4 float64 3.5 sent in 4 octets, 5 macAddress, 6 boolean false (2),
     7 ipv4Address, 8 dateTimeMilliseconds, 9 ipv4Address of 3 octets
     (a bad length) and 99, which the table doesn't describe
  2  template 257, empty variable-length values: 10 string (1-octet
     length), 11 string (3-octet length), 12 octetArray, 7 ipv4Address
     (a bad length), 98, which the table doesn't describe, then 1 string
     "AB1CD"
  3  template 258, scale and units: 20 unsigned32 15000, 21 signed16 -7,
     22 unsigned16 440, 23 fixedPoint 0x00018000, 24 fixedPoint of 2
     octets (too short for its 24 integer bits), 25 unsignedInteger
     14075905 in 4 octets
  4  template 259, bits: 30 unsigned8 0x03, 31 unsigned16 0x81 sent in 1
     octet, 32 unsignedInteger 0x8001 in 2 octets
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402

SRC = '192.0.2.1'
DST = '192.0.2.2'
PEN = 32473
VARIABLE = 0xffff
EXPORT_TIME = 1765000000


def ipfix_msg(sets, seq):
    body = b''.join(sets)
    return struct.pack('!HHIII', 10, 16 + len(body), EXPORT_TIME, seq, 7) + body


def set_(sid, content):
    return struct.pack('!HH', sid, 4 + len(content)) + content


def template(tid, elements):
    """A template record of enterprise elements (element ID, length)."""
    out = struct.pack('!HH', tid, len(elements))
    for element_id, length in elements:
        out += struct.pack('!HHI', element_id | 0x8000, length, PEN)
    return out


def var(value):
    """A variable-length value with a 1-octet length."""
    return bytes([len(value)]) + value


def message(tid, elements, record, seq):
    return ipfix_msg([set_(2, template(tid, elements)), set_(tid, record)], seq)


def types():
    elements = [(1, VARIABLE), (2, 5), (3, 1), (4, 4), (5, 6), (6, 1), (7, 4), (8, 8),
                (9, 3), (99, 2)]
    record = (var(b'AB1CD') + (4309041296).to_bytes(5, 'big') + struct.pack('!b', -12) +
              struct.pack('!f', 3.5) + bytes.fromhex('00005e0053af') + b'\x02' +
              bytes([192, 0, 2, 1]) + struct.pack('!Q', EXPORT_TIME * 1000 + 123) +
              b'\x01\x02\x03' + b'\xbe\xef')
    return message(256, elements, record, 0)


def empty_values():
    elements = [(10, VARIABLE), (11, VARIABLE), (12, VARIABLE), (7, VARIABLE),
                (98, VARIABLE), (1, VARIABLE)]
    record = b'\x00' + b'\xff\x00\x00' + b'\x00' + b'\x00' + b'\x00' + var(b'AB1CD')
    return message(257, elements, record, 1)


def scaled():
    elements = [(20, 4), (21, 2), (22, 2), (23, 4), (24, 2), (25, 4)]
    record = (struct.pack('!I', 15000) + struct.pack('!h', -7) + struct.pack('!H', 440) +
              struct.pack('!I', 0x00018000) + struct.pack('!H', 0x1234) +
              struct.pack('!I', 14075905))
    return message(258, elements, record, 2)


def bits():
    elements = [(30, 1), (31, 1), (32, 2)]
    record = b'\x03' + b'\x81' + b'\x80\x01'
    return message(259, elements, record, 3)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [eth(ipv4(udp(msg, 50000, 4739, SRC, DST), 17, src=SRC, dst=DST), 0x0800)
              for msg in (types(), empty_values(), scaled(), bits())]
    write_pcap(os.path.join(outdir, 'netflow-ipfix-pen.pcap'), frames)


main()
