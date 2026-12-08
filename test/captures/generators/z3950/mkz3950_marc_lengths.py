#!/usr/bin/env python3
# Generates test/captures/z3950_marc_lengths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Z39.50 presentResponse frames (TCP port 210) whose MARC21 record has
inconsistent lengths. Every packet is built here with the standard library;
nothing comes from a real network.

Frame 1: control field (tag 001) with directory length 0000, 6 entries.
Frame 2: data field (tag 245) with directory length 0004 (below 5), 6 entries.
Frame 3: leader data offset (base address) beyond the record length.
Frame 4: directory whose second entry does not fit before the base address.
Frame 5: a consistent record (one control field, one data field).

Usage: mkz3950_marc_lengths.py <outdir>  (writes z3950-marc-lengths.pcap)
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

OID_MARC21 = bytes([0x2a, 0x86, 0x48, 0xce, 0x13, 0x05, 0x0a])   # 1.2.840.10003.5.10


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def marc(entries, fields, base=None, reclen=None):
    """entries: list of (tag, length, start) as digits; fields: bytes."""
    directory = b''.join(b'%03d%04d%05d' % e for e in entries) + b'\x1e'
    if base is None:
        base = 24 + len(directory)
    body = fields + b'\x1d'
    if reclen is None:
        reclen = 24 + len(directory) + len(body)
    leader = b'%05d' % reclen + b'nam a22' + b'%05d' % base + b' a 4500'
    assert len(leader) == 24
    return leader + directory + body


def present_response(record):
    ext = tlv(0x28, tlv(0x06, OID_MARC21) + tlv(0x81, record))      # EXTERNAL, octet-aligned
    npr = tlv(0x30, tlv(0xa1, tlv(0xa1, ext)))                      # record [1] / retrievalRecord [1]
    body = tlv(0x98, b'\x01') + tlv(0x99, b'\x00') + tlv(0x9b, b'\x00') + tlv(0xbc, npr)
    return tlv(0xb9, body)                                          # presentResponse [25]


def frames():
    recs = [
        marc([(1, 0, 0)] * 6, b'A' * 20),
        marc([(245, 4, 0)] * 6, b'B' * 20),
        marc([(1, 2, 0)], b'C\x1e', base=500),
        marc([(1, 2, 0), (1, 2, 2)], b'CD\x1e', base=24 + 12 + 6),
        marc([(1, 3, 0), (245, 9, 3)], b'ab\x1e  \x1fatest\x1e'),
    ]
    flow = TcpFlow(40000, 210, src='192.0.2.1', dst='192.0.2.2')
    out = []
    for r in recs:
        out.append(flow.recv(present_response(r)))
    return out


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(outdir, 'z3950-marc-lengths.pcap'), frames())
