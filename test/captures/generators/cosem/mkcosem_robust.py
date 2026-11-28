#!/usr/bin/env python3
# Generates test/captures/cosem_compact_array.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the work bounds of the DLMS/COSEM dissector.

UDP port 4059 (the default of "dlms"), one APDU per frame:
  1  Get-Response with a compact array of two long-unsigned values whose
     description is long-unsigned (0x12): decodes with its real description.
  2  compact array whose description is a structure of 100 nulls and one
     unsigned, with 150 octets of contents (one octet per element): members use no content, so the
     work budget stops the decoding (dlms.compact_array.budget).
  3  an AARQ whose user-information is an AARQ again, 20 levels deep:
     decoding stops at the nesting limit (dlms.aarq_nesting).

Usage: mkcosem_robust.py <output directory>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def berlen(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])


def compact_array(desc, contents):
    return b'\xc4\x01\x81\x00\x13' + desc + berlen(len(contents)) + contents


def nested_aarq(levels):
    inner = b'\x60\x00'
    for _ in range(levels):
        seq = b'\xa1\x03\x06\x01\x01' + b'\x9e' + berlen(len(inner)) + inner
        inner = b'\x60' + berlen(len(seq)) + seq
    return inner


def frame(payload):
    return capgen.eth(capgen.ipv4(capgen.udp(payload, 40000, 4059), 17),
                      0x0800)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    k = 100
    struct_desc = b'\x02\x81' + bytes([k + 1]) + b'\x00' * k + b'\x11'
    contents = b'\x01' * 150
    frames = [frame(compact_array(b'\x12', b'\x00\x01\x00\x02')),
              frame(compact_array(struct_desc, contents)),
              frame(nested_aarq(20))]
    capgen.write_pcap(os.path.join(out, 'cosem_compact_array.pcap'), frames)


if __name__ == '__main__':
    main()
