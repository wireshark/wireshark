#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for mpls_fixes.pcap (committed as test/captures/mpls_fixes.pcap.gz).

Usage: mkmpls_fixes.py <outdir>

Ethernet frames (MPLS ethertype 0x8847, UDP port 3503 for MPLS Echo) with
the cases of four small MPLS dissector fixes:
  1  MPLS Echo, Downstream Detailed Mapping TLV with a multipath sub-TLV of
     unknown type 99 (4 bytes of value) followed by a label stack sub-TLV
     with label 1000 (above 255)
  2  MPLS-MAC (GAL, G-ACh channel 0x0028): a sequence number TLV of length 8
     followed by a TLV of type 2
  3  GAL label 13 that is not at the bottom of the stack, then label 100 and
     an IPv4/UDP packet
  4  Y.1711 FDI with a reserved byte 0x05
  5  Y.1711 BDI with a reserved byte 0x05
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def label(lbl, exp=0, bos=0, ttl=64):
    return struct.pack('!I', (lbl << 12) | (exp << 9) | (bos << 8) | ttl)


def tlv(t, v):
    return struct.pack('!HH', t, len(v)) + v


def mpls_frame(payload):
    return capgen.eth(payload, 0x8847)


def echo():
    hdr = struct.pack('!HHBBBBII', 1, 0, 1, 2, 0, 0, 0x1234, 1) + bytes(16)
    fixed = (struct.pack('!HBB', 1500, 1, 0) + bytes([192, 0, 2, 9]) + bytes([192, 0, 2, 10])
             + struct.pack('!BBH', 3, 1, 0))
    mp = struct.pack('!HH', 1, 8) + struct.pack('!BHB', 99, 4, 0) + bytes([0xaa, 0xbb, 0xcc, 0xdd])
    ls = struct.pack('!HH', 2, 4) + struct.pack('!I', (1000 << 12) | 0x100 | 3)
    src, dst = capgen.ip4('192.0.2.1'), capgen.ip4('192.0.2.2')
    udp = capgen.udp(hdr + tlv(0x14, fixed + mp + ls), 3503, 3503, src=src, dst=dst)
    return capgen.eth(capgen.ipv4(udp, 17, src=src, dst=dst), 0x0800)


def mac():
    tlvs = tlv(1, struct.pack('!I', 7) + b'\xee\xee\xee\xee') + tlv(2, b'\x01\x02')
    body = b'\0\0' + bytes([len(tlvs), 0]) + tlvs
    ach = struct.pack('!BBH', 0x10, 0, 0x0028)
    return mpls_frame(label(13, bos=1, ttl=1) + ach + body)


def gal_not_bottom():
    src, dst = capgen.ip4('192.0.2.1'), capgen.ip4('192.0.2.2')
    udp = capgen.udp(b'abcd', 40000, 9, src=src, dst=dst)
    ip = capgen.ipv4(udp, 17, src=src, dst=dst)
    return mpls_frame(label(13, bos=0, ttl=1) + label(100, bos=1, ttl=64) + ip)


def fdi_bdi(ftype):
    ttsi = bytes(10) + b'\xff\xff' + bytes([192, 0, 2, 1]) + struct.pack('!I', 9)
    body = (bytes([ftype, 0x05]) + struct.pack('!H', 0x0201) + ttsi
            + struct.pack('!I', 65001) + bytes(14) + struct.pack('!H', 0x4321))
    return mpls_frame(label(14, bos=1, ttl=1) + body)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    capgen.write_pcap(os.path.join(outdir, 'mpls_fixes.pcap'),
                      [echo(), mac(), gal_not_bottom(), fdi_bdi(2), fdi_bdi(3)])


if __name__ == '__main__':
    main()
