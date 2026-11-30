#!/usr/bin/env python3
# Generates test/captures/wpan_mle_hints.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IEEE 802.15.4 and MLE: MLE before the 802.15.4 header in one frame.

Usage: mkwpan_mle_hints.py <outdir>

Writes wpan-mle-hints.pcap (LINKTYPE_PPP): one PPP frame with a PPP
Multiplexing payload of two subframes.  The first is IPv6/UDP port 19788 with
an MLE link request, the second is Bridging Control Protocol with an Ethernet
frame (ethertype 0x809a) that holds an IEEE 802.15.4 data frame.  MLE is
dissected before the 802.15.4 header, so on the second pass it finds the
802.15.4 hints of the first pass.  Addresses are made up.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import ipv6 as ipv6_packet, udp, write_pcap  # noqa: E402


def sub(pid, payload):
    body = struct.pack('>H', pid) + payload
    return struct.pack('>H', 0xC000 | len(body)) + body   # PFF + LXT, 14 bit length


def fcs(data):
    """CRC-16/KERMIT, the IEEE 802.15.4 frame check sequence."""
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    mle = bytes([0xff, 0x00])   # no security, link request, no TLVs
    src, dst = '2001:db8::1', '2001:db8::2'
    ipv6 = ipv6_packet(udp(mle, 19788, 19788, src, dst), 17, src=src, dst=dst)
    # data frame, short addresses, PAN ID compression, CRC-16 FCS
    wpan = struct.pack('<HBHHH', 0x8861, 1, 0xabcd, 0x0002, 0x0001) + b'\x01\x02\x03\x04'
    wpan += struct.pack('<H', fcs(wpan))
    ethf = bytes.fromhex('020000000002') + bytes.fromhex('020000000001') + struct.pack('>H', 0x809a) + wpan
    bcp = bytes([0x00, 0x01]) + ethf   # no FCS, MAC type Ethernet
    ppp = bytes([0xff, 0x03]) + struct.pack('>H', 0x0059) + sub(0x0057, ipv6) + sub(0x0031, bcp)
    write_pcap(os.path.join(outdir, 'wpan-mle-hints.pcap'), [ppp], linktype=9)


main()
