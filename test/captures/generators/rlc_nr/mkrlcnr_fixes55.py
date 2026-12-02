#!/usr/bin/env python3
# Generates test/captures/rlc_nr_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RLC-NR reproducer of the robustness fixes: mkrlcnr_fixes55.py <outdir>.

UDP datagrams (port 9999, heuristic rlc_nr_udp, which is off by default),
AM mode, 12 bit SN, SRB 1,
every segment of SN 5:
  1  UE 4096, uplink: first segment (8 bytes)
  2  UE 0, downlink: last segment (8 bytes at offset 8)
  3  UE 3, uplink: first segment (8 bytes)
  4  UE 3, uplink: last segment (8 bytes at offset 8)
The old reassembly id or-ed the UE id, the direction and the other fields
into overlapping bits, so UE 4096 uplink and UE 0 downlink got the same id
and frame 2 completed the SDU of frame 1. Frames 3 and 4 are one SDU.
Nothing is captured from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'


def rlc_nr(ueid, direction, pdu):
    hdr = b'rlc-nr' + bytes([4, 12])               # AM, 12 bit SN
    hdr += bytes([0x02, direction])
    hdr += bytes([0x03]) + struct.pack('>H', ueid)
    hdr += bytes([0x04, 4])                        # bearer type SRB
    hdr += bytes([0x05, 1])                        # bearer id 1
    hdr += bytes([0x01])                           # payload follows
    return eth(ipv4(udp(hdr + pdu, 9999, 9999), 17), 0x0800)


def am(si, sn, so=None, data=b'A'):
    p = bytes([0x80 | (si << 4) | ((sn >> 8) & 0x0F), sn & 0xFF])
    if so is not None:
        p += struct.pack('>H', so)
    return p + data


frames = [rlc_nr(4096, 0, am(1, 5, data=b'A' * 8)),
          rlc_nr(0, 1, am(2, 5, so=8, data=b'B' * 8)),
          rlc_nr(3, 0, am(1, 5, data=b'C' * 8)),
          rlc_nr(3, 0, am(2, 5, so=8, data=b'D' * 8))]
write_pcap(os.path.join(OUT, 'rlc_nr_robustness.pcap'), frames)
