#!/usr/bin/env python3
# Generates test/captures/opensafety_truncated.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the openSAFETY truncated frame capture.

Usage: mkopensafety_truncated.py <outdir>

Writes opensafety_truncated.pcap, three UDP frames on port 9877 cut right
after the first openSAFETY frame (an SSDO service request with a valid
CRC-8), so that the second frame of the pair is not in the capture.
Synthetic: nothing comes from a real network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def crc8_2f(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x2F) & 0xff if crc & 0x80 else (crc << 1) & 0xff
    return crc


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
n = 6
f1 = bytes([0x05, 0xE0, n, 0x01]) + bytes([0x00, 0x00, 0x10, 0x00, 0x00, 0x00])
f1 += bytes([crc8_2f(f1)])
f2 = bytes(n + 6)
pkt = capgen.eth(capgen.ipv4(capgen.udp(f1 + f2, 9877, 9877), 17), 0x0800)
cut = len(pkt) - len(f2)
capgen.write_pcap(os.path.join(outdir, 'opensafety_truncated.pcap'), [(pkt[:cut], len(pkt))] * 3)
