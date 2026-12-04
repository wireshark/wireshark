#!/usr/bin/env python3
# Generates test/captures/jpeg_rtp_size.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RTP/JPEG (RFC 2435) packets with large widths and heights (synthetic).

Usage: mkjpeg_rtp.py <outdir>

Four RTP packets (payload type 26, UDP port 5004, decoded as RTP with
"-d") whose JPEG main header gives the width and height in units of 8
pixels: 1x255, 31x150, 200x32 and 255x1 units, that is 8x2040, 248x1200,
1600x256 and 2040x8 pixels. The header fields are 8 bits wide, the sizes
in pixels are up to 2040.
Every packet is built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap

SIZES = [(1, 255), (31, 150), (200, 32), (255, 1)]

frames = []
for i, (w, h) in enumerate(SIZES):
    rtp = struct.pack('>BBHII', 0x80, 0x80 | 26, i, 90000 * i, 0x11223344)
    # type specific 0, fragment offset 0, type 0, Q 50, width, height
    jpeg = struct.pack('>BBBBBBBB', 0, 0, 0, 0, 0, 50, w, h) + b'\xff\xd9'
    frames.append(eth(ipv4(udp(rtp + jpeg, 5004, 5004), 17), 0x0800))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(out, 'jpeg_rtp_size.pcap'), frames)
