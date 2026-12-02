#!/usr/bin/env python3
# QCDIAG NR NAS and NR RRC log records without a payload
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Qualcomm DIAG (GSMTAP, UDP 4729, type 0x11): LOG records NR NAS
(0xb800) and NR RRC (0xb821) that end after their header. They decode
without an assertion; the payload is simply empty.

Usage: mkqcdiag_empty.py [<output directory>]

Writes qcdiag_empty_composite.pcap.

Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402


def gsmtap(payload):
    # version 2, header length 4 words, type 0x11 (QC DIAG)
    return struct.pack('!BBBBHbbIBBBB', 2, 4, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0) + payload


def diag_log(code, body):
    # command 0x10 (DIAG_LOG_F), more, length, log length, log code, timestamp
    rec = struct.pack('<HH', 12 + len(body), code) + b'\0' * 8 + body
    return struct.pack('<BBH', 0x10, 0, len(rec)) + rec


def build():
    records = [
        # NR NAS: version and release, nothing after
        diag_log(0xb800, struct.pack('<I', 1) + b'\x0f\x03\x00'),
        # NR RRC version 9: the fixed header, an empty PDU
        diag_log(0xb821, struct.pack('<I', 9) + b'\x0f\x30' + b'\x01' + b'\x00\x01'
                 + b'\x00' * 4 + b'\x00' * 4 + b'\x01' + b'\x00' * 4 + b'\x00\x00'),
    ]
    frames = []
    for i, rec in enumerate(records):
        seg = udp(gsmtap(rec), 40000 + i, 4729)
        frames.append(eth(ipv4(seg, 17, ident=i + 1), 0x0800))
    return frames


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'qcdiag_empty_composite.pcap'), build())
