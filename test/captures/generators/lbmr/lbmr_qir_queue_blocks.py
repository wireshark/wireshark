#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generates test/captures/lbmr_qir_queue_blocks.pcap.gz
# Usage: lbmr_qir_queue_blocks.py [outdir]
#
# One LBMR queue resolution packet with a QIR that has a 300 byte queue name
# and 50 queue blocks (the names used to be copied for every block), sent to
# the default LBMR group 224.9.10.11:12965.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'
NAME_LEN = 300
BLOCKS = 50

hdr = struct.pack('!BBH', 0x06, 0, 1)                  # QUEUE_RES, 0 QQRs, 1 QIR
qir = b'Q' * NAME_LEN + b'\0' + b't\0'
qir += struct.pack('!IIIHH', 1, 1, 0, 0, BLOCKS)       # no groups, BLOCKS queue blocks
for i in range(BLOCKS):
    qir += struct.pack('!IHHHH', 0x0a000001 + i, 14400 + i, 0, 0, 0)
payload = hdr + qir

src, dst = capgen.IP4_A, '224.9.10.11'
frame = capgen.eth(
    capgen.ipv4(capgen.udp(payload, 40000, 12965, src, dst), 17, src, dst),
    0x0800, dst=bytes.fromhex('01005e090a0b'))
capgen.write_pcap(os.path.join(out, 'lbmr_qir_queue_blocks.pcap'), [frame])
