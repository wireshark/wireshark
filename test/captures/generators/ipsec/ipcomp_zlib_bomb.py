#!/usr/bin/env python3
# Generates test/captures/ipcomp_zlib_bomb.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IPComp payloads that inflate to a lot of data (synthetic).

Usage: ipcomp_zlib_bomb.py <outdir>

Frame 1: small payload, inflates to 100 bytes (control).
Frame 2: inflates to exactly 65535 bytes (the limit, still shown).
Frame 3: inflates to 65536 bytes (above the limit, not inflated).
Frame 4: nested IPComp, the inner IPComp inflates to 1 MB (the outer
         payload is inflated, the inner IPComp is shown as data only).
"""
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, write_pcap  # noqa: E402

IPCOMP = 108


def ipcomp(nxt, body):
    return struct.pack('>BBH', nxt, 0, 2) + body


def frame(nxt, inflated):
    return eth(ipv4(ipcomp(nxt, zlib.compress(inflated, 9)), IPCOMP), 0x0800)


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
inner = ipcomp(59, zlib.compress(b'\0' * (1 << 20), 9))
write_pcap(os.path.join(outdir, 'ipcomp_zlib_bomb.pcap'), [
    frame(59, b'\0' * 100),
    frame(59, b'\0' * 65535),
    frame(59, b'\0' * 65536),
    frame(IPCOMP, inner),
])
