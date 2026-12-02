#!/usr/bin/env python3
# Generates test/captures/pana_seq_reuse.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# PANA over UDP port 716 (heuristic): request with sequence number 1, its
# answer, and a second request with the same sequence number. In the second
# pass the answer must still belong to the first request.
# usage: mkpana_seq_reuse.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap, IP4_A, IP4_B, MAC_A, MAC_B

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def pana(flags, seq):
    return struct.pack('>HHHHII', 0, 16, flags, 2, 0x1234, seq)


def frame(payload, fwd):
    s, d = (IP4_A, IP4_B) if fwd else (IP4_B, IP4_A)
    sm, dm = (MAC_A, MAC_B) if fwd else (MAC_B, MAC_A)
    return eth(ipv4(udp(payload, 716, 716, s, d), 17, s, d), 0x0800, dst=dm, src=sm)


frames = [frame(pana(0x8000, 1), True), frame(pana(0x0000, 1), False), frame(pana(0x8000, 1), True)]
path = os.path.join(out, 'pana_seq_reuse.pcap')
write_pcap(path, frames)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
