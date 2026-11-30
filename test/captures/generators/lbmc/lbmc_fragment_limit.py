#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generates test/captures/lbmc_fragment_limit.pcap.gz
# Usage: lbmc_fragment_limit.py [outdir]
#
# LBMC fragments over LBT-TCP (heuristic, port 14391) of one message that is
# never completed: frame 1 has a zero-length fragment, frames 2-51 carry 5000
# one byte fragments in increasing offset order. With
# lbmc.reassemble_fragments the dissector accepts at most 4096 fragments per
# message and rejects zero-length ones.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'
N = 5000
PER_SEG = 100
TOTAL = N + 2


def lbmc_frag(off, data):
    frag = struct.pack('>BBHIII', 0x00, 16, 0, 1, off, TOTAL)    # next header: DATA
    body = frag + data
    return struct.pack('>BBHII', 0x00, 0x01, 12 + len(body), 0, 1) + body


payloads = [lbmc_frag(0, b'')]
for i in range(1, N + 1, PER_SEG):
    payloads.append(b''.join(lbmc_frag(o, b'A') for o in range(i, min(N + 1, i + PER_SEG))))

frames = []
seq = 1000
for p in payloads:
    frames.append(capgen.eth(
        capgen.ipv4(capgen.tcp(p, 51001, 14391, seq=seq, ack=1, src=capgen.IP4_A, dst=capgen.IP4_B),
                    6, capgen.IP4_A, capgen.IP4_B), 0x0800, dst=capgen.MAC_B, src=capgen.MAC_A))
    seq += len(p)
capgen.write_pcap(os.path.join(out, 'lbmc_fragment_limit.pcap'), frames)
