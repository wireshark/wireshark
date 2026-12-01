#!/usr/bin/env python3
# MP2T: PES dissection depth after an exception
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MP2T carrying MPEG PES packets that throw an exception. The PES
dissector raised the dissection depth and lowered it only on a normal
return; MP2T catches the exception for each TS packet and goes on with the
next one of the same frame, so the leaked depth added up until tshark
aborted ("MP2T: Restore the dissection depth when a TS packet throws").

Each TS packet (PID 0x101, payload unit start) holds one PES of 22 nested
group-of-pictures start codes (00 00 01 B8), which ends in a picture start
code too short to read: the innermost level throws.

Usage: mkmp2t_pes_depth.py [<output directory>]

Writes mp2t-pes-depth.pcap (192.0.2.1 -> 198.51.100.1, UDP port 5004, found
by the mp2t_udp heuristic):
  1  one TS packet
  2  22 TS packets in one datagram (22 leaked levels of 23 would pass 500)
  3  one TS packet again
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402

LEVELS = 22


def ts_packets(n):
    pes = b''
    for _ in range(LEVELS):
        # bytes 4-5 of the outermost unit are the PES packet length for MP2T
        pes += b'\x00\x00\x01\xB8' + b'\x00\xAF\x00\x00'
    pes += b'\x00\x00\x01\x00\x00'  # picture start code, only 5 bytes
    assert len(pes) == 0xAF + 6
    payload = pes + b'\xFF' * (184 - len(pes))
    return b''.join(struct.pack('>BHB', 0x47, 0x4000 | 0x101, 0x10 | (i & 0xF)) + payload
                    for i in range(n))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [eth(ipv4(udp(ts_packets(n), 40000, 5004, '192.0.2.1', '198.51.100.1'), 17,
                       src='192.0.2.1', dst='198.51.100.1'), 0x0800)
              for n in (1, 22, 1)]
    write_pcap(os.path.join(outdir, 'mp2t-pes-depth.pcap'), frames)


main()
