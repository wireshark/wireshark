#!/usr/bin/env python3
# Generates test/captures/xot_mbit_sequence.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XOT M-bit sequence capture: mkxot_mbit.py <outdir>.

XOT (X.25 over TCP, port 1998) with the preference xot.x25_desegment on:
a sequence of X.25 data packets with the M bit set, 30 per TCP segment
for three segments, closed by a packet without the M bit. The sequence
is far shorter than the 65536 bytes after which XOT stops waiting, so it
is reassembled by X.25 as a whole.
Writes xot_mbit_sequence.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap


def xot_data(seq, more, payload):
    '''XOT header (version 0, length) and an X.25 mod 8 DATA packet, LCN 1'''
    third = ((seq & 7) << 1) | (0x10 if more else 0)
    pkt = bytes([0x10, 0x01, third]) + payload
    return struct.pack('>HH', 0, len(pkt)) + pkt


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = TcpFlow(40001, 1998)
    frames = flow.handshake()
    n = 0
    for _ in range(3):
        seg = b''
        for _ in range(30):
            seg += xot_data(n, True, b'%02d' % (n % 100))
            n += 1
        frames.append(flow.send(seg))
    frames.append(flow.send(xot_data(n, False, b'end')))
    write_pcap(os.path.join(outdir, 'xot_mbit_sequence.pcap'), frames)


if __name__ == '__main__':
    main()
