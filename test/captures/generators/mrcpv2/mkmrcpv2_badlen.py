#!/usr/bin/env python3
# MRCPv2 bad message length capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MRCPv2 (packet-mrcpv2.c, TCP port 6075): streams that start with a message
whose length cannot be used. The message length "0" and a start line without
a space in its first 30 octets made get_mrcpv2_pdu_len() return 0, which TCP
takes as "one more segment": the start of the stream never moved on and the
whole buffer was reassembled and dissected again with every segment.

 connection 1: "MRCP/2.0 0 SPEAK 1" followed by 5 segments of padding;
 connection 2: "MRCP/2.000000..." (no space) followed by 5 segments.

Usage: mkmrcpv2_badlen.py [<output directory>]
writes mrcpv2-badlen.pcap (rename to mrcpv2_badlen.pcap.gz after gzip -9n)
Every packet is built with struct; nothing comes from a real network.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

SEGMENTS = 5


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    starts = (b'MRCP/2.0 0 SPEAK 1\r\nChannel-Identifier: 1@speechsynth\r\n\r\n',
              b'MRCP/2.000' + b'0' * 40 + b'\r\n')
    frames = []
    for n, start in enumerate(starts):
        flow = capgen.TcpFlow(sport=40000 + n, dport=6075, src=capgen.IP4_A, dst=capgen.IP4_B)
        frames += flow.handshake()
        frames.append(flow.send(start + b'A' * (200 - len(start))))
        for _ in range(SEGMENTS):
            frames.append(flow.send(b'A' * 200))
    capgen.write_pcap(os.path.join(outdir, 'mrcpv2-badlen.pcap'), frames)


if __name__ == '__main__':
    main()
