#!/usr/bin/env python3
# NATS header version line capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NATS (packet-nats.c, TCP port 4222): one segment of 40 short HPUB
operations whose header block has no line end. The version line was assumed
to end in CRLF, so its end was before its start and its string ran to the end
of the frame for every operation.

Usage: mknats_hdrver.py [<output directory>]
writes nats-hdrver.pcap (rename to nats_hdrver.pcap.gz after gzip -9n)
Every packet is built with struct; nothing comes from a real network.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

PDU = b'HPUB a 1 1\r\nX\r\n'          # header_bytes 1, total_bytes 1, no body
COUNT = 40


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = capgen.TcpFlow(sport=40000, dport=4222, src=capgen.IP4_A, dst=capgen.IP4_B)
    frames = flow.handshake()
    frames.append(flow.send(PDU * COUNT))
    capgen.write_pcap(os.path.join(outdir, 'nats-hdrver.pcap'), frames)


if __name__ == '__main__':
    main()
