#!/usr/bin/env python3
# Generates test/captures/hpfeeds_stats_channels.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""HPFEEDS PUBLISH messages for the "-z hpfeeds,tree" statistics, the
reproducer of the channel list fix scaled down.

Usage: mkhpfeeds_stats.py <outdir>
Writes <outdir>/hpfeeds-stats-channels.pcap: one TCP stream to port 20000
with PUBLISH messages to 20 channels c0000000 .. c0000019 (channel i is
published i % 3 + 1 times), spread over several segments.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

CHANNELS = 20


def publish(ch):
    name = b'c%07d' % ch
    body = bytes([3]) + b'\x01a' + bytes([len(name)]) + name + b'x'
    return struct.pack('>I', 4 + len(body)) + body


def main(outdir):
    data = b''.join(publish(i) for i in range(CHANNELS) for _ in range(i % 3 + 1))
    flow = TcpFlow(50000, 20000)
    frames = flow.handshake()
    for o in range(0, len(data), 300):
        frames.append(flow.send(data[o:o + 300]))
    write_pcap(os.path.join(outdir, 'hpfeeds-stats-channels.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
