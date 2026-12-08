#!/usr/bin/env python3
# Generates test/captures/zmtp_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the ZMTP limit capture: mkzmtp_limits.py <outdir>.

ZMTP has no registered port (run with -o zmtp.tcp.port:5555-5556). Two
connections:
  - port 5555: a NULL greeting, a READY command whose metadata entries
    declare a value length of 0xFFFFFFFF (three of them), a READY with
    ordinary metadata, and a data frame;
  - port 5556: segments of 100 bytes whose first byte is an unknown flags
    value (0x10, then 0x41): each segment is one PDU.
Writes zmtp_limits.pcap."""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from capgen import TcpFlow, write_pcap
from mkzmtp import cmd, greeting, prop, short


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    flow = TcpFlow(40000, 5555)
    frames += flow.handshake()
    frames.append(flow.send(greeting('NULL', False)))
    frames.append(flow.recv(greeting('NULL', True)))
    # the metadata value length does not fit the PDU
    entry = bytes([255]) + b'A' * 255 + b'\xff' * 4
    frames.append(flow.send(cmd('READY', entry * 3, long=True)))
    frames.append(flow.send(cmd('READY', prop('Socket-Type', b'REQ') + prop('Identity', b'id1'))))
    frames.append(flow.send(short(0, b'payload')))
    flow = TcpFlow(40001, 5556)
    frames += flow.handshake()
    frames.append(flow.send(b'\x10' + b'A' * 99))
    for _ in range(4):
        frames.append(flow.send(b'\x41' + b'B' * 99))
    write_pcap(os.path.join(outdir, 'zmtp_limits.pcap'), frames)


if __name__ == '__main__':
    main()
