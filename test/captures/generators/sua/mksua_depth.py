#!/usr/bin/env python3
# SUA nesting counter capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SUA: the per-packet parameter nesting counter was not given back when a nested
parameter threw. SCTP catches the exception per DATA chunk and goes on with the next
chunk of the frame, so the next SUA message in the same frame started at the leaked
level and its top-level parameters showed only "Parameters nested too deeply".

Frame 1: chunk A (RKM REG REQ with seven nested Routing Key parameters around a
truncated Correlation ID that throws) and chunk B (a MGMT ERR with an Error Code).
Frame 2: chunk B alone (control). Chunk B must decode its Error Code in both frames.

Usage: mksua_depth.py [<output directory>]

Writes sua_depth_leak.pcap. Every packet is built here; nothing comes from a real
network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, sctp, sctp_data, write_pcap

SUA_PPID = 4
PORT = 14001


def param(tag, value):
    p = struct.pack('>HH', tag, 4 + len(value)) + value
    return p + b'\0' * (-len(p) % 4)


def sua(cls, typ, params):
    return struct.pack('>BBBBI', 1, 0, cls, typ, 8 + len(params)) + params


def frame(chunks):
    return eth(ipv4(sctp(b''.join(chunks), PORT, PORT, 0x01020304), 132), 0x0800)


def main(out):
    inner = struct.pack('>HH', 0x0013, 4)     # Correlation ID without a value
    for _ in range(7):
        inner = param(0x010e, inner)          # Routing Key: parameters nested again
    chunk_a = sua(9, 1, inner)                # RKM REG REQ
    chunk_b = sua(0, 0, param(0x000c, struct.pack('>I', 1)))   # MGMT ERR, Error Code
    write_pcap(os.path.join(out, 'sua_depth_leak.pcap'),
               [frame([sctp_data(chunk_a, 1, SUA_PPID), sctp_data(chunk_b, 2, SUA_PPID, ssn=1)]),
                frame([sctp_data(chunk_b, 3, SUA_PPID, ssn=2)])])


main(sys.argv[1] if len(sys.argv) > 1 else '.')
