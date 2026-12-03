#!/usr/bin/env python3
# Generates test/captures/thrift_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic Thrift capture for the nesting counter fix.
Usage: mkthrift_robust.py <output directory>

Writes thrift-robustness.pcap (Ethernet, UDP port 9090, found by the default
Thrift heuristic).  The binary protocol dissector counts the nesting of
structs and returns on an error, at 25 levels, without restoring the count.
Frame 1 holds a framed message of 30 nested structs (the 26th is over the
limit) followed by a valid message in the same datagram; frame 2 holds a
valid message alone.  The valid message of frame 1 used to start at the
leaked depth and report "Too many level of sub-types nesting" on its first
field.
All packets are built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def msg(fields, name=b"ping", seq=1):
    body = struct.pack(">I", 0x80010001) + struct.pack(">I", len(name)) + name
    body += struct.pack(">i", seq) + fields
    return struct.pack(">I", len(body)) + body


def field(t, fid, val=b""):
    return struct.pack(">bh", t, fid) + val


def main(out):
    bad = b"".join(field(12, 1) for _ in range(30))
    bad += field(0x0e, 1) + b"\0" * 8
    good = field(8, 1, struct.pack(">i", 42)) + b"\0"     # one i32 field + T_STOP

    def frame(payload):
        return capgen.eth(capgen.ipv4(capgen.udp(payload, 40000, 9090, src='192.0.2.1',
                                                 dst='192.0.2.2'), 17,
                                      src='192.0.2.1', dst='192.0.2.2'), 0x0800)
    frames = [frame(msg(bad) + msg(good, seq=2)), frame(msg(good, seq=3))]
    capgen.write_pcap(os.path.join(out, 'thrift-robustness.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
