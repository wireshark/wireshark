#!/usr/bin/env python3
# Generates test/captures/tipc_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic TIPC capture for two robustness fixes.
Usage: mktipc_robust.py <output directory>

Writes tipc-robustness.pcap (Ethernet):

  frames 1-2  a version 2 message fragmenter (FIRST_FRAGMENT, LAST_FRAGMENT,
              Ethernet type 0x88CA) whose reassembled message is a bundle of
              four more fragments with the same message id.  On a second
              pass the inner fragments used to be reassembled again, each
              of them re-dissecting the whole message.
  frame 3     TIPC over TCP (port 6118, needs Decode As tcp.port 6118 ->
              tipc): ten PDUs whose size is smaller than the header, so
              each throws, followed by a neighbour discovery message.  The
              nesting counter used to leak until the valid message was
              reported as "Maximum allowed recursion depth reached".
All packets are built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

MSG_ID = 0x1234
NODE_A = 0x01001001
NODE_B = 0x01001002


def w0(user, hdr_words, size, version=2):
    return struct.pack(">I", (version << 29) | (user << 25) | (hdr_words << 21) | size)


def fragmenter(mtype, frag_no, payload):
    hdr = w0(12, 10, 40 + len(payload))
    hdr += struct.pack(">I", mtype << 29)               # W1
    hdr += struct.pack(">I", 0)                          # W2
    hdr += struct.pack(">I", NODE_A)                     # W3 prev node
    hdr += struct.pack(">I", (frag_no << 16) | MSG_ID)   # W4 fragment no / msg no
    hdr += struct.pack(">I", 0)                          # W5
    hdr += struct.pack(">I", NODE_A)                     # W6 orig node
    hdr += struct.pack(">I", NODE_B)                     # W7 dest node
    hdr += struct.pack(">II", 0, 0)                      # W8, W9
    return hdr + payload


def bundle(msgs):
    body = b"".join(m + b"\0" * (-len(m) % 4) for m in msgs)
    hdr = w0(6, 10, 40 + len(body))
    hdr += struct.pack(">III", 0, 0, NODE_A)             # W1-W3
    hdr += struct.pack(">II", 0, 0)                      # W4-W5
    hdr += struct.pack(">II", NODE_A, NODE_B)            # W6-W7
    hdr += struct.pack(">I", 0)                          # W8
    hdr += struct.pack(">I", len(msgs) << 16)            # W9 msg count
    return hdr + body


def main(out):
    k = 4
    reassembled = bundle([fragmenter(1, 3 + i, b"\xaa" * 4) for i in range(k)])
    half = len(reassembled) // 2
    frames = [capgen.eth(fragmenter(0, 1, reassembled[:half]), 0x88CA),
              capgen.eth(fragmenter(2, 2, reassembled[half:]), 0x88CA)]
    bad = w0(13, 6, 8) + b"\0" * 4            # size 8 < header 24: throws
    good = w0(13, 10, 40) + b"\0" * 36         # neighbour discovery, 40 bytes
    frames.append(capgen.eth(capgen.ipv4(capgen.tcp(bad * 10 + good, 40000, 6118, seq=1,
                                                    src='192.0.2.1', dst='192.0.2.2'),
                                         6, src='192.0.2.1', dst='192.0.2.2'), 0x0800))
    capgen.write_pcap(os.path.join(out, 'tipc-robustness.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
