#!/usr/bin/env python3
# MPLS Echo: many Errored TLVs in one request
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MPLS Echo (LSP ping, UDP 3503): a request with many top-level Errored
TLVs (type 9), each holding an empty Pad TLV. Every Errored TLV used to
raise the dissection depth by two and never lower it again, so a packet
with about 250 of them hit the tree depth limit and aborted tshark
("MPLS-Echo: Fix the dissection depth leak in Errored TLVs").

Usage: mkmpls_echo_errored.py [<output directory>]

Writes mpls-echo-errored-depth.pcap (192.0.2.1 -> 192.0.2.2, port 3503):
  1  10 Errored TLVs
  2  260 Errored TLVs
  3  10 Errored TLVs, after the large packet
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402


def echo(n_errored):
    # 32-byte request header: version 1, no flags, message type 1 (request),
    # reply mode 2, sender handle and sequence number, zero timestamps
    hdr = struct.pack('>HHBBBBII', 1, 0, 1, 2, 0, 0, 0x11111111, 1) + bytes(16)
    tlvs = b''
    for _ in range(n_errored):
        inner = struct.pack('>HH', 3, 0)  # an empty Pad TLV
        tlvs += struct.pack('>HH', 9, len(inner)) + inner
    return hdr + tlvs


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [eth(ipv4(udp(echo(n), 3503, 3503, '192.0.2.1', '192.0.2.2'), 17,
                       src='192.0.2.1', dst='192.0.2.2'), 0x0800)
              for n in (10, 260, 10)]
    write_pcap(os.path.join(outdir, 'mpls-echo-errored-depth.pcap'), frames)


main()
