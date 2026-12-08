#!/usr/bin/env python3
# Generates test/captures/xip_sink_type.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XIP sink node type capture: mkxip_sink.py <outdir>.

XIP packets (ethertype 0xC0DE) whose last destination node is of a
32-bit type: SERVAL (0x18) and FLOWID (0x19) hand the rest of the packet
to XIP Serval, the types 0x00000118, 0x01000119 and 0x80000018 (which
equal them in their low 8 bits) must not. The payload is a Serval Data
header followed by data in every frame.
Writes xip_sink_type.pcap."""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import write_pcap
from xiplib import FLOWID, HID, SERVAL, dag, eth_xip, node, serval_hdr, xip


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    payload = serval_hdr(0) + b'serval data'
    src = dag(node(HID, 5, [0]))
    frames = []
    for ty in (SERVAL, FLOWID, 0x118, 0x01000119, 0x80000018):
        dst = dag(node(0x10, 1, [1]), node(ty, 2, [0]))
        frames.append(eth_xip(xip(dst, src, payload=payload)))
    write_pcap(os.path.join(outdir, 'xip_sink_type.pcap'), frames)


if __name__ == '__main__':
    main()
