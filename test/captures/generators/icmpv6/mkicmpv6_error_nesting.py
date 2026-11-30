#!/usr/bin/env python3
# Generates test/captures/icmpv6_error_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# ICMPv6: ten Destination Unreachable errors nested in each other.  The
# dissector stops at the second level with the icmpv6.nested_error expert
# info; it used to recurse until the generic layer-depth limit.  Every packet
# is built here; nothing comes from a real network.
#
# Usage: mkicmpv6_error_nesting.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import struct

from capgen import eth, ipv6, write_pcap

LEVELS = 10

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    pkt = ipv6(struct.pack('!BBHHH', 128, 0, 0, 0, 0), 58)       # echo request at the bottom
    for _ in range(LEVELS):
        pkt = ipv6(struct.pack('!BBHI', 1, 0, 0, 0) + pkt, 58)   # Destination Unreachable
    write_pcap(os.path.join(out, 'icmpv6-error-nesting.pcap'), [eth(pkt, 0x86dd)])
