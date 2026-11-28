#!/usr/bin/env python3
# Generates test/captures/communityid_ipv6.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the IPv6 IP-only flow fix of the Community
ID post-dissector (packet-communityid.c).

Two ESP packets (IP protocol 50, no ports) with the same address
numbers: frame 1 over IPv4 and frame 2 over IPv6. The post-dissector
gave a hash for the IPv4 flow only.

Usage: mkcommunityid_ipv6.py <output directory>

Writes communityid-ipv6.pcap (committed as communityid_ipv6.pcap.gz).
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, ipv6, write_pcap  # noqa: E402

ESP = struct.pack('!II', 0x1000, 1) + b'\0' * 16


def frames():
    return [
        eth(ipv4(ESP, 50), 0x0800),
        eth(ipv6(ESP, 50), 0x86dd),
    ]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    write_pcap(os.path.join(out, 'communityid-ipv6.pcap'), frames())


if __name__ == '__main__':
    main()
