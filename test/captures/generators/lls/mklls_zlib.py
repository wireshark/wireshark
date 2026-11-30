#!/usr/bin/env python3
# Generates test/captures/lls_zlib_cap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the LLS (ATSC3 Low Level Signalling) dissector.
Frame 1 is a small SLT table whose payload inflates to a few bytes; frame 2
is an SLT table whose payload inflates to 1 MiB + 12 bytes, one byte over the
inflated size limit of the dissector. Both are UDP datagrams to port 4937.

Usage: mklls_zlib.py <output directory>   (writes lls_zlib_cap.pcap)"""
import os
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap  # noqa: E402

LIMIT = 1024 * 1024


def table(raw):
    # table id 1 (SLT), group id, group count - 1, version, zlib payload
    return bytes([1, 0, 0, 1]) + zlib.compress(raw, 9)


def frame(lls, ident):
    u = udp(lls, 50000, 4937, '192.0.2.1', '224.0.23.60')
    return eth(ipv4(u, 17, '192.0.2.1', '224.0.23.60', ident=ident), 0x0800,
               dst='01:00:5e:00:17:3c', src='02:00:00:00:00:01')


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    small = b'<SLT bsid="1"/>'
    big = b'<SLT>' + b' ' * (LIMIT + 1 - 11) + b'</SLT>'
    assert len(big) == LIMIT + 1
    frames = [frame(table(small), 1), frame(table(big), 2)]
    write_pcap(os.path.join(out, 'lls_zlib_cap.pcap'), frames)


main()
