#!/usr/bin/env python3
# Generates test/captures/classicstun_late_request.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the request and response matching of
the classic STUN dissector (packet-classicstun.c).

On the second pass the transactions of the whole file are known, so a
response that comes before a request with the same transaction ID used to
be shown as the response to that later request. The capture holds a
Binding Response, then a Binding Request with the same transaction ID,
then a normal request and response pair. Every packet is built from
scratch with struct; no captured traffic is used.

Usage: mkclassicstun-late-request.py <output directory>

Writes:
  classicstun-late-request.pcap   response, later request with the same
                                  transaction ID, then a matched pair
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap  # noqa: E402

CLIENT = '192.0.2.1'
SERVER = '198.51.100.2'


def tid(n):
    # Never starts with the RFC 5389 magic cookie
    return struct.pack('>I', 0xa1b2c300 + n) + bytes(range(n, n + 12))


def msg(mtype, t):
    return struct.pack('>HH', mtype, 0) + t


def frame(payload, to_server):
    src, dst = (CLIENT, SERVER) if to_server else (SERVER, CLIENT)
    sp, dp = (40000, 3478) if to_server else (3478, 40000)
    u = udp(payload, sp, dp, src=src, dst=dst)
    return eth(ipv4(u, 17, src=src, dst=dst), 0x0800)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        frame(msg(0x0101, tid(1)), False),   # response first
        frame(msg(0x0001, tid(1)), True),    # request with the same ID, later
        frame(msg(0x0001, tid(2)), True),
        frame(msg(0x0101, tid(2)), False),
    ]
    write_pcap(os.path.join(out, 'classicstun-late-request.pcap'), frames)


if __name__ == '__main__':
    main()
