#!/usr/bin/env python3
# Generates test/captures/json_plus_paths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""JSON texts for the JSON+ form: long keys and leading bytes (synthetic).

Usage: mkjson_plus_paths.py <outdir>

Four UDP datagrams to port 9999 (decoded as JSON with "-d"), each starting
with the four octets "XXXX" that json.ignore_leading_bytes skips:
 1. a key of 3000 characters whose value is an array of 40 small numbers,
 2. a key of 3000 characters whose value is an object with 40 members and
    an array of 3 numbers inside it,
 3. a short object {"order": {"id": 7, "tags": ["a", "b"]}, "name": "n"},
 4. the same object without the leading octets.
Every packet is built here; nothing comes from a real network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap

KEY = b'k' * 3000
SHORT = b'{"order": {"id": 7, "tags": ["a", "b"]}, "name": "n"}'


def dgram(i, payload):
    return eth(ipv4(udp(payload, 40000 + i, 9999), 17), 0x0800)


texts = [
    b'XXXX{"' + KEY + b'":[' + b','.join([b'1'] * 40) + b']}',
    b'XXXX{"' + KEY + b'":{' + b','.join([b'"m%d":%d' % (i, i) for i in range(40)])
    + b',"arr":[1,2,3]}}',
    b'XXXX' + SHORT,
    SHORT,
]

out = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(out, 'json_plus_paths.pcap'),
           [dgram(i, t) for i, t in enumerate(texts)])
