#!/usr/bin/env python3
# Generates test/captures/json_pathamp.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""JSON: the full path of an element was copied for every member and
value, so one long key followed by many short members used memory
proportional to the square of the body size ("JSON: Bound the length of
the member paths"). Frame 1 is an HTTP POST (application/json) with
a 4 KB key whose object has 200 members "a":1; frame 2 is the same with
a key of 100 bytes. Every packet is built here; nothing comes from a
real network.

Usage: mkjson_pathamp.py <outdir>
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap


def post(sport, key_length, members):
    body = b'{"' + b'k' * key_length + b'":{' + b','.join([b'"a":1'] * members) + b'}}'
    return TcpFlow(sport, 80).send(
        b'POST /x HTTP/1.1\r\nHost: 192.0.2.2\r\nContent-Type: application/json\r\n'
        b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'json-pathamp.pcap'),
               [post(40001, 4096, 200), post(40002, 100, 3)])
