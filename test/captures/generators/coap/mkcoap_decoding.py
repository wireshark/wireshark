#!/usr/bin/env python3
# Generates test/captures/coap_decoding.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the decoding fixes of the CoAP dissector
(packet-coap.c).

The capture holds:
  1. a NON 2.05 response whose token and message ID match a request that
     only follows it (frame 2): the request/response state of the second
     pass must not change what the first pass showed
  2. the matching CON GET request
  3. a response with a Size2 option of 1024
  4. a response with Content-Format 18 (application/cose; cose-type=
     "cose-sign1") and an untagged COSE_Sign1 [h'', {}, h'AB', h'CD']

Usage: mkcoap_decoding.py <output directory>

Writes coap-decoding.pcap (committed as coap_decoding.pcap.gz).
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap  # noqa: E402

C = '192.0.2.1'
S = '192.0.2.2'
TOK = b'\x11\x22'


def coap(ttype, code, mid, token, opts, payload=b''):
    hdr = struct.pack('!BBH', 0x40 | (ttype << 4) | len(token), code, mid) + token
    body = b''
    last = 0
    for num, val in opts:
        d = num - last
        last = num
        assert len(val) < 13 and d < 269
        if d < 13:
            body += bytes([(d << 4) | len(val)]) + val
        else:
            body += bytes([(13 << 4) | len(val), d - 13]) + val
    if payload:
        body += b'\xff' + payload
    return hdr + body


def frame(src, dst, sport, dport, msg):
    return eth(ipv4(udp(msg, sport, dport, src, dst), 17, src=src, dst=dst), 0x0800)


def frames():
    return [
        frame(S, C, 5683, 40000, coap(1, 69, 0x1234, TOK, [], b'hello')),
        frame(C, S, 40000, 5683, coap(0, 1, 0x1234, TOK, [(11, b'x')])),
        frame(S, C, 5683, 40001,
              coap(2, 69, 0x2000, b'\x33', [(28, struct.pack('!H', 1024))])),
        frame(S, C, 5683, 40002,
              coap(2, 69, 0x2001, b'\x44', [(12, b'\x12')],
                   bytes.fromhex('8440a041ab41cd'))),
    ]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    write_pcap(os.path.join(out, 'coap-decoding.pcap'), frames())


if __name__ == '__main__':
    main()
