#!/usr/bin/env python3
# Generates test/captures/cops_matching.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the request/response matching of the COPS
dissector (packet-cops.c).

A request is kept in a per-handle list and a response looks for the
request it answers. A Keep-Alive (8 octets) and an Open or Client-Accept
may have a null handle, so any number of unanswered requests can pile up
under one handle. The dissector searches only the most recent 256
requests of a handle, and keeps the match of each PDU in the frame so
that a second pass does not search again.

Usage: mkcops_matching.py <output directory>

Writes cops-matching.pcap (TCP port 3288, one message per segment unless
noted, 1 second between frames):
   1  KA (unsolicited, null handle)
   2  KA (solicited, from the PDP): answers frame 1
   3  OPN (null handle)
   4  CAT: answers frame 3
   5  OPN (null handle), never answered in the window
   6  150 KA in one segment
   7  150 KA in one segment (the list now holds 305 requests)
   8  CAT: frame 5 is older than the most recent 256 requests, no match
   9  KA (solicited): answers the first KA still pending (frame 6)
  10  REQ with handle 0x101
  11  DEC (solicited) with handle 0x101: answers frame 10
  12  REQ with a null handle (not matched: only KA, OPN, CAT, CC, SSQ and
      SSC may have one)
  13  DEC (solicited) with a null handle: not matched
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, tcp, write_pcap, MAC_A, MAC_B  # noqa: E402

PEP = '192.0.2.1'
PDP = '192.0.2.2'
KA, OPN, CAT, REQ, DEC = 9, 6, 7, 1, 2


def cops(op, flags=0, handle=None):
    body = b''
    if handle is not None:
        body = struct.pack('>HBBI', 8, 1, 1, handle)
    return struct.pack('>BBHI', 0x10 | flags, op, 1, 8 + len(body)) + body


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    seq = {PEP: 1000, PDP: 5000}
    frames = []

    def send(src, payload):
        dst = PDP if src == PEP else PEP
        sport, dport = (40000, 3288) if src == PEP else (3288, 40000)
        seg = tcp(payload, sport, dport, seq[src], seq[dst], src=src, dst=dst)
        seq[src] += len(payload)
        macs = (MAC_A, MAC_B) if src == PEP else (MAC_B, MAC_A)
        frames.append(eth(ipv4(seg, 6, src, dst, ident=len(frames) + 1), 0x0800,
                          dst=macs[1], src=macs[0]))

    send(PEP, cops(KA))
    send(PDP, cops(KA, 1))
    send(PEP, cops(OPN))
    send(PDP, cops(CAT))
    send(PEP, cops(OPN))
    send(PEP, cops(KA) * 150)
    send(PEP, cops(KA) * 150)
    send(PDP, cops(CAT))
    send(PDP, cops(KA, 1))
    send(PEP, cops(REQ, handle=0x101))
    send(PDP, cops(DEC, 1, handle=0x101))
    send(PEP, cops(REQ))
    send(PDP, cops(DEC, 1))
    write_pcap(os.path.join(out, 'cops-matching.pcap'), frames)


if __name__ == '__main__':
    main()
