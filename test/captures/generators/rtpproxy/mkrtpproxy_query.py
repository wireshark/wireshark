#!/usr/bin/env python3
# Generates test/captures/rtpproxy_query.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RTPproxy (UDP port 22222): statistics queries and state kept per pass.

  frame 1       "Q" query with the counters ttl, npkts_ina and nrelayed
  frame 2       its reply (three values), decoded as the reply to the query
  frames 3-42   40 more packets with the cookie of the query: the query
                has its reply, so they are not decoded as replies
  frame 43      "Q" query without a counter list (default counters)
  frame 44      its reply with the five default counters
  frames 45-46  a query with two counters and its reply (two values)
  frames 47-50  the "d" modifier with the value 0 (not a dynamic payload
                type) must not take over RTP payload type 0: an offer, its
                reply, an RTP packet for the address in the reply, then the
                command with the "d" modifier
Usage: mkrtpproxy_query.py <outdir>; writes rtpproxy-query.pcap (committed
gzipped as rtpproxy_query.pcap.gz).
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap

C, P = '192.0.2.1', '192.0.2.2'


def pkt(src, dst, sport, dport, payload):
    return eth(ipv4(udp(payload, sport, dport), 17, src, dst), 0x0800)


def req(data):
    return pkt(C, P, 5060, 22222, data)


def rep(data):
    return pkt(P, C, 22222, 5060, data)


def main(outd):
    f = [req(b'c1 Q call1 tag1 tag2 ttl npkts_ina nrelayed\n'),
         rep(b'c1 600 12 11\n')]
    f += [rep(b'c1 %d\n' % (i + 1)) for i in range(40)]
    f += [req(b'c2 Q call2 tag1 tag2\n'),
          rep(b'c2 600 12 11 1 0\n')]
    f += [req(b'c3 Q call3 tag1 tag2 ttl npkts_ina\n'),
          rep(b'c3 600 12\n')]
    f += [req(b'c4 U call4 192.0.2.9 4000 tag3\n'),
          rep(b'c4 30000 192.0.2.50\n'),
          pkt('192.0.2.60', '192.0.2.50', 40000, 30000,
              struct.pack('!BBHII', 0x80, 0, 1, 160, 0x11223344) + b'\xff' * 160),
          req(b'c5 Ud0 call5 192.0.2.9 4002 tag5\n')]
    write_pcap(os.path.join(outd, 'rtpproxy-query.pcap'), f)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
