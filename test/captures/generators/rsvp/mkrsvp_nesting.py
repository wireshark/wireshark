#!/usr/bin/env python3
# Generates test/captures/rsvp_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RSVP messages (raw IPv4, protocol 46) with nesting that RFC 2961 and
# RFC 4920 do not allow:
#   frame 1  a BUNDLE that holds a valid PATH and a BUNDLE nested 520 times
#   frame 2  an IF_ID HOP object whose NODE_EXCLUSIONS TLV nests another
#            NODE_EXCLUSIONS TLV 520 times
#   frame 3  the same with a single exclusion TLV (valid) for comparison
#   frames 4-6 IF_ID HOP objects whose ERROR_STRING TLV has a length of 1,
#            2 and 3, shorter than the TLV header
# Usage: mkrsvp_nesting.py <outdir>; writes rsvp-nesting.pcap (committed
# gzipped as rsvp_nesting.pcap.gz).
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, write_pcap

DEPTH = 520


def hdr(mtype, length):
    return struct.pack('!BBHBBH', 0x10, mtype, 0, 64, 0, length)


def frame(msg):
    return eth(ipv4(msg, 46), 0x0800)


def path_with_hop(tlvs):
    # PATH message with one IPv4 IF_ID RSVP_HOP object (class 3, C-Type 3)
    hop = struct.pack('!HBB4sI', 12 + len(tlvs), 3, 3, bytes([192, 0, 2, 1]), 1) + tlvs
    return hdr(1, 8 + len(hop)) + hop


def main(outd):
    frames = []
    # BUNDLE: a PATH, then a BUNDLE that contains BUNDLEs
    inner = hdr(1, 8)
    for _ in range(DEPTH):
        inner = hdr(12, 8 + len(inner)) + inner
    first = hdr(1, 8)
    frames.append(frame(hdr(12, 8 + len(first) + len(inner)) + first + inner))
    # NODE_EXCLUSIONS inside NODE_EXCLUSIONS
    tlv = struct.pack('!HH4s', 1, 8, bytes([192, 0, 2, 9]))      # IPv4 TLV
    single = struct.pack('!HH', 26, 4 + len(tlv)) + tlv
    for _ in range(DEPTH):
        tlv = struct.pack('!HH', 26, 4 + len(tlv)) + tlv
    frames.append(frame(path_with_hop(tlv)))
    frames.append(frame(path_with_hop(single)))
    # ERROR_STRING TLV (516) shorter than its 4 byte header
    for n in (1, 2, 3):
        frames.append(frame(path_with_hop(struct.pack('!HH', 516, n) + b'abcd')))
    write_pcap(os.path.join(outd, 'rsvp-nesting.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
