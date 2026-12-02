#!/usr/bin/env python3
# Generates test/captures/rtcp_lengths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RTCP packets whose length fields do not fit (UDP, found by the heuristic).

  frame 1   APP "MCPT" Floor Deny with 12 Reject Cause fields of length 1
            (the Reject Phrase would have a negative length)
  frame 2   the same with a Reject Cause of length 2 (no phrase, no error)
  frames 3-6 SR, APP, RSI and RR packets shorter than the fixed part of
            their type (the RSI follows an empty RR)
  frames 7-8 PSFB packets with a length field of 0 and 1
  frame 9   (after an empty RR) XR with a block whose length exceeds the packet
Usage: mkrtcp_lengths.py <outdir>; writes rtcp-lengths.pcap (committed
gzipped as rtcp_lengths.pcap.gz).
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap

SSRC = struct.pack('>I', 0x01020304)
RR = struct.pack('>BBH', 0x80, 201, 1) + SSRC      # empty receiver report


def rtcp(count, pt, body, length_words=None):
    if length_words is None:
        length_words = (4 + len(body)) // 4 - 1
    return struct.pack('>BBH', 0x80 | count, pt, length_words) + body


def frame(data):
    return eth(ipv4(udp(data, 50001, 50003), 17, '192.0.2.1', '192.0.2.2'), 0x0800)


def mcpt(reject_len):
    # 12 Reject Cause fields of the given length, subtype 3. The cause takes
    # 2 bytes; a length of 1 is padded with one byte, a length of 2 with two
    pad = b'\x00' * (-(2 + reject_len) % 4)
    body = SSRC + b'MCPT' + (b'\x02' + bytes([reject_len]) + b'\x01\x01' + pad) * 12
    return rtcp(3, 204, body)


def main(outd):
    f = [mcpt(1), mcpt(2)]
    f.append(rtcp(0, 200, b'', 0))                              # SR, header only
    f.append(rtcp(0, 204, b'', 0))                              # APP, header only
    f.append(RR + rtcp(0, 209, SSRC, 1))                          # RSI, 8 bytes
    f.append(rtcp(0, 201, b'', 0))                              # RR, header only
    f.append(rtcp(1, 206, b'', 0) + SSRC + SSRC + b'\x00' * 8)  # PSFB, length 0
    f.append(rtcp(1, 206, b'', 1) + SSRC + SSRC + b'\x00' * 8)  # PSFB, length 1
    f.append(RR + rtcp(0, 207, SSRC + struct.pack('>BBH', 1, 0, 0xffff) + b'\x00' * 8))
    write_pcap(os.path.join(outd, 'rtcp-lengths.pcap'), [frame(x) for x in f])


main(sys.argv[1] if len(sys.argv) > 1 else '.')
