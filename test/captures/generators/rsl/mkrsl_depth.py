#!/usr/bin/env python3
# Generates test/captures/rsl_depth_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RSL (GSM A-bis, 3GPP TS 48.058): an ERROR REPORT whose Erroneous Message
# IE nests another ERROR REPORT, which nests a third and a fourth one. The
# innermost message is a truncated RLL DATA REQUEST that raises an
# exception, so the dissection of the whole message is cut short after the
# dissection depth was raised four times. One TCP segment to the IPA port
# 3003 holds 150 such PDUs followed by a valid ERROR REPORT;
# tcp_dissect_pdus() dissects them one after the other, so a depth that is
# not given back by each failing message adds up to the depth limit (500).
# Usage: mkrsl_depth.py <outdir>; writes rsl-depth-leak.pcap (committed gzipped
# as rsl_depth_leak.pcap.gz).
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, tcp, write_pcap


def wrap(m):
    # TRX management discriminator, ERROR REPORT, Cause IE, Erroneous Message IE
    return b'\x10\x1c' + b'\x1a\x01\x00' + b'\x26' + bytes([len(m)]) + m


def ipa(rsl):
    # IPA header: length, stream id 0 (RSL)
    return struct.pack('!HB', len(rsl), 0x00) + rsl


def main(outd):
    msg = b'\x02\x01'          # RLL DATA REQUEST, channel number missing
    for _ in range(3):
        msg = wrap(msg)
    good = b'\x10\x1c' + b'\x1a\x01\x00'     # ERROR REPORT with a Cause only
    data = ipa(msg) * 150 + ipa(good)
    src, dst = '192.0.2.11', '192.0.2.1'
    frames = []
    for i, (flags, payload) in enumerate(((0x02, b''), (0x18, data))):
        seg = tcp(payload, 40000, 3003, seq=1000 + (i and 1), ack=0, flags=flags,
                  src=src, dst=dst)
        frames.append(eth(ipv4(seg, 6, src, dst, ident=i + 1), 0x0800))
    write_pcap(os.path.join(outd, 'rsl-depth-leak.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
