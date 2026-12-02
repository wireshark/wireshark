#!/usr/bin/env python3
# Generates test/captures/roughtime_tags.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Roughtime over UDP port 2002:
#   frame 1  request with an empty VER tag and a NONC tag
#   frame 2  request with an INDX tag of 8 octets (it has 4)
#   frame 3  Google format (no ROUGHTIM header) response with RADI
#            0xffffffff microseconds, which does not fit nanoseconds in 32 bits
# The empty VER and the long INDX are shown as expert info (they used to
# raise a malformed packet exception that stopped the dissection) and the
# RADI gives the lower and upper time bounds 4294.967295 seconds around
# the midpoint (the lower bound used to be later than the upper bound).
# usage: mkroughtime_tags.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import IP4_A, IP4_B, eth, ipv4, udp, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def msg(tags):
    offs = []
    o = 0
    vals = b''
    for t, v in tags:
        offs.append(o)
        o += len(v)
        vals += v
    return (struct.pack('<I', len(tags)) + b''.join(struct.pack('<I', x) for x in offs[1:])
            + b''.join(struct.pack('<I', t) for t, _ in tags) + vals)


def frame(sport, m, google=False):
    pdu = m if google else b'ROUGHTIM' + struct.pack('<I', len(m)) + m
    return eth(ipv4(udp(pdu, sport, 2002, IP4_A, IP4_B), 17, IP4_A, IP4_B), 0x0800)


ver_empty = msg([(0x00524556, b''), (0x434E4F4E, b'\x00' * 32)])          # VER (empty), NONC
indx_long = msg([(0x434E4F4E, b'\x00' * 32), (0x58444E49, b'\x00' * 8)])   # NONC, INDX (8)
radi = msg([(0x49444152, struct.pack('<I', 0xffffffff)),                   # RADI, MIDP
            (0x5044494D, struct.pack('<Q', 1700000000 * 1000000))])
path = os.path.join(out, 'roughtime_tags.pcap')
write_pcap(path, [frame(40000, ver_empty), frame(40001, indx_long), frame(40002, radi, google=True)])
with open(path, "rb") as f:
    data = f.read()
with open(path + ".gz", "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
