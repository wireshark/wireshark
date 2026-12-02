#!/usr/bin/env python3
# Generates test/captures/rdpudp_empty_data.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RDPUDP2 DATA packets whose header ends at the end of the datagram (no
# payload, no stored partial TLS record for the channel sequence number),
# followed by a DATA packet with a payload.  Frames 1-2 are a version 1
# SYN and SYN+ACK with SYNEX version 0x101, which switch the conversation
# to RDPUDP2.  Usage: mkrdpudp_empty.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rdplib import Cap, udp

OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else '.'
SYN, ACK, SYNEX = 1, 4, 0x1000


def v1(flags, body):
    return struct.pack('>IHH', 0xffffffff, 64, flags) + body


def v2(raw):
    b = bytearray(raw)
    b[0], b[7] = b[7], b[0]          # the wire format swaps bytes 0 and 7
    return bytes(b)


def build():
    syn = struct.pack('>IHH', 1000, 1232, 1232)
    synex = struct.pack('>HH', 1, 0x101) + bytes(32)
    cap = Cap()
    udp(cap, True, v1(SYN | SYNEX, syn + synex))
    udp(cap, False, v1(SYN | ACK | SYNEX, syn + synex))
    # prefix (Data), flags DATA|OVERHEAD, overhead size, data seq, channel seq
    for seq in (1, 2):
        pkt = bytes([0x00]) + struct.pack('<H', 0x0004 | 0x0040) + b'\x00' + struct.pack('<HH', seq, seq)
        udp(cap, False, v2(pkt))
    udp(cap, False, v2(pkt + b'abc'))
    cap.write(os.path.join(OUT, 'rdpudp_empty_data.pcapng'))


if __name__ == '__main__':
    build()
