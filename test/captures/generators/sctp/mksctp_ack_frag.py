#!/usr/bin/env python3
# Generates test/captures/sctp_ack_frag.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SCTP: fragment reassembly with colliding old hash keys, and TSN acks.

mksctp_ack_frag.py <outdir> writes sctp-ack-frag.pcap. All data is synthetic.

- Frames 1-4: DATA chunks with TSN 1000-1007 and two SACKs. The first has
  a cumulative ack below all TSNs and two gap ack blocks; the second has a
  cumulative ack inside the data and one gap ack block, so that the
  TSNs acked by the cumulative ack and by the gap block share a frame.
- Frames 5-10: three messages of two fragments each on two streams where the
  stream id equals the stream sequence number (the key fields that the old
  XOR hash could not tell apart): stream 1 SSN 1, stream 2 SSN 2, stream 0
  SSN 0. Stream 1 and 2 fragments are in separate frames and interleaved.
- Frame 11 and 12: a SACK with a gap ack block of 4 TSNs repeated so that
  it overlaps itself (the repeated blocks are not tracked again).
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

A, B = '192.0.2.1', '192.0.2.2'
VA, VB = 0x0a0a0a0a, 0x0b0b0b0b
PA, PB = 5000, 5001


def a2b(chunks):
    return cg.eth(cg.ipv4(cg.sctp(chunks, PA, PB, VB), 132, src=A, dst=B), 0x0800)


def b2a(chunks):
    return cg.eth(cg.ipv4(cg.sctp(chunks, PB, PA, VA), 132, src=B, dst=A), 0x0800,
                  dst=cg.MAC_A, src=cg.MAC_B)


def data(tsn, sid=0, ssn=0, flags=0x03, payload=b'DATA'):
    return cg.sctp_data(payload, tsn, 0, sid=sid, ssn=ssn, flags=flags)


def sack(cum, blocks):
    v = struct.pack('!IIHH', cum, 65535, len(blocks), 0)
    v += b''.join(struct.pack('!HH', s, e) for s, e in blocks)
    return struct.pack('!BBH', 3, 0, 4 + len(v)) + v


import struct

frames = []
# frames 1-4: acks
frames.append(a2b(b''.join(data(t) for t in range(1000, 1005))))
frames.append(b2a(sack(999, [(1, 2), (4, 5)])))          # acks 1000-1001, 1003-1004
frames.append(a2b(b''.join(data(t) for t in range(1005, 1008))))
frames.append(b2a(sack(1002, [(3, 4)])))                 # cum acks 1002, gap acks 1005-1006
# frames 5-10: fragments
frames.append(a2b(data(1008, 1, 1, 0x02, b'one-a ')))
frames.append(a2b(data(1010, 2, 2, 0x02, b'two-a ')))
frames.append(a2b(data(1009, 1, 1, 0x01, b'one-b')))
frames.append(a2b(data(1011, 2, 2, 0x01, b'two-b')))
frames.append(a2b(data(1012, 0, 0, 0x02, b'zero-a ')))
frames.append(a2b(data(1013, 0, 0, 0x01, b'zero-b')))
# frames 11-12: overlapping gap blocks in one SACK
frames.append(a2b(b''.join(data(t) for t in range(1014, 1022))))
frames.append(b2a(sack(1013, [(1, 4), (1, 4), (2, 3), (6, 8)])))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
cg.write_pcap(os.path.join(out, 'sctp-ack-frag.pcap'), frames)
