#!/usr/bin/env python3
# Generates test/captures/sflow_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""sFlow: sampled SCTP headers that leave state behind, and MPLS records.

mksflow_robust.py <outdir> writes sflow-robustness.pcap. All data is synthetic.

- Frame 1: a v5 datagram with two raw packet header records. The first holds
  an SCTP INIT with 470 nested unrecognised parameters (the nesting ends the
  dissection with an exception that used to leave the dissection depth
  raised), the second a plain SCTP INIT that must be dissected.
- Frame 2: one flow sample with four extended MPLS records: a valid one, one
  with an in label count of 1000 (more than 255), one with a valid in stack
  and an out label count of 0x40000000, and a valid one that must follow.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

AGENT = bytes([198, 51, 100, 1])
SRC, DST = '10.0.0.1', '10.0.0.2'


def nested_params(k):
    inner = b''
    for _ in range(k):
        inner = struct.pack('!HH', 0x0008, min(4 + len(inner), 0xffff)) + inner
    return inner


def init_packet(k):
    fixed = struct.pack('!IIHHI', 0x11111111, 65535, 10, 10, 1)
    value = fixed + nested_params(k)
    chunk = struct.pack('!BBH', 1, 0, 4 + len(value)) + value
    chunk += b'\0' * (-len(chunk) % 4)
    return cg.ipv4(cg.sctp(chunk, 5000, 5001, 0, checksum=False), 132, src=SRC, dst=DST)


def raw_header_record(hdr):
    body = struct.pack('!IIII', 11, len(hdr), 0, len(hdr)) + hdr    # 11 = IPv4
    body += b'\0' * (-len(hdr) % 4)
    return struct.pack('!II', 1, len(body)) + body


def mpls_record(in_labels, out_labels, in_count=None, out_count=None):
    body = struct.pack('!II', 1, 0x0a000001)                  # IPv4 next hop
    body += struct.pack('!I', len(in_labels) if in_count is None else in_count)
    body += b''.join(struct.pack('!I', x) for x in in_labels)
    if out_count != 'none':
        body += struct.pack('!I', len(out_labels) if out_count is None else out_count)
        body += b''.join(struct.pack('!I', x) for x in out_labels)
    return struct.pack('!II', 1006, len(body)) + body


def datagram(seq, records):
    recs = b''.join(records)
    fs = struct.pack('!IIIIIIII', seq, 1, 1, 1, 0, 1, 2, len(records)) + recs
    sample = struct.pack('!II', 1, len(fs)) + fs
    return struct.pack('!II4sIIII', 5, 1, AGENT, 0, seq, 1000, 1) + sample


def frame(payload):
    return cg.eth(cg.ipv4(cg.udp(payload, 6343, 6343), 17, src='198.51.100.1', dst='192.0.2.2'), 0x0800)


frames = [
    frame(datagram(1, [raw_header_record(init_packet(470)), raw_header_record(init_packet(40))])),
    frame(datagram(2, [
        mpls_record([100, 200], [300]),
        mpls_record([], [], in_count=1000, out_count='none'),
        mpls_record([7], [], out_count=0x40000000),
        mpls_record([1000, 2000, 3000], [4000, 5000]),
    ])),
]
out = sys.argv[1] if len(sys.argv) > 1 else '.'
cg.write_pcap(os.path.join(out, 'sflow-robustness.pcap'), frames)
