#!/usr/bin/env python3
# Generates test/captures/netflow_tmpl_trunc.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IPFIX templates that are truncated: the field count says more fields than
the packet holds. The dissector used to allocate the field arrays in file
scope from the count before it read the fields, and leaked them for every
truncated template ("NetFlow: Do not allocate templates for more fields
than the packet holds"). Such a template is not cached now, so a data set
that uses it has no template, while a valid template (also with the same ID
and sent later) is cached and decodes.

Usage: mknetflow_tmpl_trunc.py [<output directory>]

Writes netflow-tmpl-trunc.pcap (192.0.2.1 -> 192.0.2.2, IPFIX port 4739):
  1  UDP: template 256 (3 fields) and a data set (valid)
  2  UDP: template 257 with 50 fields but only 2 present (truncated)
  3  UDP: template 257 again, valid, and a data set (decodes)
  4  UDP: template 261 with 50 fields but only 2 present (truncated)
  5  UDP: a data set for template 261 (no template)
  6  UDP: options template 258 with 3 scope and 60 option fields claimed
     but none present (truncated)
  7  UDP: a data set for template 258 (no template)
  8  UDP: options template 259 (valid) and its data set
  9  UDP: a data set for template 256 (cached by frame 1)
  10-12  TCP handshake
  13 TCP: the truncated options template 262, a data set for it, a
     valid template 260 and a data set for it, as four IPFIX messages in
     one segment
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import TcpFlow, eth, ipv4, udp, write_pcap

SRC = '192.0.2.1'
DST = '192.0.2.2'

F_SRC = struct.pack('!HH', 8, 4)      # sourceIPv4Address
F_DST = struct.pack('!HH', 12, 4)     # destinationIPv4Address
F_PKT = struct.pack('!HH', 2, 8)      # packetDeltaCount


def set_(sid, content):
    return struct.pack('!HH', sid, 4 + len(content)) + content


def msg(sets, seq):
    body = b''.join(sets)
    return struct.pack('!HHIII', 10, 16 + len(body), 1700000000 + seq, seq, 1) + body


def tmpl(tid, fields):
    return struct.pack('!HH', tid, len(fields)) + b''.join(fields)


def data3(a, b, n):
    return bytes(a) + bytes(b) + struct.pack('!Q', n)


def udp_frame(payload, sport=40001):
    return eth(ipv4(udp(payload, sport, 4739, SRC, DST), 17, src=SRC, dst=DST), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    seq = 0

    def add(*sets):
        nonlocal seq
        seq += 1
        return msg(sets, seq)

    frames.append(udp_frame(add(set_(2, tmpl(256, [F_SRC, F_DST, F_PKT])),
                                set_(256, data3((10, 0, 0, 1), (10, 0, 0, 2), 1234)))))
    frames.append(udp_frame(add(set_(2, struct.pack('!HH', 257, 50) + F_SRC + F_PKT))))
    frames.append(udp_frame(add(set_(2, tmpl(257, [F_SRC, F_PKT])),
                                set_(257, bytes((10, 0, 0, 4)) + struct.pack('!Q', 4321)))))
    frames.append(udp_frame(add(set_(2, struct.pack('!HH', 261, 50) + F_SRC + F_PKT))))
    frames.append(udp_frame(add(set_(261, bytes((10, 0, 0, 3)) + struct.pack('!Q', 77)))))
    frames.append(udp_frame(add(set_(3, struct.pack('!HHH', 258, 63, 3)))))
    frames.append(udp_frame(add(set_(258, struct.pack('!II', 7, 99)))))
    od = struct.pack('!HHH', 259, 2, 1) + struct.pack('!HH', 149, 4) + struct.pack('!HH', 34, 4)
    frames.append(udp_frame(add(set_(3, od), set_(259, struct.pack('!II', 7, 99)))))
    frames.append(udp_frame(add(set_(256, data3((10, 0, 0, 5), (10, 0, 0, 6), 5555)))))

    flow = TcpFlow(sport=40100, dport=4739, isn_c=1000)
    payload = b''.join([
        add(set_(3, struct.pack('!HHH', 262, 120, 60))),
        add(set_(262, struct.pack('!II', 8, 100))),
        add(set_(2, tmpl(260, [F_SRC, F_PKT])), set_(260, bytes((10, 0, 0, 7)) + struct.pack('!Q', 9))),
        add(set_(260, bytes((10, 0, 0, 8)) + struct.pack('!Q', 10))),
    ])
    frames += flow.handshake()
    frames.append(flow.send(payload))
    write_pcap(os.path.join(outdir, 'netflow-tmpl-trunc.pcap'), frames)


main()
