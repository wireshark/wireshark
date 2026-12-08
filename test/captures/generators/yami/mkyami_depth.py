#!/usr/bin/env python3
# Generates test/captures/yami_nesting_depth.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the YAMI nesting depth capture: mkyami_depth.py <outdir>.

YAMI messages to TCP port 7000 (needs -d tcp.port==7000,yami):
  - frame 4: two PDUs in one segment; the first has 31 nested parameters
    whose innermost string is longer than the PDU, the second is an
    ordinary message with 2 nested parameters (it must not be reported as
    nested too deeply);
  - frame 5: a message with 40 nested parameters (past the nesting limit)
    followed by an ordinary message in the same segment.
Writes yami_nesting_depth.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap


def name(n):
    b = n.encode()
    return struct.pack('<I', len(b)) + b + b'\0' * ((4 - len(b) % 4) % 4)


def nested(levels, inner):
    p = inner
    for _ in range(levels):
        p = name('n') + struct.pack('<II', 13, 1) + p
    return p


def pdu(hdr_params):
    hdr = struct.pack('<I', 1) + hdr_params
    body = struct.pack('<I', 0)
    payload = hdr + body
    return struct.pack('<iiii', 1, -1, len(hdr), len(payload)) + payload


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    bad_inner = name('s') + struct.pack('<II', 5, 1000) + b'abcd'   # longer than the PDU
    good_inner = name('i') + struct.pack('<Ii', 2, 42)
    ordinary = pdu(nested(2, good_inner))
    flow = TcpFlow(40000, 7000)
    frames = flow.handshake()
    frames.append(flow.send(pdu(nested(31, bad_inner)) + ordinary))
    frames.append(flow.send(pdu(nested(40, good_inner)) + ordinary))
    write_pcap(os.path.join(outdir, 'yami_nesting_depth.pcap'), frames)


if __name__ == '__main__':
    main()
