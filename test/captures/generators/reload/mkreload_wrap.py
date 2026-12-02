#!/usr/bin/env python3
# Generates test/captures/reload_wrap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RELOAD (TCP port 6084) messages whose lengths wrap when they are summed.

  frame 1  AttachReq with 3 ICE candidates that declare 0xffff bytes of ICE
           extensions each (9 + 2 + 0xffff wraps to 10 in 16 bits)
  frame 2  FetchAns with 3 KindData entries with a values length of
           0xfffffff8 (16 + 0xfffffff8 wraps to 8 in 32 bits)
  frame 3  a normal AttachReq with one candidate, for reference
Each frame is one RELOAD frame in one TCP segment on a connection of its own.
Usage: mkreload_wrap.py <outdir>; writes reload-wrap.pcap (committed
gzipped as reload_wrap.pcap.gz).
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, tcp, write_pcap


def security_block():
    # no certificates, a signature of 8 bytes that is not a real signature
    ident = b'\x02\x04' + bytes(range(4))
    return (struct.pack('!H', 0) + bytes([2, 1, 1]) + struct.pack('!H', len(ident)) + ident +
            struct.pack('!H', 8) + b'\xaa' * 8)


def reload_frame(msg_type, body):
    contents = (struct.pack('!HI', msg_type, len(body)) + body + struct.pack('!I', 0) +
                security_block())
    total = 38 + len(contents)
    fwd = struct.pack('!IIHBBIIQIHHH', 0xd2454c4f, 1, 1, 1, 64, 0, total,
                      0x1122334455667788, 0, 0, 0, 0)
    msg = fwd + contents
    return bytes([0x80]) + struct.pack('!I', 1) + struct.pack('!I', len(msg))[1:] + msg


def attach_req(candidates):
    # ufrag, password, role (empty), candidates, send_update
    return b'\x00\x00\x00' + struct.pack('!H', len(candidates)) + candidates + b'\xff'


def main(outd):
    # One IceCandidate has a period of 10 bytes: its last byte is the high
    # byte of the extension length, the next candidate's type is the low byte
    cand = bytes([0xff,            # IpAddressPort type (unknown)
                  0x00,            # IpAddressPort length 0
                  0x00,            # OverlayLink
                  0x00,            # foundation length 0
                  0x06, 0, 0, 0,   # priority
                  0x00,            # candidate type 0
                  0xff])           # iceextensions_length high byte
    # IPv4 address and port, OverlayLink, no foundation, priority 100,
    # candidate type host, no extensions
    good = bytes([0x01, 0x06, 192, 0, 2, 9, 0x0f, 0xa0, 0x01, 0x00, 0, 0, 0, 100, 0x00, 0x00, 0x00])
    unit = struct.pack('!II', 4, 0xfffffff8)
    n = 3
    kind_responses = struct.pack('!I', 8 * n) + unit * n
    frames = []
    for i, data in enumerate((reload_frame(3, attach_req(cand * n)),
                              reload_frame(10, kind_responses),
                              reload_frame(3, attach_req(good)))):
        seg = tcp(data, 40000 + i, 6084, seq=1000, ack=1, src='192.0.2.1', dst='192.0.2.2')
        frames.append(eth(ipv4(seg, 6, '192.0.2.1', '192.0.2.2', ident=i + 1), 0x0800))
    write_pcap(os.path.join(outd, 'reload-wrap.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
