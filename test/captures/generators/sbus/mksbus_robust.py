#!/usr/bin/env python3
# Generates test/captures/sbus_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""S-Bus: request/response matching with colliding hash keys, and a retry.

Usage: mksbus_robust.py <outdir>   (writes sbus-robust.pcap)

Frames 1-8: eight Read register requests, each from its own UDP source port
(its own conversation) with the sequence number 200 - n, so the sum of
conversation index and sequence number is the same for all of them.  Frames
9-16: the responses in reverse order, each from the port of its request.
Frames 17-19: a request, the same request again (a retry) and its response.
Everything is synthetic.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from c17lib import Cap
from mksbus import Stream, media_req, req, rsp


def build(out):
    c = Cap(1)
    streams = [Stream(c, sport=41000 + n) for n in range(8)]
    for n, s in enumerate(streams):
        s.to_plc(req(200 - n, 0x06, media_req(0x06, 1, 0x10)))
    for n in reversed(range(8)):
        streams[n].from_plc(rsp(200 - n, bytes([0, n, 0, 1])))
    s = Stream(c, sport=42000)
    s.to_plc(req(5, 0x06, media_req(0x06, 1, 0x10)))
    s.to_plc(req(5, 0x06, media_req(0x06, 1, 0x10)))
    s.from_plc(rsp(5, bytes([0, 0, 0, 1])))
    c.write(os.path.join(out, 'sbus-robust.pcap'))


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
