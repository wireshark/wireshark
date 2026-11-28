#!/usr/bin/env python3
# Generates test/captures/couchbase_flex_frames.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small Couchbase capture with flexible framing extras and
XATTR lengths that do not fit.

Each PDU is on its own TCP connection (client port 52000 + frame number
- 1), so that a PDU that is not dissected completely does not affect the
next one. Uses the helpers of mkcouchbase.py.

Usage: mkcouchbase_flex.py <output directory>

Writes couchbase-flex-frames.pcap:
  1  GET request with a flexible frame whose escaped length is longer
     than the extras
  2  flex section of one octet whose tag is an id escape (header needs 2)
  3  flex section of one octet whose tag is a length escape (header needs 2)
  4  an escaped id frame (id 16, no data) followed by an unescaped frame:
     the second frame is shown with the plain id field
  5  an escaped length frame of 16 octets
  6  the reserved tag 0xFF
  7  DCP mutation whose XATTR length is longer than the value
  8  DCP mutation with an XATTR pair longer than the XATTR section
  9  DCP mutation with a valid XATTR section
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkcouchbase as m  # noqa: E402


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    n = [0]

    def one(p):
        m.Conn(frames, cport=52000 + n[0]).send(True, p)
        n[0] += 1

    key = m.ckey(8, b'doc1')
    one(m.req(0x00, key, magic=0x08, flex=b'\x4f\x30'))
    one(m.req(0x00, key, magic=0x08, flex=b'\xf0'))
    one(m.req(0x00, key, magic=0x08, flex=b'\x1f'))
    one(m.req(0x00, key, magic=0x08, flex=b'\xf0\x01' + m.flex_frame(2, b'\x00')))
    one(m.req(0x00, key, magic=0x08, flex=b'\x1f\x01' + b'\x00' * 16))
    one(m.req(0x00, key, magic=0x08, flex=b'\xff'))
    ext = m.q(1, 1) + m.i(0, 0, 0) + struct.pack('>HB', 0, 0)
    one(m.req(0x57, key, extras=ext, value=m.i(0xffffffff) + b'body', dt=4, vb=3))
    pair = b'_sync\0{"a":1}\0'
    one(m.req(0x57, key, extras=ext,
              value=m.i(4 + len(pair)) + m.i(len(pair) + 20) + pair + b'body', dt=4, vb=3))
    one(m.req(0x57, key, extras=ext, value=m.xattrs([(b'_sync', b'{"a":1}')], b'body'),
              dt=4, vb=3))
    m.write_pcap(os.path.join(outdir, 'couchbase-flex-frames.pcap'), frames)
    print('frames', len(frames))


if __name__ == '__main__':
    main()
