#!/usr/bin/env python3
# Generates test/captures/vnc_bounds.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Small VNC sessions (RFB 3.8, security None, TCP port 5900) for the data
that is inflated or reassembled: ZRLE rectangles, extended clipboard text, a
truncated ZRLE rectangle followed by more messages, a Hextile update that
arrives in many segments and a ClientCutText split over two segments.

Usage: mkvnc_bounds.py <outdir>
Writes vnc-bounds.pcap into the output directory. Everything is synthetic:
four TCP connections between 192.0.2.1 and 192.0.2.2.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

import capgen


class Session:
    """One RFB connection; frames collect in the list given to it."""

    def __init__(self, frames, cport):
        self.frames = frames
        self.flow = capgen.TcpFlow(cport, 5900, isn_c=1000, isn_s=5000)
        self.frames += self.flow.handshake()

    def s2c(self, data, seg=None):
        for i in range(0, len(data), seg or len(data)):
            self.frames.append(self.flow.recv(data[i:i + (seg or len(data))]))

    def c2s(self, data, seg=None):
        for i in range(0, len(data), seg or len(data)):
            self.frames.append(self.flow.send(data[i:i + (seg or len(data))]))

    def start(self):
        self.s2c(b'RFB 003.008\n')
        self.c2s(b'RFB 003.008\n')
        self.s2c(bytes([1, 1]))             # one security type: None
        self.c2s(bytes([1]))                # the client selects None
        self.s2c(struct.pack('!I', 0))      # SecurityResult OK
        self.c2s(bytes([1]))                # ClientInit shared
        name = b'test'
        pf = struct.pack('!BBBBHHHBBB3x', 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
        self.s2c(struct.pack('!HH', 640, 480) + pf + struct.pack('!I', len(name)) + name)


def update(rects):
    return struct.pack('!BBH', 0, 0, len(rects)) + b''.join(rects)


def zrle_rect(x, y, w, h, raw):
    z = zlib.compress(raw)
    return struct.pack('!HHHHiI', x, y, w, h, 16, len(z)) + z


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    fr = []

    # 1: ZRLE rectangles (raw tile, then a solid colour tile) and an
    # extended clipboard: both are inflated with a limit that these small
    # messages stay below
    s = Session(fr, 40001)
    s.start()
    raw = b'\x00' + bytes(range(256)) * 4           # one 16x16 raw tile of 4 octet pixels
    solid = b'\x01' + b'\x10\x20\x30\x00'           # one solid colour tile
    s.s2c(update([zrle_rect(0, 0, 16, 16, raw), zrle_rect(16, 0, 16, 16, solid)]))
    s.c2s(struct.pack('!BBHI', 2, 0, 1, 0xC0A1E5CE))        # SetEncodings: extended clipboard
    body = struct.pack('!I', 0x10000001) + zlib.compress(struct.pack('!I', 12) + b'clip text\x00\x00\x00')
    s.c2s(struct.pack('!B3xi', 6, -len(body)) + body)       # ClientCutText, extended
    s.c2s(struct.pack('!BBH', 2, 0, 0))                     # SetEncodings with none

    # 2: a ZRLE rectangle whose raw tile is longer than the inflated data,
    # sent in two segments, then three Bell messages that must still decode
    s = Session(fr, 40002)
    s.start()
    s.s2c(update([zrle_rect(0, 0, 64, 64, b'\x00' + b'\x07' * 10)]), 40)
    for _ in range(3):
        s.s2c(b'\x02')

    # 3: a Hextile update of 4x4 tiles (one octet each) in segments of 8
    # octets, then a Bell message
    s = Session(fr, 40003)
    s.start()
    rect = struct.pack('!HHHHi', 0, 0, 64, 64, 5)
    s.s2c(update([rect]) + b'\x00' * 16, 8)
    s.s2c(b'\x02')

    # 4: a ClientCutText of 3000 octets in segments of 1460, then SetEncodings
    s = Session(fr, 40004)
    s.start()
    text = b'ClientCutText ' * 215
    s.c2s(struct.pack('!B3xI', 6, len(text)) + text, 1460)
    s.c2s(struct.pack('!BBH', 2, 0, 0))

    capgen.write_pcap(os.path.join(out, 'vnc-bounds.pcap'), fr)
    print(f'vnc-bounds.pcap: {len(fr)} frames')


if __name__ == '__main__':
    main()
