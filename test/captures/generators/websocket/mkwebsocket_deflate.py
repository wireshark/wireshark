#!/usr/bin/env python3
# Generates test/captures/websocket_deflate_msgs.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""A WebSocket connection with permessage-deflate: compressed text messages
(with context takeover), a segment with many tiny compressed messages and a
segment in which two fragmented messages start and complete.

Usage: mkwebsocket_deflate.py <outdir>
Writes websocket-deflate-msgs.pcap into the output directory. Everything is
synthetic: one TCP connection between 192.0.2.1 and 192.0.2.2, port 80.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

import capgen

REQ = (b'GET /chat HTTP/1.1\r\nHost: example.invalid\r\nUpgrade: websocket\r\n'
       b'Connection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n'
       b'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n')
RSP = (b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
       b'Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n'
       b'Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n')


def ws_frame(payload, opcode=1, fin=True, rsv1=False):
    b0 = (0x80 if fin else 0) | (0x40 if rsv1 else 0) | opcode
    n = len(payload)
    if n < 126:
        hdr = bytes([b0, n])
    else:
        hdr = bytes([b0, 126]) + struct.pack('>H', n)
    return hdr + payload


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    flow = capgen.TcpFlow(40000, 80)
    fr = flow.handshake()
    fr.append(flow.send(REQ))
    fr.append(flow.recv(RSP))
    # 1-3: three compressed text messages, one frame each, one deflate
    # stream with context takeover (the later ones refer to the earlier)
    z = zlib.compressobj(9, zlib.DEFLATED, -15)
    for i in range(3):
        plain = (f'compressed message number {i + 1}: the quick brown fox jumps '
                 'over the lazy dog, the quick brown fox').encode()
        comp = z.compress(plain) + z.flush(zlib.Z_SYNC_FLUSH)
        assert comp.endswith(b'\x00\x00\xff\xff')
        fr.append(flow.recv(ws_frame(comp[:-4], opcode=1, rsv1=True)))
    # 4: 40 tiny compressed messages in one segment. Opcode 3 is reserved
    # and no subdissector is called for it. The payload is one empty stored
    # deflate block.
    fr.append(flow.recv(ws_frame(b'\x00', opcode=3, rsv1=True) * 40))
    # 5: two fragmented text messages that both start and complete in one
    # segment, and a third one that does the same in the next segment
    fr.append(flow.recv(ws_frame(b'first-', 1, fin=False) + ws_frame(b'message', 0) +
                        ws_frame(b'second-', 1, fin=False) + ws_frame(b'msg', 0)))
    fr.append(flow.recv(ws_frame(b'third-', 1, fin=False) + ws_frame(b'one', 0)))
    # 7: another compressed message after all that
    plain = b'compressed message number 4: the quick brown fox jumps over the lazy dog'
    comp = z.compress(plain) + z.flush(zlib.Z_SYNC_FLUSH)
    fr.append(flow.recv(ws_frame(comp[:-4], opcode=1, rsv1=True)))
    capgen.write_pcap(os.path.join(out, 'websocket-deflate-msgs.pcap'), fr)
    print(f'websocket-deflate-msgs.pcap: {len(fr)} frames')


if __name__ == '__main__':
    main()
