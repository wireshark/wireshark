#!/usr/bin/env python3
# Generates test/captures/http2_streaming_mode_switch.pcap.gz,
# http2_hpack_amp.pcap.gz, http2_settings_walk.pcap.gz and
# http2_header_list_walk.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the captures that test fixes in packet-http2.c (synthetic
traffic only, documentation addresses). HTTP/2 is found by the connection
preface on TCP port 50001. HPACK is encoded without Huffman coding.

http2_streaming_mode_switch.pcap.gz: DATA of a gRPC style message that is
cut short on stream 1, then a HEADERS frame (trailers) that sets
"content-type: application/grpc". The reassembly mode of the stream must
not change after its DATA was dissected, or the second pass asserts.

http2_hpack_amp.pcap.gz: one HEADERS frame puts a 4060 byte header into the
HPACK dynamic table, then one TCP segment carries 20 HEADERS frames: the first references that
entry 32 times, the other 19 reference it 64 times each (about 5 MB decoded
if nothing were limited). The decoded size of one packet is limited to
256 KiB, so the second frame stops early and http2.header_size_exceeded is
raised; the later frames of the packet decode no headers.

http2_settings_walk.pcap.gz: ORIGIN frames create the per-stream state of
streams 1, 3 and 5, the client SETTINGS frames set INITIAL_WINDOW_SIZE to
1000 (and back and forth), then the server sends DATA of 10 bytes on
streams 1 and 101 (a stream first used after the SETTINGS).

http2_header_list_walk.pcap.gz: a stream with "content-type:
application/grpc", three HEADERS frames of 20 fields each and four DATA
frames each holding one empty gRPC message.

Usage: mkhttp2_bounds.py [outdir]
"""
import gzip
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

MAGIC = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
DATA, HEADERS, SETTINGS, ORIGIN = 0, 1, 4, 0x0C
END_STREAM, END_HEADERS = 0x01, 0x04


def frame(ftype, flags, stream, payload=b''):
    return (struct.pack('!I', len(payload))[1:] + bytes([ftype, flags]) +
            struct.pack('!I', stream & 0x7fffffff) + payload)


def hpack_int(value, prefix, first=0):
    k = (1 << prefix) - 1
    if value < k:
        return bytes([first | value])
    out = [first | k]
    value -= k
    while value >= 128:
        out.append((value & 0x7f) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def lit_noindex(name, value):
    return b'\x00' + hpack_int(len(name), 7) + name + hpack_int(len(value), 7) + value


def lit_index(name, value):
    return b'\x40' + hpack_int(len(name), 7) + name + hpack_int(len(value), 7) + value


def indexed(idx):
    return hpack_int(idx, 7, 0x80)


def request_headers(content_type=None):
    h = (lit_noindex(b':method', b'POST') + lit_noindex(b':scheme', b'http') +
         lit_noindex(b':path', b'/pkg.Svc/Call') +
         lit_noindex(b':authority', b'example.invalid'))
    if content_type:
        h += lit_noindex(b'content-type', content_type)
    return h


def new_flow():
    flow = capgen.TcpFlow(50000, 50001)
    frames = flow.handshake()
    frames.append(flow.send(MAGIC + frame(SETTINGS, 0, 0)))
    return flow, frames


def write_gz(path, frames):
    tmp = path + '.tmp'
    capgen.write_pcap(tmp, frames)
    with open(tmp, 'rb') as f:
        data = f.read()
    os.unlink(tmp)
    with open(path, 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))


def streaming_mode_switch(out):
    flow, frames = new_flow()
    frames.append(flow.send(frame(HEADERS, END_HEADERS, 1, request_headers())))
    # gRPC message header announces 1000 bytes, only 10 follow.
    frames.append(flow.send(frame(DATA, 0, 1, b'\x00' + struct.pack('!I', 1000) + b'A' * 10)))
    frames.append(flow.send(frame(HEADERS, END_HEADERS, 1,
                                  lit_noindex(b'content-type', b'application/grpc'))))
    write_gz(os.path.join(out, 'http2_streaming_mode_switch.pcap.gz'), frames)


def hpack_amp(out):
    flow, frames = new_flow()
    big = b'v' * 4060                       # 32 + 1 + 4060 = 4093 <= 4096
    frames.append(flow.send(frame(HEADERS, END_HEADERS, 1,
                                  lit_index(b':method', b'GET') + lit_index(b'x', big))))
    ref = indexed(62)                       # 62: first dynamic entry
    first = frame(HEADERS, END_HEADERS, 1, ref * 32)
    more = frame(HEADERS, END_HEADERS, 1, ref * 64)
    frames.append(flow.send(first + more * 19))
    write_gz(os.path.join(out, 'http2_hpack_amp.pcap.gz'), frames)


def settings_walk(out):
    flow, frames = new_flow()
    for sid in (1, 3, 5):
        frames.append(flow.send(frame(ORIGIN, 0, sid)))
    iws = b''.join(struct.pack('!HI', 4, v) for v in (1001, 1000))
    frames.append(flow.send(frame(SETTINGS, 0, 0, iws)))
    frames.append(flow.send(frame(HEADERS, END_HEADERS, 1, request_headers())))
    frames.append(flow.send(frame(HEADERS, END_HEADERS, 101, request_headers())))
    frames.append(flow.recv(frame(HEADERS, END_HEADERS, 1, indexed(8))))
    frames.append(flow.recv(frame(DATA, 0, 1, b'0123456789')))
    frames.append(flow.recv(frame(HEADERS, END_HEADERS, 101, indexed(8))))
    frames.append(flow.recv(frame(DATA, 0, 101, b'0123456789')))
    write_gz(os.path.join(out, 'http2_settings_walk.pcap.gz'), frames)


def header_list_walk(out):
    flow, frames = new_flow()
    frames.append(flow.send(frame(HEADERS, END_HEADERS, 1, request_headers(b'application/grpc'))))
    for _ in range(3):
        frames.append(flow.send(frame(HEADERS, END_HEADERS, 1, indexed(2) * 20)))   # 2: ":method: GET"
    for _ in range(4):
        frames.append(flow.send(frame(DATA, 0, 1, b'\x00\x00\x00\x00\x00')))
    write_gz(os.path.join(out, 'http2_header_list_walk.pcap.gz'), frames)


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    streaming_mode_switch(outdir)
    hpack_amp(outdir)
    settings_walk(outdir)
    header_list_walk(outdir)
