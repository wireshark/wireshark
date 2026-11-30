#!/usr/bin/env python3
# Generates test/captures/http_range_reqlist.pcap.gz and
# test/captures/http_xpress_blocks.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the captures that test two bounds of packet-http.c (synthetic
traffic only, documentation addresses).

http_range_reqlist.pcap.gz: one connection to port 80 with 300 GET requests,
the n-th with "Range: bytes=n-", each in its own segment, followed by 300
"206" responses, the n-th with "Content-Range: bytes n-". The dissector keeps
at most 256 pending Range requests per conversation and drops the oldest, so
the first 44 responses find no request and the other 256 are matched.
Frames: 1-3 handshake, 4-303 requests (request n is frame 3+n), 304-603
responses (response n is frame 303+n).

http_xpress_blocks.pcap.gz: one request and one response with
"Content-Encoding: xpress" whose body has two blocks. Each block is 23 bytes
and expands to 16 MiB - 3, so the total exceeds the 16 MiB limit after the
second block and the http.decompression_too_big expert info is added.

Usage: mkhttp_bounds.py [outdir]
"""
import gzip
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

NREQ = 300


def write_gz(path, frames):
    tmp = path + '.tmp'
    capgen.write_pcap(tmp, frames)
    with open(tmp, 'rb') as f:
        data = f.read()
    os.unlink(tmp)
    with open(path, 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))


def range_reqlist(out):
    flow = capgen.TcpFlow(40000, 80)
    frames = flow.handshake()
    for n in range(1, NREQ + 1):
        frames.append(flow.send(b'GET /f HTTP/1.1\r\nHost: a.example\r\n'
                                b'Range: bytes=%d-\r\n\r\n' % n))
    for n in range(1, NREQ + 1):
        frames.append(flow.recv(b'HTTP/1.1 206 Partial Content\r\n'
                                b'Content-Range: bytes %d-%d/1000\r\n'
                                b'Content-Length: 0\r\n\r\n' % (n, n + 9)))
    write_gz(os.path.join(out, 'http_range_reqlist.pcap.gz'), frames)


def xpress_blocks(out):
    # Plain LZ77: flags word with the top bit set, one literal, then a match
    # of length 16 MiB - 4 at distance 1; 8 byte block header in front.
    length = 16 * 1024 * 1024 - 4
    lz = (struct.pack('<I', 0x60000000) + b'A' + struct.pack('<H', 7) +
          b'\x0f\xff' + struct.pack('<HI', 0, length))
    block = struct.pack('<Ii', 16 * 1024 * 1024, len(lz)) + lz
    body = block * 2
    flow = capgen.TcpFlow(50000, 80)
    frames = flow.handshake()
    frames.append(flow.send(b'GET / HTTP/1.1\r\nHost: a.example\r\n\r\n'))
    frames.append(flow.recv(b'HTTP/1.1 200 OK\r\nContent-Encoding: xpress\r\n'
                            b'Content-Length: %d\r\n\r\n' % len(body) + body))
    write_gz(os.path.join(out, 'http_xpress_blocks.pcap.gz'), frames)


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    range_reqlist(outdir)
    xpress_blocks(outdir)
