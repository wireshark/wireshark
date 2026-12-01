#!/usr/bin/env python3
# Generates test/captures/multipart_inflate_limit.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MIME multipart parts with Content-Encoding: deflate.

Two HTTP POST requests (TCP 80, one connection each), synthetic:
  frame 1  multipart/mixed (b1) with one deflate part that holds a multipart
           (b2) of four deflate parts: a short text, 16 MiB of zero octets
           chosen so that the inflated octets of the frame add up to exactly
           16 MiB (the limit of the dissector), and two short texts that are
           not inflated any more (about 17 KiB for the frame)
  frame 2  multipart/mixed with one deflate part holding a short text, which
           is inflated and shown

Usage: mkmultipart_inflate_limit.py [outdir]
"""
import gzip
import os
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

MAX = 16 * 1024 * 1024
TEXT = b'a short inflated text'


def part(boundary, ctype, body):
    return (b'--' + boundary + b'\r\nContent-Type: ' + ctype +
            b'\r\nContent-Encoding: deflate\r\n\r\n' + body + b'\r\n')


def multipart(boundary, parts):
    return b''.join(parts) + b'--' + boundary + b'--\r\n'


def post(body, boundary):
    return (b'POST /upload HTTP/1.1\r\nHost: 192.0.2.2\r\n'
            b'Content-Type: multipart/mixed; boundary=' + boundary +
            b'\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)


def multipart_pad(boundary, parts, pad):
    return b''.join(parts) + b'--' + boundary + b'--\r\n' + b'x' * pad


def main(out):
    small = zlib.compress(TEXT, 9)
    zeros = MAX - 40000
    big = zlib.compress(b'\0' * zeros, 9)
    parts = [part(b'b2', b'text/plain', small), part(b'b2', b'application/x-zero', big),
             part(b'b2', b'text/plain', small), part(b'b2', b'text/plain', small)]
    # the inflated multipart, the first text and the zero octets add up to MAX
    pad = MAX - zeros - len(TEXT) - len(multipart_pad(b'b2', parts, 0))
    assert pad >= 0
    l2 = zlib.compress(multipart_pad(b'b2', parts, pad), 9)
    body1 = post(multipart(b'b1', [part(b'b1', b'multipart/mixed; boundary=b2', l2)]), b'b1')
    body2 = post(multipart(b'c1', [part(b'c1', b'text/plain', small)]), b'c1')
    assert len(body1) < 20000
    frames = [capgen.TcpFlow(40000, 80).send(body1), capgen.TcpFlow(40001, 80).send(body2)]
    pcap = os.path.join(out, 'multipart_inflate_limit.pcap')
    capgen.write_pcap(pcap, frames)
    with open(pcap, 'rb') as f:
        data = f.read()
    with open(pcap + '.gz', 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))
    os.unlink(pcap)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
