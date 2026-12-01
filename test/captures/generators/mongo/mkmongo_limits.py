#!/usr/bin/env python3
# MongoDB: zlib inflate limit and BSON nesting count per PDU
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MongoDB (TCP port 27017):

  zlib: an OP_COMPRESSED message was inflated without a limit, so about
      1 MB of data expanded to more than a gigabyte. The output is now
      limited to the uncompressedSize of the message header ("MongoDB:
      Limit the inflated size of zlib OP_COMPRESSED messages").
  nesting: the BSON nesting count is kept per frame; an exception in a
      deeply nested document left it raised and the next PDU of the frame
      got a bogus recursion error ("MongoDB: Reset the nesting count for
      each PDU").

Usage: mkmongo_limits.py [<output directory>]

Writes mongo-limits.pcap (192.0.2.1:27017 or 192.0.2.2:27017 to the other):
  1  an OP_COMPRESSED OP_MSG, zlib, whose uncompressedSize is correct
  2  an OP_COMPRESSED OP_MSG, zlib, that says uncompressedSize 1024 but
     inflates to 65536 bytes
  3  one segment with two OP_REPLY PDUs: the first has 60 nested BSON
     documents and the innermost claims more bytes than there are; the
     second has 45 nested valid documents
  4  the second PDU of frame 3 alone
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

import zlib

from capgen import TcpFlow, write_pcap  # noqa: E402

CLIENT = '192.0.2.1'
SERVER = '192.0.2.2'


def doc(inner_elems):
    body = inner_elems + b'\x00'
    return struct.pack('<i', 4 + len(body)) + body


def nested(depth, bad=False):
    if bad:
        d = struct.pack('<i', 1000) + b'\x10x\x00' + bytes(4) + b'\x00'
    else:
        d = doc(b'\x10x\x00' + struct.pack('<i', 1))
    for _ in range(depth - 1):
        d = doc(b'\x03a\x00' + d)
    return d


def op_reply(rid, d):
    body = struct.pack('<IqII', 0, 0, 0, 1) + d
    return struct.pack('<iiii', 16 + len(body), rid, 1, 1) + body


def compressed_msg(rid, inflated, claimed_size):
    comp = zlib.compress(inflated, 9)
    body = struct.pack('<iIB', 2013, claimed_size, 2) + comp  # OP_MSG, size, zlib
    return struct.pack('<iiii', 16 + len(body), rid, 0, 2012) + body


def op_msg_body():
    # flagBits, one kind 0 section holding {"ok": 1}
    return struct.pack('<I', 0) + b'\x00' + doc(b'\x10ok\x00' + struct.pack('<i', 1))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    good = op_msg_body()
    bomb = op_msg_body() + bytes(65536 - len(op_msg_body()))
    p1 = op_reply(1, nested(60, bad=True))
    p2 = op_reply(2, nested(45))
    f1 = TcpFlow(sport=40000, dport=27017, src=CLIENT, dst=SERVER)
    f2 = TcpFlow(sport=40001, dport=27017, src=CLIENT, dst=SERVER)
    f3 = TcpFlow(sport=40002, dport=27017, src=CLIENT, dst=SERVER)
    frames = [f1.send(compressed_msg(1, good, len(good))),
              f1.send(compressed_msg(2, bomb, 1024)),
              f2.recv(p1 + p2),
              f3.recv(p2)]
    write_pcap(os.path.join(outdir, 'mongo-limits.pcap'), frames)


main()
