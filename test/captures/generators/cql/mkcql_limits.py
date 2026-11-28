#!/usr/bin/env python3
# Generates test/captures/cql_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the limits of the CQL dissector
(packet-cql.c): result metadata that nests too deeply, rows of NULL
values in a tuple column, column names that are shown once and not for
every row, and two PDUs in one frame.

Every CQL v4 PDU is built from scratch with struct; the TCP framing is
done by shared/capgen.py. Nothing comes from a real network.

Usage: mkcql_limits.py <output directory>

Writes cql-limits.pcap (committed as cql_limits.pcap.gz). Frames (each
connection has a three-way handshake first):
  4   RESULT Rows, a LIST chain 100 levels deep inside a TUPLE after a
      CUSTOM element, one NULL value: cql.metadata_too_deep
  8   RESULT Rows, TUPLE of 40 INT, 100 rows of NULL
  12  RESULT Rows, 3 columns with a CUSTOM column, 30 rows of NULL
  16  OPTIONS request, stream 1
  17  two OPTIONS requests in one frame, streams 2 and 3
  18  three SUPPORTED responses in one frame, streams 3, 2 and 1
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

PORT = 9042
CUSTOM, INT, LIST, TUPLE = 0x0000, 0x0009, 0x0020, 0x0031


def s(x):
    x = x.encode()
    return struct.pack('>H', len(x)) + x


def pdu(opcode, body, stream=0, response=True):
    return struct.pack('>BBhBI', 0x84 if response else 0x04, 0, stream, opcode, len(body)) + body


def rows(flags, ncols, meta, nrows, values):
    return pdu(8, struct.pack('>iIi', 2, flags, ncols) + meta + struct.pack('>i', nrows) + values)


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    frames = []
    flows = []

    def server_frame(cport, data):
        f = capgen.TcpFlow(cport, PORT)
        frames.extend(f.handshake())
        frames.append(f.recv(data))
        return f

    # 1: global spec k.t, column c: TUPLE of 2: CUSTOM "x", then a LIST chain
    meta = s('k') + s('t') + s('c') + struct.pack('>HH', TUPLE, 2)
    meta += struct.pack('>H', CUSTOM) + s('x')
    meta += struct.pack('>H', LIST) * 100 + struct.pack('>H', INT)
    server_frame(40001, rows(1, 1, meta, 1, struct.pack('>i', -1)))

    # 2: TUPLE of 40 INT, 100 rows of one NULL value
    meta = s('k') + s('t') + s('c') + struct.pack('>HH', TUPLE, 40) + struct.pack('>H', INT) * 40
    server_frame(40002, rows(1, 1, meta, 100, struct.pack('>i', -1) * 100))

    # 3: no global spec, columns a (INT), b (CUSTOM class name), c (INT)
    meta = b''
    for name, t in (('a', INT), ('b', CUSTOM), ('c', INT)):
        meta += s('keyspace_name') + s('table_name') + s(name) + struct.pack('>H', t)
        if t == CUSTOM:
            meta += s('org.example.CustomType')
    server_frame(40003, rows(0, 3, meta, 30, struct.pack('>i', -1) * 90))

    # 4, 5, 6: one request (stream 1), two requests (streams 2, 3) in one
    # frame, then the three responses in reverse order in one frame
    f = capgen.TcpFlow(40004, PORT)
    frames.extend(f.handshake())
    frames.append(f.send(pdu(5, b'', 1, False)))
    frames.append(f.send(pdu(5, b'', 2, False) + pdu(5, b'', 3, False)))
    sup = struct.pack('>H', 0)
    frames.append(f.recv(pdu(6, sup, 3) + pdu(6, sup, 2) + pdu(6, sup, 1)))

    capgen.write_pcap(os.path.join(outdir, 'cql-limits.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
