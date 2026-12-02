#!/usr/bin/env python3
# PGSQL logical replication tuple with invalid column lengths
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""PostgreSQL (TCP 5432): logical replication Insert messages whose tuple
columns have a length of -1 (0xffffffff) or -5, and an Insert with valid
columns, in CopyData messages of one server to client TCP stream. The
dissector adds the pgsql.logical.column_length.invalid expert info to the
bad length and stops that tuple; the following messages still decode.

Usage: mkpgsql_tuple.py [<output directory>]

Writes pgsql_tuple_lengths.pcap.

Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap  # noqa: E402


def insert(relid, columns):
    """An Insert message: relation, 'N', column count, the columns."""
    ncols = struct.pack('!H', len(columns))
    return b'I' + struct.pack('!I', relid) + b'N' + ncols + b''.join(columns)


def copy_data(logical):
    """CopyData ('d') carrying an XLogData ('w') message."""
    body = b'w' + b'\0' * 24 + logical
    return b'd' + struct.pack('!I', 4 + len(body)) + body


def ready_for_query():
    return b'Z' + struct.pack('!I', 5) + b'I'


def build():
    flow = TcpFlow(sport=40000, dport=5432, src='192.0.2.1', dst='192.0.2.2')
    frames = []
    bad = lambda kind, length: kind + struct.pack('!i', length)
    good = b't' + struct.pack('!I', 3) + b'abc'
    # A few columns with length -1, as a repeated pair: the 0xff after the
    # length is a column of unknown kind.
    pairs = [bad(b't', -1) + b'\xff'] * 8
    msgs = [
        copy_data(insert(16384, [good, good])),
        copy_data(insert(16385, pairs)),
        ready_for_query(),
        copy_data(insert(16386, [bad(b'b', -1) + b'\xff'] * 8)),
        copy_data(insert(16387, [good, bad(b't', -5), good])),
        ready_for_query(),
        copy_data(insert(16388, [good])),
    ]
    # Frames 4, 5: bad columns and a following message in one segment.
    frames.append(flow.recv(msgs[0]))
    frames.append(flow.recv(msgs[1] + msgs[2]))
    frames.append(flow.recv(msgs[3] + msgs[4] + msgs[5] + msgs[6]))
    return frames


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'pgsql_tuple_lengths.pcap'), build())
