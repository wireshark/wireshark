#!/usr/bin/env python3
# Generates test/captures/db_lsp_type80.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the DB-LSP type 0x80 records.

A type 0x80 record has two extra octets before the magic, so its header is
seven octets instead of five.  The length used to split the TCP stream
into records ignored them, so the records that follow a type 0x80 record
in the same segment were lost.  The capture holds, on TCP port 17500:

  4  type 0x80 (4 value octets), a data record (6) and a configuration
     record (1) in one segment
  5  a data record, a type 0x80 record (8) and a data record (3)
  6  a type 0x80 record (5 value octets) cut after the two extra octets
  7  the rest of it and a data record (2)
  8  a type 0x80 record whose length is past the end of the segment,
     which is waited for and not shown as DB-LSP

Usage: mkdb_lsp_type80.py <output directory>

Writes db-lsp-type80.pcap.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mkdb_lsp import Conn, record, write_pcap   # noqa: E402

EXTRA = b'\x00\x10'


def frames():
    F = []
    c = Conn(F, 51002)
    c.open()                                                        # 1-3
    c.send(True, record(0x80, b'\x01\x02\x03\x04', extra=EXTRA) +
           record(0x17, b'\x11' * 6) + record(0x16, b'\x0e'))       # 4
    c.send(True, record(0x17, b'\x21' * 2) +
           record(0x80, b'\x31' * 8, extra=EXTRA) +
           record(0x17, b'\x41' * 3))                               # 5
    r = record(0x80, b'\x51' * 5, extra=EXTRA)
    c.send(True, r[:3])                                             # 6
    c.send(True, r[3:] + record(0x17, b'\x61' * 2))                 # 7
    c.send(True, record(0x80, b'\x00' * 4, length=200, extra=EXTRA))  # 8
    c.close()                                                       # 9-11
    return F


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'db-lsp-type80.pcap'), frames())


if __name__ == '__main__':
    main()
