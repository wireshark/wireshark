#!/usr/bin/env python3
# MySQL robustness capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MySQL (packet-mysql.c, TCP port 3306): packets that used to allocate or
copy far more than they carry, or read past the end of the packet.

 connection 1: COM_STMT_PREPARE with 5 responses that announce 65535
               parameters and fields each (the metadata arrays were
               allocated from the counts);
 connection 2: an OK packet over two segments whose session tracker name
               length is 0x100000005 with 5 octets left (tvb_strneql read
               past the packet);
 connection 3: compressed protocol, one compressed packet that inflates to
               65544 zero octets, 16386 empty PDUs (limited to 16384);
 connection 4: COM_STMT_BULK_EXECUTE with 100 rows of a JSON parameter whose
               length is 0xffffffff (-1 as int).

Usage: mkmysql_robust.py [<output directory>]
writes mysql-robust.pcap (rename to mysql_robust.pcap.gz after gzip -9n)
Every packet is built with struct; nothing comes from a real network.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

CAPS = 0x0001 | 0x0020 | 0x0200 | 0x8000   # LONG_PASSWORD, COMPRESS, PROTOCOL_41, RESERVED2


def pkt(seq, payload):
    """MySQL packet: 3 octet length, sequence number, payload"""
    return struct.pack('<I', len(payload))[:3] + bytes([seq]) + payload


def conn(n):
    return capgen.TcpFlow(sport=50000 + n, dport=3306, src=capgen.IP4_A, dst=capgen.IP4_B)


def prepare_metadata():
    flow = conn(1)
    frames = flow.handshake()
    for i in range(5):
        frames.append(flow.send(pkt(0, b'\x16' + b'SELECT ?')))
        frames.append(flow.recv(pkt(1, b'\x00' + struct.pack('<IHHBH', i + 1, 0xffff, 0xffff, 0, 0))))
    return frames


def sesstrack():
    flow = conn(2)
    frames = flow.handshake()
    ok = b'\x00' + b'\x00\x00'                         # OK, affected rows, last insert id
    ok += struct.pack('<HH', 0x4000, 0)                # SERVER_SESSION_STATE_CHANGED, warnings
    ok += b'\x00'                                      # info (empty)
    ok += b'\x14'                                      # session state info length
    ok += b'\x00\x10'                                  # SESSION_TRACK_SYSTEM_VARIABLES, entry length
    ok += b'\xfe' + struct.pack('<Q', 0x100000005)     # name length
    ok += b'chara'                                     # last 5 octets of the PDU
    data = pkt(1, ok)
    frames.append(flow.recv(data[:-3]))                # two segments: a reassembled PDU
    frames.append(flow.recv(data[-3:]))
    return frames


def compressed():
    flow = conn(3)
    frames = flow.handshake()
    greet = b'\x0a' + b'8.0.0\0' + struct.pack('<I', 1) + b'abcdefgh\0' + struct.pack('<H', CAPS)
    frames.append(flow.recv(pkt(0, greet)))
    login = struct.pack('<HHIB', CAPS, 0, 0x1000000, 33) + b'\0' * 23 + b'u\0'
    frames.append(flow.send(pkt(1, login)))
    frames.append(flow.recv(pkt(2, b'\x00\x00\x00' + struct.pack('<HH', 2, 0))))   # OK: compression on
    size = 64 * 1024 + 8
    z = zlib.compress(bytes(size), 9)
    frames.append(flow.recv(struct.pack('<I', len(z))[:3] + b'\x00' + struct.pack('<I', size)[:3] + z))
    return frames


def bulk_json(rows):
    flow = conn(4)
    frames = flow.handshake()
    frames.append(flow.send(pkt(0, b'\x16' + b'SELECT ?')))                          # COM_STMT_PREPARE
    frames.append(flow.recv(pkt(1, b'\x00' + struct.pack('<IHHBH', 1, 0, 1, 0, 0))))  # 1 parameter
    body = b'\xfa' + struct.pack('<IH', 1, 0x80) + b'\xf5\x00'                       # bulk execute, send types, JSON
    body += (b'\x00\xfe' + b'\xff' * 7) * rows + b'\x00' * 8
    frames.append(flow.send(pkt(0, body)))
    return frames


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = prepare_metadata() + sesstrack() + compressed() + bulk_json(100)
    capgen.write_pcap(os.path.join(outdir, 'mysql-robust.pcap'), frames)


if __name__ == '__main__':
    main()
