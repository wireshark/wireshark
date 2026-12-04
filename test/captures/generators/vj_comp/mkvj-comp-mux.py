#!/usr/bin/env python3
# Generates test/captures/vj_comp_mux.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""PPP multiplexing (PPP protocol 0x59) with several Van Jacobson compressed
PDUs in one frame, each of them changing the sequence number of its
connection.

Usage: mkvj-comp-mux.py <outdir>
Writes vj-comp-mux.pcapng into the output directory (one PPP with direction
interface, link type 204). Addresses are from 192.0.2.0/24.
"""
import os
import struct
import sys

from pcaplib import write_pcapng

SRC = bytes([192, 0, 2, 1])
DST = bytes([192, 0, 2, 2])
UC, CO, MUX = 0x002f, 0x002d, 0x0059     # PPP protocols
SEQ1, SEQ2 = 0x10000000, 0x20000000


def ip_tcp(conn, sport, dport, seq, payload):
    tcp = struct.pack('>HHIIBBHHH', sport, dport, seq, 0x1000, 5 << 4, 0x18, 8192, 0xbeef, 0) + payload
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 40 + len(payload), 100, 0, 64, conn, 0, SRC, DST)
    return ip + tcp


def comp(flags, cnum=None, chk=0x1234, dseq=None, data=b''):
    """Compressed TCP/IP: S (0x08) with a one octet sequence delta, C (0x40)
    with the connection number."""
    out = bytes([flags])
    if flags & 0x40:
        out += bytes([cnum])
    out += struct.pack('>H', chk)
    if flags & 0x08:
        out += bytes([dseq])
    return out + data


def ppp(proto, body):
    # the first octet is the direction (0: received)
    return (0, b'\x00\xff\x03' + struct.pack('>H', proto) + body)


def sub(proto, body):
    return bytes([0x80 | (len(body) + 2)]) + struct.pack('>H', proto) + body


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    fr = []
    # Connections 2 and 1 are set up with uncompressed packets; the last
    # connection is then 1
    fr.append(ppp(UC, ip_tcp(2, 2000, 80, SEQ2, b'A' * 4)))
    fr.append(ppp(UC, ip_tcp(1, 1000, 80, SEQ1, b'B' * 4)))
    # One frame with three compressed PDUs with the connection number:
    # connection 1, connection 2 and connection 2 again (it follows the
    # second PDU, not the connection state of the earlier frames)
    mux = (sub(CO, comp(0x40 | 0x08, cnum=1, dseq=4, chk=0x1111, data=b'1111')) +
           sub(CO, comp(0x40 | 0x08, cnum=2, dseq=7, chk=0x2222, data=b'2222')) +
           sub(CO, comp(0x40 | 0x08, cnum=2, dseq=9, chk=0x3333, data=b'3333')))
    fr.append(ppp(MUX, mux))
    # A compressed frame without multiplexing that follows, for connection 2
    fr.append(ppp(CO, comp(0x40 | 0x08, cnum=2, dseq=11, chk=0x4444, data=b'4444')))
    write_pcapng(os.path.join(out, 'vj-comp-mux.pcapng'), [204], fr)
    print(f'vj-comp-mux.pcapng: {len(fr)} frames')


if __name__ == '__main__':
    main()
