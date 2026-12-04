#!/usr/bin/env python3
# Generates test/captures/wai_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "WAI: Use unsigned offsets and
lengths for the identity fields" and "WAI: Dissect the data field without
a tree" (packet-wai.c, WAPI authentication, ethertype 0x88b4).

Every frame is a Certificate Authentication Request (subtype 6) with the
optional identity list:

  1  the list holds 2 identities of 8 octets but says it has 50; more
     octets follow the list (the loop went on past the end of the list)
  2  the list says it has 100 identities and the first has the length
     0xfffc, which returned 0 as a 16 bit length and never advanced; the
     data ends after 10 octets of it
  3  as 1 with 5 identities in the list and more octets after it

The Malformed Packet expert info of frame 2 must also be reported when
no tree is built (tshark -q -z expert).

Usage: mkwai_robust.py <output directory>
Writes wai-robust.pcap. Certificates, challenges and MACs are filler
bytes; nothing comes from a real network.
"""
import os
import struct
import sys

MAC_C = b'\x02\0\0\0\0\x01'
MAC_S = b'\x02\0\0\0\0\x02'
# the first octet has bit 3 set: the optional field (identity list) is present
ADDID_OPT = b'\x0a\0\0\0\0\x0a' + b'\x02\0\0\0\0\x0b'


def ident(data, id_=1):
    return struct.pack('!HH', id_, len(data)) + data


def cert(n, id_=1):
    return struct.pack('!HH', id_, n) + b'\x30' * n


def idlist(n_ids, ids, length=None):
    body = b'\0' + struct.pack('!H', n_ids) + ids
    return b'\x03' + struct.pack('!H', len(body) if length is None else length) + body


def wai(data, seq, length=None):
    hdr = struct.pack('!HBBHHHBB', 1, 1, 6, 0, 12 + len(data) if length is None else length, seq, 0, 0)
    return struct.pack('!6s6sH', MAC_S, MAC_C, 0x88b4) + hdr + data


def request(ilist):
    return ADDID_OPT + b'\x11' * 32 + b'\x22' * 32 + cert(40) + cert(44, 2) + ilist


def write_pcap(path, frames):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack('<IIII', 1700000000 + i, 0, len(fr), len(fr)))
            f.write(fr)


def main(out):
    ids2 = ident(b'id-0') + ident(b'id-1')
    frames = [
        wai(request(idlist(50, ids2)) + ident(b'id-2') * 10, 1),
        wai(request(idlist(100, struct.pack('!HH', 1, 0xfffc) + b'\x41' * 10)), 2),
        wai(request(idlist(50, ids2 + ident(b'id-2') * 3)) + ident(b'id-9') * 5, 3),
    ]
    write_pcap(os.path.join(out, 'wai-robust.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
