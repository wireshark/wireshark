#!/usr/bin/env python3
# Generates test/captures/netmon_comment.cap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NetMon 2.2 capture with frame comments.

A frame with a comment gets the NetMon header pseudo-header, which holds
the encapsulation of the frame (sub_encap) and a copy of its own
pseudo-header. The dissector copied the 802.11 pseudo-header over the
header before it looked up the dissector of sub_encap, and used a stale
value ("NetMon: Save sub_encap before copying the subheader"). With the
fix the frame is dissected by the dissector of its own encapsulation.

Usage: mknetmon_comment.py [<output directory>]

Writes netmon-comment.cap (NetMon 2.2, frame table and comment table):
  1  802.11 (NetMon network type 6) with the comment "first"
  2  802.11 without a comment
  3  802.11 with the comment "second" and a description
  4  Ethernet (network type 1) with the comment "third"
  5  802.11 with the comment "fourth"
Every frame is built here; nothing comes from a real network.
"""

import os
import struct
import sys

MAGIC = b'GMBU'
A1 = bytes.fromhex('020000000001')
A2 = bytes.fromhex('020000000002')
A3 = bytes.fromhex('020000000003')


def null_data(seq):
    return bytes([0x48, 0x01, 0, 0]) + A1 + A2 + A3 + struct.pack('<H', seq << 4)


def netmon_80211(seq):
    """NetMon 802.11 header version 2, 32 octets, then a null data frame."""
    hdr = struct.pack('<BHII', 2, 32, 4, 0) + struct.pack('<IIiB', 6, 6, -45, 108)
    hdr += struct.pack('<Q', 0x1122334455667788)
    return hdr + null_data(seq)


def ethernet():
    return A1 + A2 + b'\x08\x00' + b'\x45\x00\x00\x14\x00\x01\x00\x00\x40\xfe\x00\x00' \
        + bytes([192, 0, 2, 1]) + bytes([192, 0, 2, 2])


def utf16(s):
    return s.encode('utf-16-le')


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    # (frame, network type, (title, description) or None)
    frames = [(netmon_80211(1), 6, ('first', '')),
              (netmon_80211(2), 6, None),
              (netmon_80211(3), 6, ('second', 'RTF description')),
              (ethernet(), 1, ('third', '')),
              (netmon_80211(4), 6, ('fourth', ''))]
    body = b''
    offsets = []
    for i, (fr, net, _) in enumerate(frames):
        offsets.append(128 + len(body))
        body += struct.pack('<QII', i * 1000, len(fr), len(fr)) + fr + struct.pack('<HI', net, 0)
    ft_off = 128 + len(body)
    table = b''.join(struct.pack('<I', o) for o in offsets)
    comments = b''
    for off, (_, _, c) in zip(offsets, frames):
        if c is None:
            continue
        title, desc = utf16(c[0]), c[1].encode()
        comments += struct.pack('<III', 1, off, len(title)) + title + struct.pack('<I', len(desc)) + desc
    c_off = ft_off + len(table)
    hdr = MAGIC + struct.pack('<BBH8H10I', 2, 2, 1, 2026, 11, 5, 6, 12, 0, 0, 0,
                              ft_off, len(table), 0, 0, c_off, len(comments), 0, 0, 0, 0)
    hdr = hdr.ljust(128, b'\0')
    with open(os.path.join(outdir, 'netmon-comment.cap'), 'wb') as f:
        f.write(hdr + body + table + comments)


main()
