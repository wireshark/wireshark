#!/usr/bin/env python3
# Celestron AUX StarSense frames with a bad checksum
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""A StarSense frame is 3C, a four octet payload length of up to 65535, the
payload and a checksum. After a frame with a bad checksum the dissector
used to move on by one octet and look for the next 3C, so a record made of
the octets 3C 00 00 HH LL repeated started a new walk over the rest of the
record at every fifth octet (quadratic work). Now a StarSense frame is
skipped as a whole.

Usage: mkcelestron_aux_starsense.py [<output directory>]

Writes celestron-aux-starsense.pcapng with an Exported PDU record naming the
"celestron_aux" dissector in every frame:
  1  one frame whose checksum is wrong, followed by the same data
     (3C 00 00 HH LL repeated) that claims a payload of 2000 octets
  2  a frame with a good checksum whose payload ends with 3B
  3  a frame with a good checksum, then a frame with a bad one
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import Pcapng  # noqa: E402

LT_EXP_PDU = 252     # Wireshark Exported PDU


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def epdu(payload):
    return tag(12, b'celestron_aux') + tag(0, b'') + payload


def frame(payload, bad=False):
    """3C, length, payload, checksum (the two's complement of the sum of the
    length and payload octets)."""
    body = struct.pack('>I', len(payload)) + payload
    checksum = (0x100 - sum(body)) & 0xff
    if bad:
        checksum ^= 0x55
    return b'\x3c' + body + bytes([checksum])


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    exp = w.interface(LT_EXP_PDU)
    unit = b'\x3c\x00\x00' + struct.pack('>H', 2000)
    repeated = (unit * 800)[:4000]
    records = [
        epdu(repeated),
        epdu(frame(b'\x12\x3b', bad=False)),
        epdu(frame(b'\x01\x02\x03') + frame(b'\x04\x05\x06', bad=True)),
    ]
    for i, r in enumerate(records):
        w.packet(exp, r, ts=(1700000000 + i, 0))
    w.write(os.path.join(out, 'celestron-aux-starsense.pcapng'))


if __name__ == '__main__':
    main()
