#!/usr/bin/env python3
# RADIUS Access-Requests with a truncated encrypted vendor attribute
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RADIUS (UDP 1812): Access-Requests whose Microsoft VSA MS-CHAP-MPPE-Keys
(an encrypted attribute) claims a vendor length of 255 octets that runs
past the end of the packet. The dissector decodes the attribute as
malformed; decrypting it used to leak a gcrypt handle.

Usage: mkradius_decrypt.py [<output directory>]

Writes radius_decrypt_truncated.pcap.

Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402

COUNT = 4


def build():
    frames = []
    # vendor 311 (Microsoft), type 12 MS-CHAP-MPPE-Keys, length 255
    vsa = struct.pack('!I', 311) + bytes([12, 255]) + b'A' * 8
    avp = bytes([26, 2 + len(vsa)]) + vsa
    for i in range(COUNT):
        rad = struct.pack('!BBH', 1, i, 20 + len(avp)) + bytes(range(16)) + avp
        seg = udp(rad, 40000 + i, 1812)
        frames.append(eth(ipv4(seg, 17, src='198.51.100.1', dst='192.0.2.1', ident=i + 1), 0x0800))
    return frames


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'radius_decrypt_truncated.pcap'), build())
