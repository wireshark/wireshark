#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for dplay_p2p.pcap (committed as test/captures/dplay_p2p.pcap.gz).

Usage: mkdplay_p2p.py <output directory>

DirectPlay player to player messages (no "play" signature, found by the
dplay_udp heuristic from the token 0xfab, 0xcab or 0xbab and a zero-padded
sockaddr_in). Byte 20 is the first byte of the source player ID and is not
zero here (0x11, 0x22, 0x33, 0x44), so the heuristic must stop checking the
padding at byte 19. Frame 4 has a non-zero byte inside the padding (byte 19)
and is not DirectPlay.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkdplay


def p2p(token, first_id_byte, pad_byte19=0):
    return (struct.pack('<I', (token << 20) | 32) + struct.pack('<H', 2)
            + struct.pack('>H', 2300) + bytes(11) + bytes([pad_byte19])
            + bytes([first_id_byte, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [mkdplay.udp(p2p(0xfab, 0x11), sport=2350, dport=2350),
              mkdplay.udp(p2p(0xcab, 0x22), sport=2350, dport=2350),
              mkdplay.udp(p2p(0xbab, 0x33), sport=2350, dport=2350),
              mkdplay.udp(p2p(0xfab, 0x44, pad_byte19=1), sport=2350, dport=2350)]
    mkdplay.pcap(os.path.join(outdir, 'dplay_p2p.pcap'), frames)


if __name__ == '__main__':
    main()
