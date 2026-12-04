#!/usr/bin/env python3
# Generates test/captures/wcp_conversations.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Several WCP conversations on Ethernet type 0x80FF, each with its own
decompression windows: uncompressed data followed by a compressed packet that
refers back into it, in both directions, and a conversation whose window
wraps.

Usage: mkwcp_conversations.py <outdir>
Writes wcp-conversations.pcap into the output directory. Everything is
synthetic: Ethernet frames between locally administered MAC addresses.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

import capgen

PEER = bytes.fromhex('020000000002')


def wcp(src, dst, data):
    return capgen.eth(data, 0x80ff, dst=dst, src=src)


def uncompressed(counter, data):
    return b'\x10' + bytes([counter]) + data + b'\x00'


def compressed(counter, body):
    return b'\x00' + bytes([counter]) + body + b'\x00'


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    fr = []
    # Eight conversations, each with an uncompressed packet and a compressed
    # packet that copies four bytes from eight back into it. The data of
    # conversation i differs so that a shared window would be visible.
    for i in range(8):
        src = bytes([0x02, 0, 0, 0, 0x10, i])
        blk = (bytes([0x41 + i]) + b'BCDEFGH') * 4
        fr.append(wcp(src, PEER, uncompressed(1, blk)))
        fr.append(wcp(src, PEER, compressed(2, b'\x80\x30\x08')))
    # The other direction of the first conversation has its own windows
    src = bytes([0x02, 0, 0, 0, 0x10, 0])
    blk = b'abcdefgh' * 4
    fr.append(wcp(PEER, src, uncompressed(1, blk)))
    fr.append(wcp(PEER, src, compressed(2, b'\x80\x30\x08')))
    # A conversation whose window wraps: 32760 octets leave seven in the
    # window, then compressed packets of 24 literal octets cross its end
    src = bytes([0x02, 0, 0, 0, 0x20, 0])
    lit = b'\x00abcdefgh' + b'\x00ijklmnop' + b'\x00qrstuvwx'
    fr.append(wcp(src, PEER, uncompressed(1, b'Z' * 32760)))
    for i in range(3):
        fr.append(wcp(src, PEER, compressed(2 + i, lit)))
    capgen.write_pcap(os.path.join(out, 'wcp-conversations.pcap'), fr)
    print(f'wcp-conversations.pcap: {len(fr)} frames')


if __name__ == '__main__':
    main()
