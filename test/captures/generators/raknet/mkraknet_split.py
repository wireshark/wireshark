#!/usr/bin/env python3
# Generates test/captures/raknet_split.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic RakNet capture with split (fragmented) messages.

Usage: mkraknet_split.py <outdir>
Writes raknet-split.pcap: an Unconnected Ping that makes the UDP heuristic
claim the conversation, then
  frame 2: both fragments of split message 7 (a Connected Ping) in one datagram
  frame 3: fragment 0 of split message 8 in one datagram
  frame 4: fragment 1 of split message 8 in the next datagram
Nothing here comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap

C, S = '192.0.2.1', '192.0.2.2'
MAGIC = bytes.fromhex('00ffff00fefefefefdfdfdfd12345678')


def frame(payload):
    return eth(ipv4(udp(payload, 50001, 19132, C, S), 17, src=C, dst=S, ident=1), 0x0800)


def frag(split_id, idx, data, count=2):
    # reliability 2 (reliable, bit 0x10 = split), bit length, then the
    # reliable message number, split count, split id and split index
    return (bytes([0x10]) + struct.pack('!H', len(data) * 8) + struct.pack('!IHI', count, split_id, idx) + data)


def datagram(seq, *frags):
    return bytes([0x84]) + seq.to_bytes(3, 'little') + b''.join(frags)


ping = bytes([0x01]) + struct.pack('!Q', 1) + MAGIC + struct.pack('!Q', 2)
msg = bytes([0x00]) + struct.pack('!Q', 0x1122334455667788)     # Connected Ping
msg2 = bytes([0x00]) + struct.pack('!Q', 0x99aabbccddeeff00)

frames = [
    frame(ping),
    frame(datagram(1, frag(7, 0, msg[:4]), frag(7, 1, msg[4:]))),
    frame(datagram(2, frag(8, 0, msg2[:4]))),
    frame(datagram(3, frag(8, 1, msg2[4:]))),
]
out = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(out, 'raknet-split.pcap'), frames)
