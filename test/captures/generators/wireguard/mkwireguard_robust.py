#!/usr/bin/env python3
# Generates test/captures/wireguard_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the WireGuard capture of one sender index used by many sessions.
# Usage: mkwireguard_robust.py <outdir>
# Every byte is made up; nothing is decrypted and nothing comes from a real
# network. UDP port 51820 is recognised by the WireGuard heuristic.
#   frames 1-20   20 Handshake Initiations from 10.0.0.1 with sender index
#                 0x11111111 (the dissector keeps 16 sessions per index)
#   frame 21      the Handshake Response from 10.0.0.2
#   frames 22-24  Keepalives from 10.0.0.2 to receiver index 0x11111111
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'
A, B = '10.0.0.1', '10.0.0.2'
SENDER_A, SENDER_B = 0x11111111, 0x22222222


def frame(src, dst, sport, dport, payload):
    seg = capgen.udp(payload, sport, dport, src, dst)
    return capgen.eth(capgen.ipv4(seg, 17, src, dst), 0x0800)


def initiation(sender):
    return struct.pack('<B3xI', 1, sender) + b'\x11' * 32 + b'\x22' * 48 + b'\x33' * 28 + b'\x44' * 16 + bytes(16)


def response(sender, receiver):
    return struct.pack('<B3xII', 2, sender, receiver) + b'\x55' * 32 + b'\x66' * 16 + b'\x77' * 16 + bytes(16)


def keepalive(receiver, counter):
    return struct.pack('<B3xIQ', 4, receiver, counter) + b'\x88' * 16


frames = [frame(A, B, 40000, 51820, initiation(SENDER_A)) for _ in range(20)]
frames.append(frame(B, A, 51820, 40000, response(SENDER_B, SENDER_A)))
frames += [frame(B, A, 51820, 40000, keepalive(SENDER_A, i)) for i in range(3)]

capgen.write_pcap(os.path.join(OUT, 'wireguard_robust.pcap'), frames)
