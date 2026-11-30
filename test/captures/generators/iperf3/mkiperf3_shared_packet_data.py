#!/usr/bin/env python3
# Generates test/captures/iperf3_shared_packet_data.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# iPerf3: the per-frame data used key 0 for every TCP conversation.  An
# 802.11 A-MSDU frame that carries segments of two iPerf3 connections (one
# control, one data) made the second pass hand the state of one connection to
# the other.  Every packet is built here; nothing comes from a real network.
#
# Usage: mkiperf3_shared_packet_data.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import struct

from capgen import ipv4, tcp, write_pcap

LINKTYPE_IEEE802_11 = 105
LLC = bytes.fromhex('aaaa030000000800')
STA = bytes.fromhex('020000000001')
AP = bytes.fromhex('020000000002')
COOKIE = b'A' * 36 + b'\0'


def segment(sport, seq, payload):
    return LLC + ipv4(tcp(payload, sport, 5201, seq=seq), 6, src='192.0.2.1', dst='192.0.2.2')


def qos_data(msdus):
    # QoS Data with the A-MSDU present bit set
    hdr = struct.pack('<BBH', 0x88, 0, 0) + AP + STA + AP + struct.pack('<HH', 0, 0x0080)
    body = b''
    for i, m in enumerate(msdus):
        sub = AP + STA + struct.pack('!H', len(m)) + m
        if i != len(msdus) - 1:
            sub += b'\0' * (-len(sub) % 4)
        body += sub
    return hdr + body


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        qos_data([segment(40001, 1, COOKIE)]),            # control connection
        qos_data([segment(40002, 1, COOKIE)]),            # data connection
        qos_data([segment(40002, 38, b'D' * 16),          # one A-MSDU, both connections
                  segment(40001, 38, b'\x02')]),
    ]
    write_pcap(os.path.join(out, 'iperf3-shared-packet-data.pcap'), frames,
               linktype=LINKTYPE_IEEE802_11)
