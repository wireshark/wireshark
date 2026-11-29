#!/usr/bin/env python3
# Generates test/captures/gvcp_reqid_walk.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a GVCP capture with many commands that share one request ID.
Usage: mkgvcp_reqid.py <outdir>

Writes gvcp_reqid_walk.pcap: 200 DISCOVERY commands from one host to one
device, all with request ID 7, each followed by its acknowledge (also
request ID 7).  On a later pass every frame must find its transaction
without walking the list of all commands with that request ID.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

HOST, CAM = '192.0.2.1', '192.0.2.2'
MAC_H, MAC_C = bytes([2, 0, 0, 0, 0, 1]), bytes([2, 0, 0, 0, 0, 2])
REQ = 7
N = 200


def frame(payload, sport, dport, src, dst, smac, dmac, ident):
    udp = capgen.udp(payload, sport, dport, src=src, dst=dst)
    ip = capgen.ipv4(udp, 17, src=src, dst=dst, ident=ident)
    return capgen.eth(ip, 0x0800, dst=dmac, src=smac)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    cmd = struct.pack('>BBHHH', 0x42, 0x01, 0x0002, 0, REQ)
    body = bytes(248)
    ack = struct.pack('>HHHH', 0, 0x0003, len(body), REQ) + body
    frames = []
    for i in range(N):
        frames.append(frame(cmd, 50000, 3956, HOST, CAM, MAC_H, MAC_C, 2 * i + 1))
        frames.append(frame(ack, 3956, 50000, CAM, HOST, MAC_C, MAC_H, 2 * i + 2))
    capgen.write_pcap(os.path.join(outdir, 'gvcp_reqid_walk.pcap'), frames)


main()
