#!/usr/bin/env python3
# Telnet TN3270 stream without record end capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Telnet in TN3270 mode with a host that never sends IAC EOR.

In TN3270 and TN5250 mode dissect_telnet() asked TCP for one more segment
as long as the data held no unescaped IAC. A peer that never sends IAC made
TCP rebuild the whole reassembled stream for every segment and the IAC
scan run over it again: quadratic cost in the number of segments. The
dissector now asks for more data only while less than 64 KB are waiting
and hands what has accumulated to the TN3270 dissector at that size.

Connection 1: TERMINAL-TYPE IBM-3278-2 is negotiated, then the host sends
70 segments of 1000 bytes of 0x40 (EBCDIC space) without any IAC (frames
7-76). Connection 2 (frames 77-): the same for 5 segments only, which is
below the limit, followed by a record end (IAC EOR).

Usage: mktelnet_noeor.py [<output directory>]

Writes telnet_tn3270_noeor.pcap. Every packet is built here; nothing comes
from a real network.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

IAC, DONT, DO, WONT, WILL, SB, SE, EOR = 255, 254, 253, 252, 251, 250, 240, 239
OPT_TTYPE, OPT_EOR = 24, 25


def sb(opt, data):
    return bytes([IAC, SB, opt]) + data + bytes([IAC, SE])


def negotiate(flow, frames, name):
    frames.append(flow.recv(bytes([IAC, DO, OPT_TTYPE])))
    frames.append(flow.send(bytes([IAC, WILL, OPT_TTYPE])))
    frames.append(flow.recv(sb(OPT_TTYPE, b'\x01')))
    frames.append(flow.send(sb(OPT_TTYPE, b'\x00' + name)))
    frames.append(flow.recv(bytes([IAC, DO, OPT_EOR, IAC, WILL, OPT_EOR])))
    frames.append(flow.send(bytes([IAC, WILL, OPT_EOR, IAC, DO, OPT_EOR])))


def main(out):
    frames = []
    a = TcpFlow(sport=40001, dport=23, checksum=True)
    negotiate(a, frames, b'IBM-3278-2')
    for _ in range(70):
        frames.append(a.recv(bytes([0x40]) * 1000))
    b = TcpFlow(sport=40002, dport=23, checksum=True, ip_ident=1000)
    negotiate(b, frames, b'IBM-3278-2')
    for _ in range(5):
        frames.append(b.recv(bytes([0x40]) * 1000))
    frames.append(b.recv(bytes([0x40, IAC, EOR])))
    write_pcap(os.path.join(out, 'telnet_tn3270_noeor.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
