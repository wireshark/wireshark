#!/usr/bin/env python3
# TN3270 state on later passes capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Telnet/TN3270: the TN3270 flag of a connection is set while the first
pass dissects the terminal type negotiation. A later pass (tshark -2, the GUI)
used to find the flag already set in the frames before the negotiation and
dissected their plain telnet text as TN3270.

Connection 1 (frames 1-11): a plain text banner and a client line before
the TERMINAL-TYPE IBM-3278-5 negotiation (frames 3-8), then three TN3270
records: an erase/write alternate with SBA 144 (model 5, 27x132), a client
ENTER and an erase/write to the default size.
Connection 2 (frames 12-18): a plain banner, then IBM-3179-2 negotiated.

One pass and two passes must show the same protocol and Info column in
every frame.

Usage: mktn3270_twopass.py [<output directory>]

Writes tn3270_twopass_state.pcap. Every packet is built here; nothing comes
from a real network.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

IAC, DO, WILL, SB, SE, EOR = 255, 253, 251, 250, 240, 239
OPT_TTYPE, OPT_EOR = 24, 25


def sb(opt, data):
    return bytes([IAC, SB, opt]) + data + bytes([IAC, SE])


def rec(d):
    return d.replace(b'\xff', b'\xff\xff') + bytes([IAC, EOR])


def ttype(flow, frames, name):
    frames.append(flow.recv(bytes([IAC, DO, OPT_TTYPE])))
    frames.append(flow.send(bytes([IAC, WILL, OPT_TTYPE])))
    frames.append(flow.recv(sb(OPT_TTYPE, b'\x01')))
    frames.append(flow.send(sb(OPT_TTYPE, b'\x00' + name)))
    frames.append(flow.recv(bytes([IAC, DO, OPT_EOR, IAC, WILL, OPT_EOR])))
    frames.append(flow.send(bytes([IAC, WILL, OPT_EOR, IAC, DO, OPT_EOR])))


def main(out):
    frames = []
    a = TcpFlow(sport=40001, dport=23, checksum=True)
    frames.append(a.recv(b'login banner, plain telnet text\r\n'))
    frames.append(a.send(b'user\r\n'))
    ttype(a, frames, b'IBM-3278-5')
    frames.append(a.recv(rec(bytes([0x7E, 0xC3, 0x11, 0x00, 0x90]) + 'ABC'.encode('cp037'))))
    frames.append(a.send(rec(bytes([0x7D, 0x00, 0x90]) + 'X'.encode('cp037'))))
    frames.append(a.recv(rec(bytes([0xF5, 0xC3, 0x11, 0x00, 0x90]) + 'D'.encode('cp037'))))
    b = TcpFlow(sport=40003, dport=23, checksum=True, ip_ident=1000)
    frames.append(b.recv(b'another plain banner\r\n'))
    ttype(b, frames, b'IBM-3179-2')
    write_pcap(os.path.join(out, 'tn3270_twopass_state.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
