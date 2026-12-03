#!/usr/bin/env python3
# Generates test/captures/sane_two_responses.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SANE (TCP port 6566): the authorization flow where one segment from the
server holds two response PDUs, the AUTHORIZE response and the OPEN
response that follows it. Each PDU gets its own expected opcode (AUTHORIZE
for the first, OPEN for the second); the opcode of the first PDU used to
be used for both.

usage: mksane_two_responses.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

OPEN, AUTH = 2, 9


def w(*words):
    return b''.join(struct.pack('>I', x) for x in words)


def s(text):
    d = text.encode() + b'\0' if text else b''
    return w(len(d)) + d


out = sys.argv[1] if len(sys.argv) > 1 else '.'
flow = capgen.TcpFlow(40310, 6566)
frames = [flow.send(w(OPEN) + s('net:scanner1'))]
frames.append(flow.recv(w(0, 0) + s('scanner1$MD5$abcdef')))            # needs authorization
frames.append(flow.send(w(AUTH) + s('scanner1$MD5$abcdef') + s('alice') + s('not-a-real-password')))
frames.append(flow.recv(w(0) + w(0, 8) + s('')))                        # authorize + open responses
capgen.write_pcap(os.path.join(out, 'sane_two_responses.pcap'), frames)
