#!/usr/bin/env python3
# Generates test/captures/saprouter_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SAP Router: the route state is kept per message.

Usage: mksaprouter_state.py <outdir>   (writes saprouter-state.pcap)

One connection to the router port 3299: a route to hostA port 3200, the
NI_PONG, a SAP Diag message (dissected as Diag because the route ends in port
3200), a second route to hostB port 3600 (SAP MS) and its NI_PONG.  A second pass must give each message the route it had in the first
pass, not the last route of the conversation.  Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from sapcov_lib import Cap, Flow, ni


def route(rs):
    return b'NI_ROUTE\0' + bytes([2, 39, 1, 0, 0, 0, 0]) + struct.pack('!II', len(rs), 0) + rs


def build(out):
    c = Cap()
    f = Flow(c, '192.0.2.1', '192.0.2.201', 40000, 3299)
    diag = bytes([0, 0, 0, 0, 0, 0, 0, 0]) + bytes([0x10, 0x04, 0x1c]) + struct.pack('!H', 4) + b'USER'
    f.send(ni(route(b'hostA\0' + b'3200\0' + b'\0')))
    f.send(ni(b'NI_PONG\0'), False)
    f.send(ni(diag))
    f.send(ni(route(b'hostB\0' + b'3600\0' + b'\0')))
    f.send(ni(b'NI_PONG\0'), False)
    c.write(os.path.join(out, 'saprouter-state.pcap'))


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
