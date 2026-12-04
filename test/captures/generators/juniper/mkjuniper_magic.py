#!/usr/bin/env python3
# Generates test/captures/juniper_magic.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Juniper packets without the "MGC" magic number (synthetic).

Usage: mkjuniper_magic.py <outdir>

A pcapng file with one interface per Juniper link type. Frame 1 is a
valid Juniper Ethernet packet: "MGC", the flags octet 0x00 and an Ethernet
frame that carries IPv4 and UDP. Frames 2-14 are one packet for each of 13 Juniper link types (also
Ethernet) that start with "XYZ" instead of the magic number and are
followed by the same Ethernet frame: the dissector reports the missing
magic number and stops. (The Virtual Network link type, 184, has its own
header format and is not part of this.)
Every packet is built here; nothing comes from a real network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import Pcapng, eth, ipv4, udp

# MLPPP, MLFR, GGSN, ATM2, SVCS, ATM1, PPPOE, ETHER, PPP, FRELAY, CHDLC, VP, ST
LINKTYPES = [130, 131, 133, 135, 136, 137, 167, 178, 179, 180, 181, 183, 200]

inner = eth(ipv4(udp(b'payload', 40000, 50000), 17), 0x0800)

w = Pcapng()
ether = w.interface(178)
w.packet(ether, b'MGC\x00' + inner, ts=(1700000000, 0))
for i, lt in enumerate(LINKTYPES):
    ifc = ether if lt == 178 else w.interface(lt)
    w.packet(ifc, b'XYZ\x00' + inner, ts=(1700000001 + i, 0))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
w.write(os.path.join(out, 'juniper_magic.pcapng'))
