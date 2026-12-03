#!/usr/bin/env python3
# Generates test/captures/teap_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic Diameter capture for the TEAP nesting counter fix.
Usage: mkteap_robust.py <output directory>

Writes teap-robustness.pcap (Ethernet, TCP port 3868).  One Diameter
message holds 17 EAP-Payload AVPs with an EAP TEAP request whose outer TLV is
one octet long (reading the TLV header throws; Diameter catches the
exception for each AVP) and, last, an EAP TEAP request with a valid Result
TLV (Success).  The TEAP nesting counters used to leak with every throwing
AVP, so the last one was reported as "TEAP TLVs nested too deeply".
All packets are built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def eap_teap(ident, outer):
    body = bytes([55, 0x11]) + struct.pack(">I", len(outer)) + outer   # type TEAP, flags O|v1
    return struct.pack(">BBH", 1, ident, 4 + len(body)) + body


def avp(code, data):
    a = struct.pack(">IB", code, 0x40) + (8 + len(data)).to_bytes(3, "big") + data
    return a + b"\0" * (-len(a) % 4)


def main(out):
    bad = b"\x00"                              # 1 byte: TLV header read throws
    good = struct.pack(">HHH", 0x8003, 2, 1)   # Result TLV, Success
    avps = b"".join(avp(462, eap_teap(i + 1, bad)) for i in range(17))
    avps += avp(462, eap_teap(100, good))
    dia = bytes([1]) + (20 + len(avps)).to_bytes(3, "big") + bytes([0x80]) + (268).to_bytes(3, "big")
    dia += struct.pack(">III", 5, 1, 1) + avps
    frame = capgen.eth(capgen.ipv4(capgen.tcp(dia, 40000, 3868, seq=1, src='192.0.2.1',
                                              dst='192.0.2.2'), 6, src='192.0.2.1',
                                   dst='192.0.2.2'), 0x0800)
    capgen.write_pcap(os.path.join(out, 'teap-robustness.pcap'), [frame])


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
