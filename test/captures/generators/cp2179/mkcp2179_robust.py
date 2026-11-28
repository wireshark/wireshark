#!/usr/bin/env python3
# Generates test/captures/cp2179_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small Exported PDU capture for the robustness fixes of the
CP2179 dissector (packet-cp2179.c).

CP2179 has no port, so every PDU is handed to the "cp2179" dissector by an
Exported PDU. The capture holds:
  - Special Calculation range requests whose "number of characters" is
    0xFFFF in a 7 octet PDU, from the reproducer cp2179_reqrange_alloc.py
  - Basic Scan requests of RTU 1 and responses of RTU 2 that no request
    matches, then responses of RTU 1, from the reproducer
    cp2179_resp_walk_quadratic.py scaled down
  - a response whose function code differs from the request's, and an
    RST response

Usage: mkcp2179_robust.py <output directory>

Writes cp2179-robust.pcap (committed as cp2179_robust.pcap.gz).
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import exported_pdu, write_pcap, LINKTYPE_WIRESHARK_UPPER_PDU  # noqa: E402

N = 8
RTU1 = 0x0801
RTU2 = 0x0802


def pdu(payload):
    return exported_pdu(payload, proto='cp2179')


def frames():
    F = []
    # A range request with 0xFFFF points in a 7 octet PDU
    huge = struct.pack('<HBBH', RTU1, 0x03, 0x00, 0xFFFF) + b'\x00'
    F += [pdu(huge)] * 3
    # Basic scan requests (16 bit analog) of RTU 1, 4..11
    req = struct.pack('<HBBH', RTU1, 0x00, 0x08, 0) + b'\x12\x34'
    F += [pdu(req)] * N
    # Responses of RTU 2: no request has this address word, 12..19
    resp2 = struct.pack('<HBBBH', RTU2, 0x00, 0x00, 0x00, 2) + b'\x01\x00\x12\x34'
    F += [pdu(resp2)] * N
    # Responses of RTU 1: matched with the latest request, 20..27
    resp1 = struct.pack('<HBBBH', RTU1, 0x00, 0x00, 0x00, 2) + b'\x01\x00\x12\x34'
    F += [pdu(resp1)] * N
    # A special calculation response of RTU 1: another function code than
    # the request, 28
    calc = struct.pack('<HBBBH', RTU1, 0x03, 0x01, 0x00, 4) + struct.pack('<f', 1.5) + b'\x12\x34'
    F.append(pdu(calc))
    # An RST response of RTU 1: matched without the function code, 29
    rst = struct.pack('<HBBBH', RTU1, 0x08, 0x00, 0x00, 0) + b'\x12\x34'
    F.append(pdu(rst))
    return F


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'cp2179-robust.pcap'), frames(),
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
