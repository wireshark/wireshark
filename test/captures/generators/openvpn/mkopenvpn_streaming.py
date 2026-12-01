#!/usr/bin/env python3
# Generates test/captures/openvpn_streaming.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the OpenVPN P_CONTROL streaming reassembly capture.

Usage: mkopenvpn_streaming.py <outdir>

Writes openvpn_streaming.pcap, two UDP frames on port 1194. Frame 1 is a
P_CONTROL_V1 whose TLS data starts with 0x16 but has no valid record
version, so the first pass treats it as continuation data. Frame 2 is a
TLS 1.2 record, which sets the TLS version. A second pass then parses
frame 1 as a record header and asks for more data.
Synthetic: nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def p_control(pid, payload):
    # opcode P_CONTROL_V1, key 0, session id, no acks, message packet-id
    return bytes([0x20]) + struct.pack('>Q', 0x1122334455667788) + b'\x00' + struct.pack('>I', pid) + payload


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
f1 = bytes.fromhex('16c64f2b7544222e31204781d9d61ca0497e8d')
f2 = bytes([0x17, 0x03, 0x03]) + struct.pack('>H', 20) + bytes(range(1, 21))
frames = []
for pid, data in ((12, f1), (38, f2)):
    ip = capgen.ipv4(capgen.udp(p_control(pid, data), 1194, 1194), 17)
    frames.append(capgen.eth(ip, 0x0800))
capgen.write_pcap(os.path.join(outdir, 'openvpn_streaming.pcap'), frames)
