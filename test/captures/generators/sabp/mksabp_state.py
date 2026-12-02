#!/usr/bin/env python3
# Generates test/captures/sabp_state.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# SABP: the per-PDU state and the framing. Two interfaces.
# Ethernet interface:
#   frame 1  TCP segment (port 3452) with two Reset PDUs: both are shown
#   frame 2  UDP (port 3452) Write-Replace whose protocolExtensions hold
#            MessageStructure inside MessageStructure, 20 levels: stopped at
#            16 levels with the expert info sabp.too_deep
# Exported PDU interface (dissector table sabp.ies):
#   frame 3  Data-Coding-Scheme IE (UCS2)
#   frame 4  Broadcast-Message-Content IE alone: the Data-Coding-Scheme of
#            frame 3 must not be used, the encoding is "Unhandled"
# usage: mksabp_state.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import (
    IP4_A,
    IP4_B,
    LINKTYPE_ETHERNET,
    LINKTYPE_WIRESHARK_UPPER_PDU,
    Pcapng,
    eth,
    exported_pdu,
    ipv4,
    tcp,
    udp,
)

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def plen(n):
    return bytes([n]) if n < 128 else struct.pack('>H', 0x8000 | n)


def ext_field(eid, value):
    return struct.pack('>H', eid) + b'\x00' + plen(len(value)) + value


def ext_container(fields):
    return struct.pack('>H', len(fields) - 1) + b''.join(fields)


def msgstruct(depth):
    ms = b'\x00\x00' + struct.pack('>H', 1)               # 1 item, no options
    for _ in range(depth):
        item = b'\x20' + struct.pack('>H', 1) + ext_container([ext_field(16, ms)])
        ms = b'\x00' + item
    return ms


def write_replace(depth):
    msg = b'\x40\x00\x00' + ext_container([ext_field(16, msgstruct(depth))])
    return b'\x00\x00\x00' + plen(len(msg)) + msg


reset = bytes([0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00])        # Reset, no IEs
f1 = eth(ipv4(tcp(reset + reset, 40000, 3452, 1000, 0, src=IP4_A, dst=IP4_B), 6, IP4_A, IP4_B), 0x0800)
f2 = eth(ipv4(udp(write_replace(20), 40003, 3452, IP4_A, IP4_B), 17, IP4_A, IP4_B), 0x0800)

page = b'\x00A\x00B\x00C\x00D' + b'\x00' * 74                   # 82-octet page
content = bytes([1]) + page + bytes([8])                        # 1 page, info length 8
f3 = exported_pdu(bytes([0x48]), table='sabp.ies', table_value=4)
f4 = exported_pdu(struct.pack('>H', 8 * len(content) - 1) + content, table='sabp.ies', table_value=0)

w = Pcapng()
e = w.interface(LINKTYPE_ETHERNET)
x = w.interface(LINKTYPE_WIRESHARK_UPPER_PDU)
for i, (ifc, fr) in enumerate([(e, f1), (e, f2), (x, f3), (x, f4)]):
    w.packet(ifc, fr, ts=(1700000000 + i, 0))
path = os.path.join(out, 'sabp_state.pcapng')
w.write(path)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
