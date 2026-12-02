#!/usr/bin/env python3
# Generates test/captures/rtps_robustness.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RTPS reproducers of the robustness fixes: mkrtps_fixes55.py <outdir>.

Interface 0 is Ethernet (UDP datagrams to the RTPS heuristic), interface 1
is Exported PDU.  Frames:
  1      130 DATA submessages of a built-in writer (entity kind 0x8c) with a
         truncated payload: each one threw inside the user data dissection
         and leaked dissection depth until the datagram hit an assertion
  2      TypeObject: 40 nested modules (discovery DATA, PID_TYPE_OBJECT)
  3-6    discovery DATA of four endpoints of one participant (same GUID
         prefix, different entity ids), each with its own topic name
  7-10   user DATA of those four writers
  11     discovery DATA of a writer whose TypeObject alias refers to itself
  12     user DATA of that writer (needs rtps.enable_user_data_dissection)
  13     Exported PDU rtpsvt: HEADER_EXTENSION with a checksum field after a
         20 byte main message (needs rtps.enable_rtps_checksum_check)
Only synthetic addresses are used; nothing is captured from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import (
    LINKTYPE_ETHERNET,
    LINKTYPE_WIRESHARK_UPPER_PDU,
    Pcapng,
    eth,
    exp_pdu_tag,
    ipv4,
    udp,
)

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'
PREFIX = bytes.fromhex('0102030405060708090a0b0c')
EP = 1700000000


def rtps_header(prefix=PREFIX):
    return b'RTPS' + bytes([2, 3]) + struct.pack('!H', 0x0101) + prefix


def data_sm(writer, payload, reader=0, seq=1):
    """DATA submessage, little endian, with inline data (E and D flags)."""
    body = struct.pack('<HH', 0, 16) + struct.pack('!II', reader, writer)
    body += struct.pack('<iI', 0, seq) + payload
    return struct.pack('<BBH', 0x15, 0x05, len(body)) + body


def param(pid, val):
    val += b'\0' * (-len(val) % 4)
    return struct.pack('<HH', pid, len(val)) + val


def cdr_string(s):
    s = s + b'\0'
    return struct.pack('<I', len(s)) + s


def frame(msg, sport=7410, dport=7400):
    return eth(ipv4(udp(msg, sport, dport), 17), 0x0800)


def discovery(topic, typ, writer, seq, extra=b''):
    params = param(0x0005, cdr_string(topic)) + param(0x0007, cdr_string(typ))
    params += param(0x005a, PREFIX + struct.pack('!I', writer)) + extra
    params += struct.pack('<HH', 0x0001, 0)
    return rtps_header() + data_sm(0x000003c2, struct.pack('>HH', 0x0003, 0) + params, seq=seq)


frames = []

# 1: depth leak of the built-in InstanceStateDataResponse
payload = struct.pack('>HH', 0x0001, 0) + struct.pack('<HHIHH', 0, 8, 1, 0, 16)
msg = rtps_header()
for i in range(130):
    msg += data_sm(0x0000018c, payload, seq=i + 1)
frames.append((0, frame(msg)))

# 2: TypeObject library with 40 nested modules
lvl = struct.pack('<I', 1) + struct.pack('<HH', 0, 4) + struct.pack('<I', 24)
lvl += struct.pack('<HH', 1, 0) + struct.pack('<I', 0)
value = struct.pack('<HH', 0, 0) + lvl * 40
params = struct.pack('<HH', 0x0072, len(value)) + value + struct.pack('<HH', 0x0001, 0)
msg = rtps_header() + data_sm(0x000003c2, struct.pack('>HH', 0x0003, 0) + params)
frames.append((0, frame(msg, 7411, 7400)))

# 3-10: four endpoints of one participant, then their user data
for i in range(4):
    frames.append((0, frame(discovery(b'Topic%d' % i, b'Type%d' % i, ((i + 1) << 8) | 0x02, i + 1),
                            7412, 7400)))
for i in range(4):
    msg = rtps_header() + data_sm(((i + 1) << 8) | 0x02, struct.pack('>HH', 0x0001, 0) + b'\0' * 8, seq=i + 1)
    frames.append((0, frame(msg, 7412, 7400)))

# 11-12: TypeObject alias whose base type is itself
X = 0x1122334455667788
WRITER = 0x00000902
lib_type = struct.pack('<HH', 0, 0x7f) + b'\0' * 4 + struct.pack('<Q', X) + cdr_string(b'AAA')
body = struct.pack('<HH', 0, len(lib_type)) + lib_type
body += struct.pack('<HH', 0, 4) + struct.pack('<I', 0)
body += struct.pack('<HH', 0, 16) + struct.pack('<H', 0x7f) + b'\0' * 6 + struct.pack('<Q', X)
elem = struct.pack('<HH', 0, 4) + struct.pack('<I', 16)
elem += struct.pack('<HH', 0, len(body)) + body + struct.pack('<HH', 0x3f02, 0)
library = struct.pack('<I', 1) + elem
typeid = struct.pack('<H', 0x7f) + b'\0' * 6 + struct.pack('<Q', X)
tobj = struct.pack('<HH', 0, len(library)) + library + struct.pack('<HH', 0, len(typeid)) + typeid
tobj += struct.pack('<HH', 0x3f02, 0)
frames.append((0, frame(discovery(b'T', b'Y', WRITER, 5, param(0x0072, tobj)), 7413, 7400)))
msg = rtps_header() + data_sm(WRITER, struct.pack('>HH', 0x0001, 0) + b'\0' * 8)
frames.append((0, frame(msg, 7413, 7400)))

# 13: Exported PDU rtpsvt, inbound, HEADER_EXTENSION behind a header-only message
main = rtps_header()
he_body = b'\x11' * 4 + b'\x22' * 8 + b'\x33' * 4 + b'\x44' * 8 + b'\x55' * 16
he = struct.pack('<BBH', 0x00, 0x7f, len(he_body)) + he_body
proc = main + b'\0\0\0\0' + struct.pack('>HH', 0x00C2, len(he)) + he
vt = struct.pack('>H', 0x0100) + b'\x01'
vt += struct.pack('>HH', 0x0009, 4) + b'\x01\0\0\0'
vt += struct.pack('>HH', 0x00ff, 0) * 8
vt += struct.pack('>HH', 0x00C0, len(main)) + proc
frames.append((1, exp_pdu_tag(12, b'rtpsvt') + struct.pack('>HH', 0, 0) + vt))

w = Pcapng()
w.interface(LINKTYPE_ETHERNET)
w.interface(LINKTYPE_WIRESHARK_UPPER_PDU)
for i, (ifc, data) in enumerate(frames):
    w.packet(ifc, data, ts=(EP + i, 0))
w.write(os.path.join(OUT, 'rtps_robustness.pcapng'))
