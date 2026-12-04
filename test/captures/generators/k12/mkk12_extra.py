#!/usr/bin/env python3
# Generates test/captures/k12_extra.rf5.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""A K12 (.rf5) file whose records carry different extra information
(synthetic).

Usage: mkk12_extra.py <outdir>

The file has one source description record (port "port1", stack file
"stack_fp.stk") and five packet records of that port. Every packet holds a
short frame and, after the frame, the extra information that the K12
dissector hands to the FP dissector (the UMTS FP stack): the frame type
(control, 0x0011), the radio mode (FDD), the direction and the channel
type at offset 21. The channel types are RACH, FACH, DCH, a record without
extra information and RACH again with a shorter block of extra information.
Each record has to see its own extra information.
Nothing here is captured traffic.
"""
import os
import struct
import sys

SRC_ID = 0x00123456
FRAME = b'\x01\x00\x00\x00\x00\x00'
RECORD_ALIGN = 4


def pad4(b):
    return b + b'\0' * (-len(b) % RECORD_ALIGN)


def srcdesc():
    name = b'port1\0\0\0'
    stack = b'stack_fp.stk\0\0\0\0'
    rec = bytearray(0x24)
    struct.pack_into('>I', rec, 4, 0x00070041)
    struct.pack_into('>I', rec, 0xc, SRC_ID)
    rec[0x1a] = 0x01
    struct.pack_into('>HHH', rec, 0x1e, 0, len(name), len(stack))
    rec += name + stack
    struct.pack_into('>I', rec, 0, len(rec))
    return bytes(rec)


def extra(channel_type, length=32, direction=1):
    e = bytearray(length)
    struct.pack_into('>H', e, 0, 0x0011)    # control frame
    e[14] = 1                               # FDD
    e[15] = direction                       # 1 uplink, 2 downlink
    e[21] = channel_type
    return bytes(e)


def packet(n, extra_info):
    rec = bytearray(0x20)
    struct.pack_into('>I', rec, 4, 0x00010020)
    struct.pack_into('>I', rec, 8, len(FRAME))
    struct.pack_into('>I', rec, 0xc, SRC_ID)
    struct.pack_into('>Q', rec, 0x18, 2000000 * (1000 + n))
    rec += FRAME + extra_info
    rec = pad4(bytes(rec))
    return struct.pack('>I', len(rec)) + rec[4:]


records = [srcdesc(),
           packet(0, extra(4, 32, 1)),          # RACH
           packet(1, extra(5, 32, 2)),          # FACH
           packet(2, extra(8, 32, 1)),          # DCH
           packet(3, b''),                      # no extra information
           packet(4, extra(4, 24, 1))]          # RACH, 24 octets

body = b'\0' * 16 + b''.join(records)           # the 16 octet blob of the first page
hdr = bytearray(512)
hdr[0:8] = bytes([0x00, 0x00, 0x02, 0x00, 0x12, 0x05, 0x00, 0x10])
struct.pack_into('>I', hdr, 0x08, 512 + len(body))
struct.pack_into('>I', hdr, 0x0C, 8192)
struct.pack_into('>I', hdr, 0x24, len(records))
struct.pack_into('>I', hdr, 0x2C, len(records))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
with open(os.path.join(out, 'k12_extra.rf5'), 'wb') as f:
    f.write(bytes(hdr) + body)
