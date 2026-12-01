#!/usr/bin/env python3
# Generates test/captures/ngap_ie_recursion.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small NGAP capture for the nesting of IEs.

The ngap.ies table is consulted by IE id only, so a Cause IE can carry a
Cause IE in its choice-Extensions alternative, and so on. Each level is
6 bytes of aligned PER; the open type length is 16383 at every level, so
the lengths need not nest (the rest of the data is used).

Frames (Ethernet/IPv4/SCTP, port 38412, PPI 60), NGAP ErrorIndication:
  1. a Cause IE nested 20 levels deep (the limit is 8);
  2. three DATA chunks in one frame: two whose Cause IE nests 20 levels
     and ends truncated (an exception leaves the nested IEs), then one
     valid Cause IE, which must still be dissected;
  3. a valid Cause IE.

Usage: mkngap_recursion.py <output directory>
Writes ngap-ie-recursion.pcap.
"""
import os
import struct
import sys

out = sys.argv[1] if len(sys.argv) > 1 else '.'
LEVELS = 20
OT_LEN = b'\xbf\xff'
LEVEL = b'\xa0' + struct.pack('>H', 15) + b'\x00' + OT_LEN   # Cause choice-Extensions, id-Cause, reject
TRUNC = b'\xa0'               # choice-Extensions with the IE id missing
INNER = b'\x00\x00'           # radioNetwork, value 0


def ngap_pdu(cause):
    err_ind = b'\x00' + struct.pack('>H', 1) + struct.pack('>H', 15) + b'\x40' + OT_LEN + cause
    return b'\x00' + b'\x09' + b'\x40' + OT_LEN + err_ind


def data_chunk(payload, tsn, ppi=60):
    pad = (-len(payload)) % 4
    return struct.pack('>BBHIHHI', 0, 3, 16 + len(payload), tsn, 0, tsn & 0xffff, ppi) + payload + b'\x00' * pad


def ipv4(payload, proto):
    hdr = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                      bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2]))
    s = sum(struct.unpack('>10H', hdr))
    s = (s & 0xffff) + (s >> 16)
    s = (s & 0xffff) + (s >> 16)
    return hdr[:10] + struct.pack('>H', ~s & 0xffff) + hdr[12:] + payload


def frame(chunks):
    sctp = struct.pack('>HHII', 38412, 38412, 0x01020304, 0)    # checksum not verified by default
    sctp += b''.join(chunks)
    return b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01' + b'\x08\x00' + ipv4(sctp, 132)


frames = [
    frame([data_chunk(ngap_pdu(LEVEL * LEVELS + INNER), 1)]),
    frame([data_chunk(ngap_pdu(LEVEL * LEVELS + TRUNC), 2),
           data_chunk(ngap_pdu(LEVEL * LEVELS + TRUNC), 3),
           data_chunk(ngap_pdu(INNER), 4)]),
    frame([data_chunk(ngap_pdu(INNER), 5)]),
]
with open(os.path.join(out, 'ngap-ie-recursion.pcap'), 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
    for i, fr in enumerate(frames):
        f.write(struct.pack('<IIII', 1, i, len(fr), len(fr)))
        f.write(fr)
