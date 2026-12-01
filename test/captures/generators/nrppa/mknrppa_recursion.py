#!/usr/bin/env python3
# Generates test/captures/nrppa_ie_recursion.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small NRPPa capture for the nesting of IEs.

Cause.choice-Extension (ProtocolIE-Single-Container) is dispatched by IE
id through nrppa.ies, so a Cause IE can nest itself without limit. Each
level is 5 bytes of aligned PER, the open type length is 16383 at every
level (the rest of the data is used).

Exported PDU records (dissector "nrppa"), NRPPa ErrorIndication:
  1. a Cause IE nested 20 levels deep (the limit is 8);
  2. a valid Cause IE.

Usage: mknrppa_recursion.py <output directory>
Writes nrppa-ie-recursion.pcap.
"""
import os
import struct
import sys

out = sys.argv[1] if len(sys.argv) > 1 else '.'
LEVELS = 20
OT_LEN = b'\xbf\xff'
LEVEL = b'\xc0' + struct.pack('>H', 0) + b'\x00' + OT_LEN   # choice-Extension, id-Cause (0), reject
INNER = b'\x00\x00'                                         # radioNetwork, value 0


def pdu(cause):
    err_ind = b'\x00' + struct.pack('>H', 1) + struct.pack('>H', 0) + b'\x40' + OT_LEN + cause
    # NRPPA-PDU: initiatingMessage, procedureCode 0 (errorIndication), ignore, transaction ID 1
    return b'\x00' + b'\x00' + b'\x40' + struct.pack('>H', 1) + OT_LEN + err_ind


def tlv(tag, val):
    return struct.pack('>HH', tag, len(val)) + val


recs = [tlv(12, b'nrppa') + tlv(0, b'') + pdu(LEVEL * LEVELS + INNER),
        tlv(12, b'nrppa') + tlv(0, b'') + pdu(INNER)]
with open(os.path.join(out, 'nrppa-ie-recursion.pcap'), 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 252))
    for i, rec in enumerate(recs):
        f.write(struct.pack('<IIII', 1, i, len(rec), len(rec)))
        f.write(rec)
