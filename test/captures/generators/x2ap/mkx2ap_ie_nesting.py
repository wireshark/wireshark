#!/usr/bin/env python3
# Generates test/captures/x2ap_ie_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate x2ap_ie_nesting.pcap: X2AP IEs that contain themselves.

Usage: mkx2ap_ie_nesting.py <outdir>

Exported PDU records (link type 252) that name "x2ap". X2AP dispatches the
value of an IE by its id alone, so an E-RABs-Admitted-List item (IE id 1) of
a HandoverRequest can hold an IE with id 1 again. Frames 1-6 hold 2, 7, 8, 9,
20 and 600 IEs of id 1 inside each other (a few octets per level, 4 KB for 600),
the innermost one holding an IE of unknown id (65520). Frame 7 has the
unknown IE alone.
The dissector allows 8 levels of IE values: frames 1, 2 and 7 decode in full,
frames 3-6 stop at the limit with the expert info x2ap.ie_too_deep.
Without the limit the depth count of the dissector ran into its assertion
(tshark without -V).
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def olen(n):
    """Aligned PER length determinant, n < 16384."""
    return bytes([n]) if n < 128 else struct.pack('>H', 0x8000 | n)


def field(ie_id, value):
    """ProtocolIE-Field: id, criticality (2 bits, padded), open type."""
    return struct.pack('>H', ie_id) + b'\x40' + olen(len(value)) + value


def nested(depth):
    v = field(0xfff0, b'\x00')                 # innermost: an unknown IE id
    for _ in range(depth):
        v = field(1, b'\x00' + v)              # E-RABs-Admitted-List, one item
    hreq = b'\x00' + struct.pack('>H', 1) + v  # extension bit, IE count 1
    # initiatingMessage, procedureCode 0 (handoverPreparation), reject
    return b'\x00\x00\x00' + olen(len(hreq)) + hreq


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [capgen.exported_pdu(nested(d), proto='x2ap') for d in (2, 7, 8, 9, 20, 600, 0)]
    capgen.write_pcap(os.path.join(out, 'x2ap_ie_nesting.pcap'), frames,
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
