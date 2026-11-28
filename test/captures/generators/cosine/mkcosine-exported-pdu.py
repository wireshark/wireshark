#!/usr/bin/env python3
# Generates test/captures/cosine_exported_pdu.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture that reaches the CoSine dissector
(packet-cosine.c) through Exported PDU.

The CoSine dissector reads the CoSine pseudo-header of the record. Reached
through Exported PDU (dissector name "cosine"), the record is not a
CoSine one, and its pseudo-header holds what the previous record left in
the union. The capture has an ERF record whose pseudo-header bytes are all
non-zero, so that they overlap the whole CoSine interface name, followed
by an Exported PDU record naming the cosine dissector. Every block is
built from scratch with struct; no captured traffic is used.

Usage: mkcosine-exported-pdu.py <output directory>

Writes:
  cosine-exported-pdu.pcapng   an ERF record, then an Exported PDU record
                               for the cosine dissector
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import Pcapng, exported_pdu, LINKTYPE_WIRESHARK_UPPER_PDU  # noqa: E402

LINKTYPE_ERF = 197


def erf_record():
    # 16 octet header, all bytes non-zero, type 0x82 (extension header, Ethernet)
    erf = struct.pack('<Q', 0x4141414141414141)
    erf += bytes([0x82, 0x41]) + struct.pack('>HHH', 0x4141, 0x4141, 0x4141)
    # 16 extension headers kept in the pseudo-header and a last one skipped
    for _ in range(16):
        erf += bytes([0xC1]) + b'\x41' * 7
    erf += bytes([0x01]) + b'\x41' * 7
    erf += bytes([0x41, 0x41])      # Ethernet subheader (offset, pad)
    erf += b'\x41' * 60             # frame data
    return erf


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    erf_if = w.interface(LINKTYPE_ERF)
    exp_if = w.interface(LINKTYPE_WIRESHARK_UPPER_PDU)
    w.packet(erf_if, erf_record(), ts=(1700000000, 0))
    w.packet(exp_if, exported_pdu(b'\x45' + b'\0' * 30, proto='cosine'), ts=(1700000001, 0))
    w.write(os.path.join(out, 'cosine-exported-pdu.pcapng'))


if __name__ == '__main__':
    main()
