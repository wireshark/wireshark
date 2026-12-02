#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the synthetic PPI capture ppi-ampdu.pcap (committed as
# test/captures/ppi_ampdu.pcap.gz).
#
# LINKTYPE_PPI frames that each carry one 802.11 ACK control frame as an
# MPDU of an A-MPDU (PPI 802.11n MAC extension field, aggregate flag, A-MPDU
# ID in the field). Three A-MPDUs: ID 0x1111 of six MPDUs and ID 0x2222 of
# three MPDUs (the last MPDU of each has the More-Aggregates flag clear),
# and ID 0x3333 of 130 MPDUs, which is more than the 128 the dissector
# keeps. The A-MPDUs follow each other.
# Usage: mkppi_ampdu.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

# 802.11 ACK control frame: frame control, duration, receiver address
MPDU = bytes([0xd4, 0x00, 0x00, 0x00]) + bytes([0x02, 0, 0, 0, 0, 0x01])
IS_AGGREGATE = 0x10
MORE_AGGREGATES = 0x20


def ppi_frame(ampdu_id, more):
    flags = IS_AGGREGATE | (MORE_AGGREGATES if more else 0)
    nmac = struct.pack('<HH', 3, 12) + struct.pack('<II', flags, ampdu_id) + b'\x00' + b'\x00' * 3
    hdr = struct.pack('<BBHI', 0, 0, 8 + len(nmac), 105) + nmac
    return hdr + MPDU


def ampdu(ampdu_id, count):
    return [ppi_frame(ampdu_id, i < count - 1) for i in range(count)]


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = ampdu(0x1111, 6) + ampdu(0x2222, 3) + ampdu(0x3333, 130)
    cg.write_pcap(os.path.join(outdir, 'ppi-ampdu.pcap'), frames, linktype=192)


main()
