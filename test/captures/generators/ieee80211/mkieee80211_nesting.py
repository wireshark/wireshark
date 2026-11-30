#!/usr/bin/env python3
# Generates test/captures/ieee80211_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IEEE 802.11: beacons with nested elements.

Usage: mkieee80211_nesting.py <outdir>

Writes ieee80211-nesting.pcap (LINKTYPE_IEEE802_11): frame 1 is a beacon whose
body is 40 MSCS Descriptor elements, each followed by the next one as its
subelement; frame 2 is a beacon with Multiple BSSID elements nested 12 deep
through the Nontransmitted BSSID Profile subelement.  Elements over 255 bytes
use the Fragment element (242).  Addresses are made up.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import write_pcap  # noqa: E402

MSCS_DEPTH = 40
MBSSID_DEPTH = 12
BCAST = bytes.fromhex('ffffffffffff')
BSSID = bytes.fromhex('020000000001')


def elem(tag, body):
    """Element, with Fragment elements when the body is over 255 bytes."""
    if len(body) <= 255:
        return bytes([tag, len(body)]) + body
    r = bytes([tag, 255]) + body[:255]
    rest = body[255:]
    while rest:
        r += bytes([242, len(rest[:255])]) + rest[:255]
        rest = rest[255:]
    return r


def beacon(elements):
    hdr = b'\x80\x00\x00\x00' + BCAST + BSSID + BSSID + b'\x10\x00'
    fixed = bytes(8) + struct.pack('<HH', 100, 0x0401)
    return hdr + fixed + elem(0, b'test') + elements


def mscs():
    inner = b''
    for _ in range(MSCS_DEPTH):
        # extension 88, request type add, user priority control, stream timeout
        inner = elem(0xFF, bytes([88, 0, 0xff, 0x07]) + struct.pack('<I', 1000) + inner)
    return beacon(inner)


def mbssid():
    e = elem(71, b'\x01')
    for _ in range(MBSSID_DEPTH):
        # max BSSID indicator 1, subelement 0 with the length of the nested element
        e = elem(71, b'\x01\x00' + bytes([len(e)]) + e)
    return beacon(e)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(outdir, 'ieee80211-nesting.pcap'), [mscs(), mbssid()], linktype=105)


main()
