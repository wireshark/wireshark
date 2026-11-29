#!/usr/bin/env python3
# Generates test/captures/dccp_mp_lengths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the DCCP option lengths (MP-DCCP).

Options with a length that does not fit their type used to be added with
integer fields of the wrong size or at the wrong offset, which threw an
exception and cut the rest of the packet. The capture is DCCP over IPv4
(protocol 33) in Ethernet; every packet is a DCCP-Data packet with
extended sequence number 1000 and a payload of eight octets "PAYLOAD!"
unless noted:

  1  Change R (34) of the MP_CAPABLE feature (10) with two value octets
  2  MP_HMAC (46, subtype 5) with 2 octets instead of 20
  3  MP_SEQ (46, subtype 4) with 1 octet instead of 6
  4  MP_REMOVEADDR (46, subtype 8) with 2 octets instead of 1
  5  MP_FAST_CLOSE (46, subtype 2) with 2 octets
  6  MP_EXP (46, subtype 11) with 2 octets
  7  MP_SEQ with 1 octet at the very end of the packet (no payload, no
     padding)
  8  an option whose length is past the end of the options area
  9  a short (24 bit) sequence number

Usage: mkdccp_mp_lengths.py <output directory>

Writes dccp-mp-lengths.pcap.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, write_pcap  # noqa: E402

PAYLOAD = b'PAYLOAD!'


def dccp(opts, payload=PAYLOAD, ptype=2):
    """A DCCP packet with the extended (48 bit) sequence number 1000."""
    opts += b'\0' * ((-len(opts)) % 4)
    doff = (16 + len(opts)) // 4
    hdr = struct.pack('!HHBBHBB', 5001, 5002, doff, 0, 0, (ptype << 1) | 1, 0)
    hdr += (1000).to_bytes(6, 'big')
    return hdr + opts + payload


def frame(d):
    return eth(ipv4(d, 33, src='192.0.2.1', dst='192.0.2.2'), 0x0800)


def frames():
    short = struct.pack('!HHBBHBBH', 5001, 5002, 3, 0, 0, 2 << 1, 0, 7) + b'DATA'
    return [
        frame(dccp(bytes([34, 5, 10, 1, 2]))),
        frame(dccp(bytes([46, 5, 5, 0, 0]))),
        frame(dccp(bytes([46, 4, 4, 7]))),
        frame(dccp(bytes([46, 5, 8, 1, 2]))),
        frame(dccp(bytes([46, 5, 2, 1, 2]))),
        frame(dccp(bytes([46, 5, 11, 1, 2]))),
        frame(dccp(bytes([46, 4, 4, 7]), payload=b'')),
        frame(dccp(bytes([46, 40, 4, 7]))),
        frame(short),
    ]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'dccp-mp-lengths.pcap'), frames())


if __name__ == '__main__':
    main()
