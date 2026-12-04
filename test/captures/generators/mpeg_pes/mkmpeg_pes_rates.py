#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for mpeg_pes_rates.pcap (committed as
test/captures/mpeg_pes_rates.pcap.gz).

Usage: mkmpeg_pes_rates.py <outdir>

Exported PDU frames for the mpeg-pes dissector:
  1  PES header with ES_rate 1 (50 bytes/s) and a P-STD buffer size of 0x1fff
     in units of 1024 bytes (8387584 bytes)
  2  ES_rate 0x3fffff (the 22 bit maximum, 209715150 bytes/s) and a P-STD
     buffer size of 0x1abc in units of 128 bytes (876032 bytes)
  3  program stream pack header with a program mux rate of 0x3fffff
     (209715150 bytes/s), which does not fit the old 24 bit field type
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import mpeglib

PFX = b'\x00\x00\x01'


def pes(es_rate, pstd):
    hdr = bytes([0x80, 0x11, 6])                 # '10', ES_RATE|EXTENSION, header data length
    hd = ((1 << 23) | (es_rate << 1) | 1).to_bytes(3, 'big')   # markers, 22 bit ES_rate
    hd += bytes([0x10])                          # PES extension flags: P-STD buffer
    hd += struct.pack('>H', 0x4000 | pstd)       # '01', scale, 13 bit size
    body = hdr + hd + b'\x11\x22\x33\x44'
    return PFX + b'\xe0' + struct.pack('>H', len(body)) + body


def pack_header(rate):
    scr = bytes([0x44, 0x01, 0x01, 0x01, 0x01, 0x01])   # '01' marker, SCR 0
    return (PFX + b'\xba' + scr + bytes([(rate >> 14) & 0xff, (rate >> 6) & 0xff,
                                         ((rate & 0x3f) << 2) | 3, 0xf8]))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [mpeglib.exp_pdu('mpeg-pes', pes(1, 0x2000 | 0x1fff)),
              mpeglib.exp_pdu('mpeg-pes', pes(0x3fffff, 0x1abc)),
              mpeglib.exp_pdu('mpeg-pes', pack_header(0x3fffff))]
    mpeglib.write_pcap(os.path.join(outdir, 'mpeg_pes_rates.pcap'), frames,
                       mpeglib.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
