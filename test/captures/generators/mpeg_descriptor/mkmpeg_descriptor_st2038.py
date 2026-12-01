#!/usr/bin/env python3
# MPEG descriptor: nested SMPTE ST 2038 descriptors
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MPEG descriptor: the SMPTE ST 2038 ANC data descriptor (tag 0xC4)
contains descriptors. Its payload was dissected as a descriptor loop on
the parent buffer, so the bytes "C4 FF C4 FF ..." nested once per two bytes
of the section and only the tree depth limit stopped it. The payload is now
a subset of the descriptor and the nesting is limited to 16 levels, with
the expert info mpeg_descr.nesting_too_deep ("MPEG Descriptor: Bound the
nesting of ST 2038 descriptors").

Usage: mkmpeg_descriptor_st2038.py [<output directory>]

Writes mpeg-descriptor-st2038.pcap (192.0.2.1 -> 198.51.100.1, UDP port
5004, found by the mp2t_udp heuristic):
  1  a PMT section of 4098 bytes in 23 TS packets (PID 0x100) whose
     program info loop is "C4 FF" repeated
  2  a PMT with one ST 2038 descriptor that holds one empty descriptor
     (no nesting error)
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402


def pmt(desc_bytes, sect_len, info_len):
    hdr = bytes([0x02]) + struct.pack('>H', 0xB000 | (sect_len & 0xFFF))
    hdr += struct.pack('>H', 1)  # program number
    hdr += bytes([0xC1, 0, 0])  # version 0, current, section 0 of 0
    hdr += struct.pack('>H', 0xE100)  # PCR PID
    hdr += struct.pack('>H', 0xF000 | info_len)
    return hdr + desc_bytes


def ts_stream(sect, pid=0x0100, cc=0):
    data = b'\x00' + sect  # pointer field
    stream = b''
    first = True
    while data:
        chunk, data = data[:184], data[184:]
        chunk += b'\xFF' * (184 - len(chunk))
        stream += struct.pack('>BHB', 0x47, (0x4000 if first else 0) | pid, 0x10 | cc) + chunk
        cc = (cc + 1) & 0xF
        first = False
    return stream


def datagram(payload):
    return eth(ipv4(udp(payload, 40000, 5004, '192.0.2.1', '198.51.100.1'), 17,
                    src='192.0.2.1', dst='198.51.100.1'), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    # section_length 4095 (the largest): 9 bytes after the length field, the
    # descriptors of the program info loop and the 4-byte CRC
    info_len = 4095 - 9 - 4
    sect = pmt(b'\xC4\xFF' * (info_len // 2), 4095, info_len) + bytes(4)
    assert len(sect) == 4098
    # an ST 2038 descriptor holding one descriptor of tag 5, length 0
    small = pmt(b'\xC4\x02\x05\x00', 9 + 4 + 4, 4) + bytes(4)
    # 23 TS packets carry the first section; the counter goes on in the second
    frames = [datagram(ts_stream(sect)), datagram(ts_stream(small, cc=7))]
    write_pcap(os.path.join(outdir, 'mpeg-descriptor-st2038.pcap'), frames)


main()
