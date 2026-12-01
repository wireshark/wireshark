#!/usr/bin/env python3
# Generates test/captures/oran_bfw_bounds.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small O-RAN FH CUS capture for the beamforming weight tap
bounds and the per-message flow results.

Ethernet frames (ethertype 0xAEFE), eCPRI over default preferences:
  1. C-plane ST1, SE 21 (ciPrbGroupSize 2) before SE 11 with one bundle of
     100 weights (more than the 64 entries of the tap arrays);
  2. C-plane ST1, SE 1 with block floating point weights (bfwCompMeth 1)
     for the default 32 antennas;
  3. C-plane ST1, SE 1 with 128 uncompressed weights; it is meant for
     -o oran_fh_cus.oran.num_bf_antennas:128;
  4. U-plane message;
  5. a frame with two U-plane eCPRI messages with sequence number gaps
     (the flow results are keyed per message: both gaps are reported, in
     one and in two passes).

Usage: mkoran_bfw.py <output directory>
Writes oran-bfw-bounds.pcap.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, write_pcap  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def cplane_frame(section, seq):
    cplane = struct.pack('>HH', 0x0000, (seq << 8) | 0x80)  # ecpriRtcid, seqId, E=1
    cplane += bytes([0x90, 0, 0, 0,                         # DL, frame/subframe/slot/symbol
                     0x01, 0x01, 0x00, 0x00])               # 1 section, ST1, udCompHdr, reserved
    cplane += section
    return eth(bytes([0x10, 0x02]) + struct.pack('>H', len(cplane)) + cplane, 0xAEFE)


def section_header(numprb, ext):
    return bytes([0x00, 0x10, 0x00, numprb, 0xff, 0xf1, 0x80, 0x01]) + ext


def se1(iqw, meth, count):
    body = bytes([0x01, 0x00, (iqw & 0x0f) << 4 | meth])
    if meth == 1:
        body += bytes([0x05])                               # exponent
    body += bytes([0x11]) * (count * 2 * iqw // 8)
    body += bytes((-len(body)) % 4)
    return body[:1] + bytes([len(body) // 4]) + body[2:]


def se11(numprb):
    se21 = bytes([0x80 | 21, 0x01, 0x02, 0x00])
    bundle = struct.pack('>H', 0x0001) + bytes([0x11]) * numprb * 2
    body = bytes([11, 0, 0, 0x00, numprb, 0x80]) + bundle   # 8-bit I/Q, bfwCompMeth 0
    body += bytes((-len(body)) % 4)
    body = body[:1] + struct.pack('>H', len(body) // 4) + body[3:]
    return se21 + body


def uplane(seq):
    m = struct.pack('>HH', 0x0000, (seq << 8) | 0x80)
    m += bytes([0x90, 0, 0, 0, 0x00, 0x10, 0x00, 0x01])     # section 1, one PRB
    m += bytes([0x01]) + bytes([0x11]) * 42
    return m + bytes((-len(m)) % 4)


def ecpri(msgs):
    data = b''
    for i, m in enumerate(msgs):
        data += bytes([0x10 | (1 if i < len(msgs) - 1 else 0), 0x00]) + struct.pack('>H', len(m)) + m
    return data


frames = [
    cplane_frame(section_header(100, se11(100)), 0),
    cplane_frame(section_header(1, se1(8, 1, 32)), 1),
    cplane_frame(section_header(1, se1(8, 0, 128)), 2),
    eth(ecpri([uplane(3)]), 0xAEFE),
    eth(ecpri([uplane(8), uplane(12)]), 0xAEFE),
]
write_pcap(os.path.join(out, 'oran-bfw-bounds.pcap'), frames)
