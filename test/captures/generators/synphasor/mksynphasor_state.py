#!/usr/bin/env python3
# Synphasor per-PDU state and frame size capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synphasor (IEEE C37.118): two things fixed together.

Per-PDU state: the configuration found for a PDU was kept under one key for every
PDU of a frame, so with several PDUs in one TCP segment later passes decoded a DATA
PDU with another stream's CFG-2. Frame 1 (TCP 4712) holds CFG-2 for IDCODE 1 (one
PMU, two phasors) and CFG-2 for IDCODE 2 (one PMU, no phasors); frame 2 holds the
DATA frames for IDCODE 1 (two phasors) and IDCODE 2 (none). One pass and two passes
must decode the same number of phasors per DATA PDU.

Frame size: a FRAMESIZE below 17 with a CRC that matches over FRAMESIZE-2 bytes made
the body length negative. Frames 3-20 (UDP 4713) hold one frame of each type
0..5 with FRAMESIZE 8, 12 and 15; each shows synphasor.bad_frame_size.

Usage: mksynphasor_state.py [<output directory>]

Writes synphasor_state.pcap. Every packet is built here; nothing comes from a real
network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, tcp, udp, write_pcap

SRC, DST = '192.0.2.1', '192.0.2.2'


def crc_ccitt(data, crc=0xFFFF):
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else (crc << 1)
            crc &= 0xFFFF
    return crc


def frame(ftype, idcode, body):
    """Header (14 bytes) + body + CRC; FRAMESIZE covers everything."""
    size = 14 + len(body) + 2
    hdr = struct.pack('>BBHHIB3s', 0xAA, (ftype << 4) | 1, size, idcode, 1000, 0, b'\0\0\0')
    f = hdr + body
    return f + struct.pack('>H', crc_ccitt(f))


def cfg2(idcode, stn_id, num_ph, time_base=1000000, data_rate=30):
    body = struct.pack('>B3sH', 0, time_base.to_bytes(3, 'big'), 1)
    body += b'STATION%-9d' % stn_id
    body += struct.pack('>HHHHH', stn_id, 0, num_ph, 0, 0)
    body += b''.join(b'CH%-14d' % i for i in range(num_ph))
    body += struct.pack('>I', 1000) * num_ph
    body += struct.pack('>HH', 0, 1)             # FNOM, CFGCNT
    body += struct.pack('>h', data_rate)
    return frame(3, idcode, body)


def data(idcode, num_ph):
    body = struct.pack('>H', 0)                  # STAT
    body += struct.pack('>hh', 100, 0) * num_ph
    body += struct.pack('>hh', 5, 0)             # FREQ, DFREQ
    return frame(0, idcode, body)


def main(out):
    ck = {'src': SRC, 'dst': DST}
    p1 = cfg2(1, 11, 2) + cfg2(2, 22, 0)
    p2 = data(1, 2) + data(2, 0)
    frames = [eth(ipv4(tcp(p1, 40000, 4712, seq=1000, **ck), 6, SRC, DST, ident=1), 0x0800),
              eth(ipv4(tcp(p2, 40000, 4712, seq=1000 + len(p1), **ck), 6, SRC, DST, ident=2), 0x0800)]
    n = 3
    for ftype in range(6):
        for fs in (8, 12, 15):
            b = bytearray(32)
            b[0] = 0xAA
            b[1] = (ftype << 4) | 1
            struct.pack_into('>H', b, 2, fs)
            b[4:6] = b'\x00\x01'
            b[14:16] = b'\x00\x08'
            struct.pack_into('>H', b, fs - 2, crc_ccitt(bytes(b[:fs - 2])))
            frames.append(eth(ipv4(udp(bytes(b), 40000, 4713, **ck), 17, SRC, DST, ident=n), 0x0800))
            n += 1
    write_pcap(os.path.join(out, 'synphasor_state.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
