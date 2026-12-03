#!/usr/bin/env python3
# TRDP nesting depth capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""TRDP over TCP (port 17225): truncated CSTINFO message data that throws
inside the nested datasets CONSIST_INFO -> VEHICLE_INFO -> PROPERTIES. The TCP
PDU loop catches the exception and goes on with the next PDU of the segment,
so a depth counter that is not given back leaks levels with every PDU.

Frame 1 is one segment: a complete CSTINFO PDU (one vehicle), 180
truncated CSTINFO PDUs and a second complete one. The two complete PDUs
must decode the vehicle information; before "TRDP: Bound the dataset
recursion without the global depth counter" the truncated PDUs ran the
dissection depth into its limit and the dissector asserted. Frame 2 is the
complete PDU alone.

Usage: mktrdp_depth.py [<output directory>]

Writes trdp_depth_leak.pcap. Every packet is built here; nothing comes
from a real network.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, tcp, write_pcap

SRC, DST = '192.0.2.1', '192.0.2.2'
TRUNCATED = 180


def dataset(complete):
    d = struct.pack('!HBB', 0x0100, 1, 0)           # version, cstClass, reserved01
    d += b'CST-ID'.ljust(16, b'\0')                   # cstId
    d += b'TYPE'.ljust(16, b'\0')                     # cstType
    d += b'OWNER'.ljust(16, b'\0')                    # cstOwner
    d += bytes(range(16))                             # cstUUID
    d += struct.pack('!I', 0)                         # reserved02
    d += struct.pack('!HH', 0x0100, 0)                # cstProp: version, len 0
    d += struct.pack('!HH', 0, 0)                     # reserved03, etbCnt 0
    d += struct.pack('!HH', 0, 1)                     # reserved04, vehCnt 1
    d += b'VEH'.ljust(16, b'\0') + b'VT'.ljust(16, b'\0')
    d += struct.pack('!BBBB', 1, 1, 1, 0)             # vehOrient, cstVehNo, tractVeh, reserved01
    if complete:
        d += struct.pack('!HH', 0x0100, 0)            # vehProp: version, len 0
        d += struct.pack('!HH', 0, 0)                 # reserved05, fctCnt 0
        d += struct.pack('!HH', 0, 0)                 # reserved06, cltrCstCnt 0
        d += struct.pack('!I', 5)                     # cstTopoCnt
    return d                                          # else cut before vehProp


def pdu(seq, complete):
    ds = dataset(complete)
    h = struct.pack('!IH2sIIII', seq, 0x0100, b'Mn', 2, 0, 0, len(ds))
    h += struct.pack('!i', 0) + bytes(16) + struct.pack('!I', 0)
    h += b'src'.ljust(32, b'\0') + b'dst'.ljust(32, b'\0')
    h += struct.pack('<I', zlib.crc32(h) & 0xffffffff)   # header FCS
    assert len(h) == 116
    p = h + ds
    return p + b'\0' * (-len(p) % 4)


def main(out):
    seg = pdu(0, True) + b''.join(pdu(i, False) for i in range(1, TRUNCATED + 1)) + pdu(999, True)
    ck = {'src': SRC, 'dst': DST}
    frames = []
    seq = 1
    for payload in (seg, pdu(1000, True)):
        frames.append(eth(ipv4(tcp(payload, 40000, 17225, seq=seq, **ck), 6, SRC, DST), 0x0800))
        seq += len(payload)
    write_pcap(os.path.join(out, 'trdp_depth_leak.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
