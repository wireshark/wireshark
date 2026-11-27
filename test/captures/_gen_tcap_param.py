#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Generate tcap_param.pcap: one ITU TCAP Begin over M3UA/SCTP, SCCP SSN 7 ->
# SSN 6, with an Invoke (operation code 99) whose parameter TCAP dissects
# itself when no subdissector takes the component (for example with
# --disable-protocol gsm_map):
#
#   SEQUENCE (universal, constructed, tag 0x10)
#     [0]             0a 0b 0c 0d
#     [APPLICATION 1] 03
#
# The addresses are made up.

import struct
import sys

SRC = (192, 0, 2, 50)
DST = (192, 0, 2, 60)
SSN_HLR = 6
SSN_VLR = 7


def ber(tag, value):
    # Short definite length only; the values here are small
    assert len(value) < 0x80
    return bytes((tag, len(value))) + value


def tcap_begin():
    param = ber(0x30, ber(0x80, b'\x0a\x0b\x0c\x0d') + ber(0x41, b'\x03'))
    invoke = ber(0xa1, ber(0x02, b'\x01') + ber(0x02, b'\x63') + param)
    otid = ber(0x48, b'\x01\x02\x03\x04')
    return ber(0x62, otid + ber(0x6c, invoke))


def sccp_udt(called_ssn, calling_ssn, data):
    # Route on SSN, SSN present
    called = bytes((0x42, called_ssn))
    calling = bytes((0x42, calling_ssn))
    p1 = 3
    p2 = p1 - 1 + 1 + len(called)
    p3 = p2 - 1 + 1 + len(calling)
    return bytes((0x09, 0x80, p1, p2, p3)) + \
        bytes((len(called),)) + called + \
        bytes((len(calling),)) + calling + \
        bytes((len(data),)) + data


def m3ua_data(sccp):
    # Protocol Data: OPC 100, DPC 200, SI 3 (SCCP), NI 2
    pd = struct.pack('!IIBBBB', 100, 200, 3, 2, 0, 0) + sccp
    param = struct.pack('!HH', 0x0210, 4 + len(pd)) + pd + bytes(-len(pd) % 4)
    return struct.pack('!BBBBI', 1, 0, 1, 1, 8 + len(param)) + param


def frame(payload):
    # One SCTP DATA chunk, TSN 1, PPID 3 (M3UA)
    data = struct.pack('!IHHI', 1, 0, 0, 3) + payload
    chunk = struct.pack('!BBH', 0, 0x03, 4 + len(data)) + data
    chunk += bytes(-len(chunk) % 4)
    sctp = struct.pack('!HHII', 2905, 2905, 1, 0) + chunk
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(sctp), 0, 0x4000, 64, 132, 0,
                     bytes(SRC), bytes(DST))
    eth = b'\x00\x11\x22\x33\x44\x55' + b'\x66\x77\x88\x99\xaa\xbb' + b'\x08\x00'
    return eth + ip + sctp


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'tcap_param.pcap'
    frames = [frame(m3ua_data(sccp_udt(SSN_HLR, SSN_VLR, tcap_begin())))]
    with open(path, 'wb') as f:
        # pcap global header, LINKTYPE_ETHERNET (1)
        f.write(struct.pack('!IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, rec in enumerate(frames):
            f.write(struct.pack('!IIII', i, 0, len(rec), len(rec)))
            f.write(rec)


if __name__ == '__main__':
    main()
