#!/usr/bin/env python3
# Generates test/captures/s1ap_ie_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# S1AP over SCTP (PPID 18, port 36412). IE nesting and state after exceptions:
#   frame 1  one chunk, E-RABReleaseCommand with an E-RABList IE (id 33)
#            nested 12 levels (each item is IE 33 again): the nesting is
#            stopped at 8 levels with the expert info s1ap.ie_too_deep
#   frame 2  one PDU with 130 Source-ToTarget-TransparentContainer IEs whose
#            inner E-RAB lists are cut: every container throws, none of them
#            may leak dissection depth (no assertion, all are dissected)
#   frame 3  chunk 1 throws 7 levels deep (cut list), chunk 2 is a valid
#            message with 2 levels: chunk 2 must not see the leaked nesting
# usage: mks1ap_ie_nesting.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, sctp, sctp_data, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def per_len(n):
    if n < 128:
        return bytes([n])
    return bytes([0x80 | (n >> 8), n & 0xff])


def ie_field(ie_id, crit, value):
    return struct.pack('!H', ie_id) + bytes([crit]) + per_len(len(value)) + value


def nest(levels, innermost):
    # E-RABList: one item (count byte 0), each item an IE 33 again
    v = innermost
    for _ in range(levels):
        v = b'\x00' + ie_field(33, 0x40, v)
    return v


def s1ap_pdu(n_ies, ie):
    msg = b'\x00' + struct.pack('!H', n_ies) + ie * n_ies
    return b'\x00\x07\x40' + per_len(len(msg)) + msg


TSN = [1]


def packet(pdus):
    chunks = b''
    for p in pdus:
        chunks += sctp_data(p, TSN[0], 18, ssn=TSN[0] - 1)
        TSN[0] += 1
    seg = sctp(chunks, 36412, 36412, 0x01020304)
    return eth(ipv4(seg, 132), 0x0800)


cut = b'\x01' + ie_field(33, 0x40, b'')               # claims 2 items, holds 1
good = b'\x00' + ie_field(33, 0x40, b'\x00' + ie_field(33, 0x40, b''))

frame1 = packet([s1ap_pdu(1, ie_field(33, 0x40, nest(11, b'\x00' + ie_field(33, 0x40, b''))))])

# container: ext 0, e-RABInformationList present, rest absent
cont = b'\x40\x00\x00' + ie_field(33, 0x40, nest(3, cut))
frame2 = packet([s1ap_pdu(130, ie_field(104, 0x00, per_len(len(cont)) + cont))])

frame3 = packet([s1ap_pdu(1, ie_field(33, 0x40, nest(6, cut))),
                 s1ap_pdu(1, ie_field(33, 0x40, good))])

path = os.path.join(out, 's1ap_ie_nesting.pcap')
write_pcap(path, [frame1, frame2, frame3])
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
