#!/usr/bin/env python3
# Generates test/captures/xnap_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""XnAP frames (SCTP PPI 61) for the IE nesting limit and for the node type
learnt from Xn Setup. Every packet is built here; nothing comes from a real
network. All frames are on one association, from B to A.

Frame 1: HandoverCancel whose Cause is a choice-extension that carries id-Cause
         again, 12 levels deep (the limit is 8 levels).
Frame 2: RANPaging-like PDU whose NRPagingeDRXInformation iE-Extensions carry
         extension id 163 (DAPSRequestInfo) again, 12 levels deep.
Frame 3: an ordinary HandoverCancel (Cause misc) after the deep frames.
Frame 4: HandoverCancel with a Target2SourceNG-RANnodeTranspContainer, before
         any Xn Setup.
Frame 5: XnSetupRequest from B with GlobalNG-RAN-node-ID = gNB.
Frame 6: the same container as frame 4, after the Xn Setup.

Usage: mkxnap_nesting.py <outdir>  (writes xnap-nesting.pcap)
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, sctp, sctp_data, write_pcap

PPI_XNAP = 61
IP_B = '192.0.2.1'
IP_A = '192.0.2.2'
DEPTH = 12


def olen(n):
    # APER length determinant (octet aligned), n < 16384
    return bytes([n]) if n < 128 else struct.pack('>H', 0x8000 | n)


def field(ie_id, value, crit=0x40):
    # ProtocolIE-Field: id (2 octets), criticality (2 bits + pad), open type
    return struct.pack('>H', ie_id) + bytes([crit]) + olen(len(value)) + value


def pdu(proc, ies):
    body = b'\x00' + struct.pack('>H', len(ies)) + b''.join(ies)
    return b'\x00' + bytes([proc]) + b'\x40' + olen(len(body)) + body


def cause_nested(depth):
    v = b'\x60'                         # innermost Cause: misc, value 0
    for _ in range(depth):
        v = b'\x80' + field(7, v)       # choice-extension: id-Cause again
    return v


def ext_nested(depth):
    def ext_container(ext_id, value):
        return struct.pack('>H', 0) + field(ext_id, value)
    v = b'\x00'                         # innermost DAPSRequestInfo, no extensions
    for _ in range(depth):
        v = b'\x40' + ext_container(163, v)
    return b'\x20' + ext_container(163, v)   # NRPagingeDRXInformation


def frames():
    container = b'\x02\x00\x00'         # Target2SourceNG-RANnodeTranspContainer, 2 octets
    gnb = b'\x00' + b'\x00\xf1\x10' + b'\x50' + b'\x00\x00\x00\x01'
    pdus = [
        pdu(2, [field(7, cause_nested(DEPTH))]),
        pdu(4, [field(348, ext_nested(DEPTH))]),
        pdu(2, [field(7, b'\x60')]),
        pdu(2, [field(77, container)]),
        pdu(17, [field(14, gnb)]),
        pdu(2, [field(77, container)]),
    ]
    out = []
    for i, p in enumerate(pdus):
        chunk = sctp_data(p, i + 1, PPI_XNAP, ssn=i)
        out.append(eth(ipv4(sctp(chunk, 38422, 38422, 0x01020304), 132, IP_B, IP_A), 0x0800))
    return out


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(outdir, 'xnap-nesting.pcap'), frames())
