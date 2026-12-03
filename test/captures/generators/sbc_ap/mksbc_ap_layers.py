#!/usr/bin/env python3
# Generates test/captures/sbc_ap_layers.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SBc-AP: protocol layers, IE nesting and the nesting counter across chunks.

Usage: mksbc_ap_layers.py <outdir>   (writes sbc-ap-layers.pcap)

All PDUs are hand-encoded PER (no asn1tools), sent in SCTP DATA chunks with
payload protocol identifier 24 to port 29168.
Frame 1: a Write-Replace-Warning-Request with 20 Serial-Number IEs (one
"sbcap" layer in frame.protocols, not one per IE).
Frame 2: a Global-GNB-ID extension nested 12 levels deep (more than the
limit of 8): "IE nesting too deep".
Frame 3: the same extension nested 3 levels deep (decoded in full).
Frame 4: 260 DATA chunks whose IE is truncated (the exception is caught per
chunk) followed by a valid chunk with a Serial-Number: the last chunk is
decoded although every earlier chunk threw.
Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

PLMN = b'\x00\xf1\x10'          # MCC 001 MNC 01


def per_len(n):
    assert n < 16384
    return bytes([n]) if n < 128 else struct.pack('>H', 0x8000 | n)


def pdu_wrapper(wrw):
    return b'\x00\x00\x00' + per_len(len(wrw)) + wrw      # initiatingMessage, procedure 0, reject


def global_gnb_id(inner_ext):
    if inner_ext is None:
        return b'\x00' + PLMN + b'\x00' + b'\x00\x00\x04'
    out = b'\x40' + PLMN
    out += b'\x00' + b'\x00\x00\x04'
    out += b'\x00\x00'                  # ProtocolExtensionContainer: 1 field
    out += struct.pack('>H', 37)        # id-Global-GNB-ID
    out += b'\x40'                      # criticality ignore
    out += per_len(len(inner_ext)) + inner_ext
    return out


def nested(levels):
    v = global_gnb_id(None)
    for _ in range(levels):
        v = global_gnb_id(v)
    wrw = b'\x40' + b'\x00\x00'         # protocolExtensions present, 0 protocol IEs
    wrw += b'\x00\x00'                  # 1 extension field
    wrw += struct.pack('>H', 37) + b'\x40' + per_len(len(v)) + v
    return pdu_wrapper(wrw)


def build(out):
    ie = struct.pack('>H', 11) + b'\x00' + b'\x02' + b'\x12\x34'     # Serial-Number
    many = pdu_wrapper(b'\x00' + struct.pack('>H', 20) + ie * 20)
    good = pdu_wrapper(b'\x00' + b'\x00\x01' + ie)
    # Serial-Number IE whose open type holds 1 byte: BIT STRING SIZE(16) needs 2
    bad = pdu_wrapper(b'\x00' + b'\x00\x01' + struct.pack('>H', 11) + b'\x00' + b'\x01' + b'\x00')
    tsn = [1]

    def packet(pdus, sport):
        chunks = b''
        for i, p in enumerate(pdus):
            chunks += cg.sctp_data(p, tsn[0], 24, ssn=i)
            tsn[0] += 1
        pkt = cg.sctp(chunks, sport, 29168, 0x01020304)
        return cg.eth(cg.ipv4(pkt, 132), 0x0800)

    frames = [packet([many], 30001), packet([nested(12)], 30002), packet([nested(3)], 30003),
              packet([bad] * 260 + [good], 30004)]
    cg.write_pcap(os.path.join(out, 'sbc-ap-layers.pcap'), frames)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
