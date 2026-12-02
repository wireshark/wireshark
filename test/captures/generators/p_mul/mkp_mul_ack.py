#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the synthetic P_MUL capture p_mul-ack.pcap (committed as
# test/captures/p_mul_ack.pcap.gz).
#
# Exported PDU frames for the "p_mul" dissector: one Address PDU for message
# ID 1000 from 192.0.2.1 to 198.51.100.1, then 20 Ack PDUs from 20 distinct
# senders (10.0.0.1 - 10.0.0.20) that acknowledge it
# (the reproducer of "P_MUL: Keep only the Ack entries of this frame").
# Usage: mkp_mul_ack.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

SRC = bytes([192, 0, 2, 1])
MSGID = 1000
ACKS = 20


def address_pdu():
    body = struct.pack('>BBH', 0, 0x02, 1)            # priority, type Address, no_pdus 1
    body += b'\x00\x00'                               # checksum (left wrong)
    body += SRC + struct.pack('>I', MSGID)            # source id, message id
    body += struct.pack('>I', 0)                      # expiry time
    body += struct.pack('>HH', 1, 0)                  # count of dest, reserved length
    body += bytes([198, 51, 100, 1]) + struct.pack('>I', 1)
    return struct.pack('>H', len(body) + 2) + body


def ack_pdu(i):
    sender = bytes([10, 0, 0, i])
    body = struct.pack('>BBH', 0, 0x01, 0)            # priority, type Ack, unused
    body += b'\x00\x00'                               # checksum
    body += sender + struct.pack('>H', 1)             # ack sender, ack count
    body += struct.pack('>H', 10) + SRC + struct.pack('>I', MSGID)
    return struct.pack('>H', len(body) + 2) + body


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    pdus = [address_pdu()] + [ack_pdu(i) for i in range(1, ACKS + 1)]
    frames = [cg.exported_pdu(p, proto='p_mul') for p in pdus]
    cg.write_pcap(os.path.join(outdir, 'p_mul-ack.pcap'), frames,
                  linktype=cg.LINKTYPE_WIRESHARK_UPPER_PDU)


main()
