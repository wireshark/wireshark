#!/usr/bin/env python3
# Generates test/captures/rlc_lte_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RLC-LTE reproducers of the robustness fixes: mkrlclte_fixes55.py <outdir>.

All frames are Exported PDUs naming mac-lte-framed (MAC-LTE LCID 1, SRB1, AM):
  1  UE 7: STATUS PDU with 512 NACKs that alternate between SN 10 and 20
  2  UE 7: STATUS PDU with the NACKs 10 and 20 (the repeated NACK analysis
     counts every match of an earlier NACK, 512 in all, but the report has
     room for the two NACKs of this PDU)
  3  UE 8: AM data PDU whose length indicator is past the end of the PDU
     (the sequence analysis threw after it had changed the channel state)
Nothing is captured from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'


class Bits:
    def __init__(self):
        self.v = 0
        self.n = 0

    def put(self, val, width):
        self.v = (self.v << width) | (val & ((1 << width) - 1))
        self.n += width

    def bytes(self):
        pad = (-self.n) % 8
        return (self.v << pad).to_bytes((self.n + pad) // 8, 'big')


def status(nacks):
    b = Bits()
    b.put(0, 1)             # D/C = control
    b.put(0, 3)             # CPT = STATUS
    b.put(1000, 10)         # ACK_SN
    b.put(1, 1)             # E1
    for i, n in enumerate(nacks):
        b.put(n, 10)
        b.put(1 if i < len(nacks) - 1 else 0, 1)    # E1
        b.put(0, 1)                                 # E2
    return b.bytes()


def mac_lte_framed(ueid, rnti, sdu):
    ctx = bytes([1, 0, 3])                          # FDD, uplink, C-RNTI
    ctx += bytes([0x02]) + struct.pack('>H', rnti)
    ctx += bytes([0x03]) + struct.pack('>H', ueid)
    ctx += bytes([0x01])                            # payload follows
    return exported_pdu(ctx + bytes([0x01]) + sdu, proto='mac-lte-framed')


b = Bits()
b.put(1, 1)                 # D/C = data
b.put(0, 1)                 # RF
b.put(0, 1)                 # P
b.put(1, 2)                 # FI: the last byte does not end an SDU
b.put(1, 1)                 # E
b.put(7, 10)                # SN
b.put(0, 1)                 # E
b.put(500, 11)              # LI, past the end of the PDU
data_pdu = b.bytes() + b'DATA'

frames = [mac_lte_framed(7, 0x1234, status([10, 20] * 256)),
          mac_lte_framed(7, 0x1234, status([10, 20])),
          mac_lte_framed(8, 0x1235, data_pdu)]
write_pcap(os.path.join(OUT, 'rlc_lte_robustness.pcap'), frames, linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
