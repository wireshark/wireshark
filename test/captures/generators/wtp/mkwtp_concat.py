#!/usr/bin/env python3
# Generates test/captures/wtp_concat.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Small WTP captures (UDP 9201) for concatenated PDUs: a reassembly that
completes inside a concatenated PDU, an empty sub-PDU, a user abort and an
option TPI without a value.

Usage: mkwtp_concat.py <outdir>
Writes wtp-concat.pcap into the output directory. Everything is synthetic:
Ethernet/IPv4/UDP frames between 192.0.2.1 and 192.0.2.2.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

import capgen

INVOKE, ABORT, SINV = 1, 4, 5


def udp_frame(payload):
    return capgen.eth(capgen.ipv4(capgen.udp(payload, 49152, 9201), 17), 0x0800)


def hdr(pdu, tid, rest=b'', ttr=False, rid=False, con=False, extra=0):
    b0 = (0x80 if con else 0) | (pdu << 3) | (2 if ttr else 0) | (1 if rid else 0) | extra
    return bytes([b0]) + struct.pack('>H', tid) + rest


def sub(pdu):
    assert len(pdu) < 0x80
    return bytes([len(pdu)]) + pdu


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    wsp = b'\x40\x03abc'                      # WSP-CO Get, URI "abc"
    fr = []
    # 1: a concatenated PDU with the Invoke (TID 5), the last Segmented
    # Invoke and a retransmission of that segment: the third sub-PDU finds
    # the reassembly that the second one completed in the same frame
    inv = hdr(INVOKE, 5, b'\x02' + wsp[:3])
    seg = hdr(SINV, 5, b'\x01' + wsp[3:], ttr=True)
    seg_rid = hdr(SINV, 5, b'\x01' + wsp[3:], ttr=True, rid=True)
    fr.append(udp_frame(b'\x00' + sub(inv) + sub(seg) + sub(seg_rid)))
    # 2: an empty sub-PDU between an Invoke and an Abort
    inv2 = hdr(INVOKE, 6, b'\x02' + wsp, ttr=True)
    abort_provider = hdr(ABORT, 7, b'\x02', extra=0)
    fr.append(udp_frame(b'\x00' + sub(inv2) + b'\x00' + sub(abort_provider)))
    # 3: a user abort (abort type 1), reason 0xe0
    fr.append(udp_frame(hdr(ABORT, 8, b'\xe0', extra=1)))
    # 4: an Invoke with an option TPI of length 0, then the WSP Get
    fr.append(udp_frame(hdr(INVOKE, 9, b'\x02' + b'\x10' + wsp, ttr=True, con=True)))
    capgen.write_pcap(os.path.join(out, 'wtp-concat.pcap'), fr)
    print(f'wtp-concat.pcap: {len(fr)} frames')


if __name__ == '__main__':
    main()
