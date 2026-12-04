#!/usr/bin/env python3
# Generates test/captures/vcdu_ccsds_packets.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate vcdu_ccsds_packets.pcap: CCSDS packets in the M_PDU of a VCDU frame.

Usage: mkvcdu_ccsds.py <outdir>

Exported PDU records (link type 252) that name "vcdu", on the CCSDS channel
(VCID 0). The M_PDU header has a first header pointer of 0, so the packets
start at the beginning of the packet zone. Every CCSDS packet has the
application id 0x001 (the high byte of the sequence flags is 0xc0) and a
data field whose first byte is its number.
  frame 1: 30 packets of 16 octets (length field 9)
  frame 2: three packets of 16 octets and one of 26 octets (length field 19)
  frame 3: two packets of 16 octets, then a packet with length field 50 that
           continues in the next frame: only the 20 octets that are in
           the frame belong to it
  frame 4: a packet of 7 octets (length field 0), one of 10 octets (length
           field 3) and a packet of 16 octets, none with a secondary header;
           the CCSDS dissector used to make the items 16 octets long for
           the short ones and throw
Each packet used to be given the whole rest of the frame, so the rest was
dissected again as data of every packet.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def packet(number, length_field, avail=None):
    """CCSDS primary header with the length field, data field bytes
    number, number + 1, ... (cut to avail octets of the whole packet)."""
    data = bytes((number + i) & 0xff for i in range(length_field + 1))
    pkt = struct.pack('>HHH', 0x0001, 0xc000 | number, length_field) + data
    return pkt if avail is None else pkt[:avail]


def vcdu_frame(packets):
    smex = b'\x00' * 8 + b'\x00\x00' + struct.pack('>H', 0x4000) + b'\x00\x00' + b'\x00' * 6
    vcdu_hdr = struct.pack('>H', 0x4000 | (1 << 6) | 0) + b'\x00\x00\x01' + b'\x00'
    mpdu = struct.pack('>H', 0)                      # first header pointer 0
    return smex + vcdu_hdr + mpdu + b''.join(packets)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    f1 = [packet(i, 9) for i in range(30)]
    f2 = [packet(1, 9), packet(2, 9), packet(3, 9), packet(4, 19)]
    f3 = [packet(5, 9), packet(6, 9), packet(7, 50, 20)]
    f4 = [packet(8, 0), packet(9, 3), packet(10, 9)]
    frames = [capgen.exported_pdu(vcdu_frame(p), proto='vcdu') for p in (f1, f2, f3, f4)]
    capgen.write_pcap(os.path.join(out, 'vcdu_ccsds_packets.pcap'), frames,
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
