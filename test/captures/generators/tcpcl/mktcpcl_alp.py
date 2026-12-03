#!/usr/bin/env python3
# Generates test/captures/tcpcl_alp.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic ATSC ALP capture whose payload reaches TCPCL.
Usage: mktcpcl_alp.py <output directory>

Writes tcpcl-alp.pcap (LINKTYPE_ATSC_ALP, 289).  ATSC ALP rebuilds the
MPEG-2 TS packet it carries in a tvbuff.  The packet is MP2T PID 0x1FFE
(DOCSIS), a DOCSIS packet PDU holding Ethernet / IPv4 / TCP port 4556 and
a TCPCLv4 message: frame 1 the contact header, frame 2 a SESS_INIT.  The
TCPCL dissector looks up the data source of the TCP payload; the rebuilt TS
packet used to have none, and the lookup made it assert.
All packets are built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

LINKTYPE_ATSC_ALP = 289


def crc16_x25(data):
    crc = 0xffff
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xffff


def alp_packet(tcp_payload, seq):
    seg = capgen.tcp(tcp_payload, 40000, 4556, seq=seq, ack=1, flags=capgen.TCP_PSH | capgen.TCP_ACK,
                     src='192.0.2.1', dst='192.0.2.2')
    frame = capgen.eth(capgen.ipv4(seg, 6, src='192.0.2.1', dst='192.0.2.2'), 0x0800,
                       dst='02:00:00:00:00:02', src='02:00:00:00:00:01')
    # DOCSIS MAC header: FC 0x00 (Packet PDU, no EHDR), MAC_PARM 0, LEN, HCS (LE)
    hdr = struct.pack('>BBH', 0, 0, len(frame))
    docsis = hdr + struct.pack('<H', crc16_x25(hdr)) + frame
    # MPEG-2 TS packet without its sync byte (ALP adds 0x47): PUSI, PID
    # 0x1FFE, payload only, CC 0; pointer field 0, the DOCSIS frame, stuffing.
    ts = struct.pack('>HB', 0x4000 | 0x1ffe, 0x10) + b'\x00' + docsis
    ts = ts.ljust(187, b'\xff')
    return bytes([0xe0 | (1 << 1)]) + ts    # packet type 7 (MPEG-2 TS), NUMTS 1, AHF 0


def main(out):
    contact = b'dtn!' + bytes([4, 0])                        # TCPCLv4 contact header
    sess_init = (bytes([7]) + struct.pack('>HQQH', 30, 1 << 20, 1 << 24, 7) + b'ipn:1.0'
                 + struct.pack('>I', 0))
    frames = [alp_packet(contact, 1), alp_packet(sess_init, 1 + len(contact))]
    capgen.write_pcap(os.path.join(out, 'tcpcl-alp.pcap'), frames, linktype=LINKTYPE_ATSC_ALP)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
