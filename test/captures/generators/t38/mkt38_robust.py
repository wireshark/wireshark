#!/usr/bin/env python3
# Generates test/captures/t38_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic T.38 capture for the forced reassembly fixes.
Usage: mkt38_robust.py <output directory>

Writes t38-robustness.pcap (Ethernet).  A SIP INVITE with SDP (m=image ...
udptl t38) sets up the UDPTL stream, default preferences (pre-corrigendum
ASN.1).  The UDPTL packets, all from 192.0.2.1:6002 to 192.0.2.2:6000:

  frames 2-4  one HDLC frame in three UDPTL packets (data, data, fcs-OK)
  frame 5  t4-non-ecm-data fragments 0 and 2 (the item between them has no
           data), then t4-non-ecm-sig-end: the reassembly ends with a lost
           fragment (forced reassembly), then a new reassembly in the same
           packet, whose fragments used to be added to the head of the
           forced one (the frame number was the reassembly id) and trigger
           an assertion in the core reassembly code.
All packets are built here; nothing comes from a real network.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


class BW:
    """Aligned PER bit writer."""
    def __init__(self):
        self.bits = []

    def put(self, val, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((val >> i) & 1)

    def align(self):
        while len(self.bits) % 8:
            self.bits.append(0)

    def octets(self, b):
        self.align()
        for x in b:
            self.put(x, 8)

    def bytes(self):
        self.align()
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            v = 0
            for b in self.bits[i:i + 8]:
                v = (v << 1) | b
            out.append(v)
        return bytes(out)


def ifp(items):
    """IFPPacket: type-of-msg = t30-data v21, data-field = items [(type, data|None)]."""
    w = BW()
    w.put(1, 1)          # data-field present
    w.put(1, 1)          # CHOICE: t30-data
    w.put(0, 1)          # enum extension bit
    w.put(0, 4)          # v21
    w.align()
    w.put(len(items), 8)  # SEQUENCE OF count (aligned length determinant)
    for ftype, data in items:
        w.put(1 if data is not None else 0, 1)  # field-data present
        w.put(ftype, 3)                         # field-type (pre-corrigendum, no ext bit)
        if data is not None:
            w.align()
            w.put(len(data) - 1, 16)            # constrained length 1..65535
            w.octets(data)
    return w.bytes()


def udptl(seq, items):
    p = ifp(items)
    w = BW()
    w.put(seq, 16)
    w.align()
    w.put(len(p), 8)     # open type length
    w.octets(p)
    w.put(0, 1)          # error-recovery: secondary-ifp-packets
    w.align()
    w.put(0, 8)          # zero secondary packets
    return w.bytes()


D = b'\x11\x22\x33\x44'
FORCED = [(6, D), (6, None), (6, D), (7, None)]
# field types: 0 hdlc-data, 2 hdlc-fcs-OK, 6 t4-non-ecm-data, 7 t4-non-ecm-sig-end


def sip_invite():
    sdp = ('v=0\r\no=- 1 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\n'
           'm=image 6000 udptl t38\r\na=T38FaxVersion:0\r\n')
    msg = ('INVITE sip:fax@192.0.2.2 SIP/2.0\r\n'
           'Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n'
           'From: <sip:a@192.0.2.1>;tag=1\r\nTo: <sip:fax@192.0.2.2>\r\n'
           'Call-ID: 1@192.0.2.1\r\nCSeq: 1 INVITE\r\n'
           f'Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}')
    return msg.encode()


def main(out):
    def pkt(sport, dport, payload):
        return capgen.eth(capgen.ipv4(capgen.udp(payload, sport, dport, src='192.0.2.1',
                                                  dst='192.0.2.2'), 17,
                                      src='192.0.2.1', dst='192.0.2.2'), 0x0800)
    frames = [
        pkt(5060, 5060, sip_invite()),
        pkt(6002, 6000, udptl(200, [(0, b'\xff\xc0')])),
        pkt(6002, 6000, udptl(201, [(0, b'\x80\x00\x00')])),
        pkt(6002, 6000, udptl(202, [(2, None)])),
        pkt(6002, 6000, udptl(300, FORCED + [(6, D)] * 3)),
    ]
    capgen.write_pcap(os.path.join(out, 't38-robustness.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
