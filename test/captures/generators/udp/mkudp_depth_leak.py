#!/usr/bin/env python3
# Generates test/captures/udp_depth_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate udp_depth_leak.pcap: udp_dissect_pdus() and a PDU that throws.

Usage: mkudp_depth_leak.py <outdir>

Frame 1 is one UDP datagram to the STUN port (3478) with six STUN Data
Indications. The DATA attribute of each holds a SIP MESSAGE (SIP over TURN
heuristic, on by default) whose body is application/isup: a chain of 120 ISUP
Pass-along messages (type 0x28) that ends without an inner message, so the
innermost level throws. Before the fix every PDU left its levels in
pinfo->dissection_depth and the sixth PDU hit the depth assertion.
Frame 2 is the same PDUs over TCP port 3478, frame 3 a datagram with one
well formed STUN Binding Request after a throwing PDU.
All addresses are documentation addresses.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

K = 120      # ISUP pass-along levels per SIP body
N = 6        # STUN messages in the datagram


def sip(body):
    hdr = ('MESSAGE sip:b@198.51.100.2 SIP/2.0\r\n'
           'Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n'
           'From: <sip:a@192.0.2.1>;tag=1\r\n'
           'To: <sip:b@198.51.100.2>\r\n'
           'Call-ID: 1@192.0.2.1\r\n'
           'CSeq: 1 MESSAGE\r\n'
           'Content-Type: application/isup\r\n'
           f'Content-Length: {len(body)}\r\n\r\n')
    return hdr.encode() + body


def stun(msg_type, attrs, n):
    tid = struct.pack('!III', 0x01020304, 0x05060708, n)
    return struct.pack('!HHI', msg_type, len(attrs), 0x2112A442) + tid + attrs


def data_ind(payload, n):
    attr = struct.pack('!HH', 0x0013, len(payload)) + payload
    attr += b'\0' * (-len(payload) % 4)
    return stun(0x0017, attr, n)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    src, dst = capgen.IP4_A, '198.51.100.2'
    pdus = b''.join(data_ind(sip(b'\x28' * K), n) for n in range(N))
    mixed = data_ind(sip(b'\x28' * K), 0) + stun(0x0001, b'', 7)

    def udp(payload):
        return capgen.eth(capgen.ipv4(capgen.udp(payload, 40000, 3478, src, dst), 17,
                                      src=src, dst=dst), 0x0800)

    flow = capgen.TcpFlow(40000, 3478, src=src, dst=dst)
    frames = [udp(pdus)]
    frames += flow.handshake()
    frames.append(flow.send(pdus))
    frames.append(udp(mixed))
    capgen.write_pcap(os.path.join(out, 'udp_depth_leak.pcap'), frames)


if __name__ == '__main__':
    main()
