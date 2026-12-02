#!/usr/bin/env python3
# Generates test/captures/rtp_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RTP reproducers of the robustness fixes: mkrtp_fixes55.py <outdir>.

  SIP/SDP  36 calls (different Call-IDs, one INVITE and one 200 OK each)
           offer the same media addresses and ports, with an RTP packet
           after the first call, after the second call and after the last
           one (the setup info list of the media address grows with every
           call but is capped)
  RFC 4571 RTP over TCP port 5004: a PDU with a truncated RFC 2198 (RED)
           header, then a PDU with a valid RED block in the same segment,
           and a third PDU in a later segment (Decode As is needed:
           -d tcp.port==5004,rtp)
Documentation addresses only; nothing is captured from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, eth, ipv4, udp, write_pcap

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'
A, B = '192.0.2.1', '192.0.2.2'          # SIP user agents
MA, MB = '192.0.2.10', '192.0.2.20'      # media addresses


def udp_frame(src, dst, sport, dport, payload):
    return eth(ipv4(udp(payload, sport, dport), 17, src=src, dst=dst), 0x0800)


def sdp(ip, port):
    return (f'v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n'
            f'm=audio {port:d} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n').encode()


def sip(first, callid, body, branch):
    hdr = (f'{first}\r\nVia: SIP/2.0/UDP {A}:5060;branch=z9hG4bK{branch}\r\n'
           f'From: <sip:a@{A}>;tag=1\r\nTo: <sip:b@{B}>\r\nCall-ID: {callid}\r\n'
           f'CSeq: 1 INVITE\r\nContact: <sip:a@{A}>\r\n'
           f'Content-Type: application/sdp\r\nContent-Length: {len(body):d}\r\n\r\n')
    return hdr.encode() + body


def call(i):
    cid = f'c{i:06d}@{A}'
    return [udp_frame(A, B, 5060, 5060, sip(f'INVITE sip:b@{B} SIP/2.0', cid, sdp(MA, 40000), i)),
            udp_frame(B, A, 5060, 5060, sip('SIP/2.0 200 OK', cid, sdp(MB, 40002), i))]


def rtp_frame(j):
    return udp_frame(MB, MA, 40002, 40000,
                     struct.pack('>BBHII', 0x80, 0, j, j * 160, 0x11223344) + b'\xff' * 20)


frames = call(0) + [rtp_frame(0)] + call(1) + [rtp_frame(1)]
for i in range(2, 36):
    frames += call(i)
frames.append(rtp_frame(2))


def rtp_pdu(seq, payload):
    pdu = struct.pack('>BBHII', 0x80, 99, seq, seq * 160, 0x01020304) + payload
    return struct.pack('>H', len(pdu)) + pdu


bad = rtp_pdu(1, b'\x80\x00')                       # RED header with F bit, truncated
good = rtp_pdu(2, b'\x00' + b'\xd5' * 20)            # one RED block, PT 0
f = TcpFlow(40010, 5004, src='192.0.2.40', dst='192.0.2.41')
frames += f.handshake()
frames.append(f.send(bad + good))
frames.append(f.send(rtp_pdu(3, b'\x00' + b'\xd5' * 20)))

write_pcap(os.path.join(OUT, 'rtp_robustness.pcap'), frames)
