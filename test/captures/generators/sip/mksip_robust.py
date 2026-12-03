#!/usr/bin/env python3
# Generates test/captures/sip_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SIP: request matching, compressed bodies, Via oc-seq and per-message state.

mksip_robust.py <outdir> writes sip-robustness.pcap. All data is synthetic.

- Frames 1-6 (UDP): requests, responses and retransmissions with one Call-ID
  from two source ports (5060 and 5061) of one host. The first request has
  Via parameters oc-seq with a time stamp.
- Frames 7-9 (UDP): MESSAGE requests with a Content-Encoding of deflate,
  gzip, and deflate with a nested message/sip whose body is deflated again.
- Frames 10-15 (TCP): a handshake, a request, and a segment with a
  retransmission of that request followed by a new request.
- Frame 16 (SCTP): six SIP MESSAGE requests in one packet. The bodies of the
  first four are application/cbor of one byte (0x1a, which throws an
  exception), the last two are text/plain.
"""
import gzip
import os
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

C = '10.0.0.1'
S = '198.51.100.1'


def udp_frame(payload, sport, dport, src, dst):
    return cg.eth(cg.ipv4(cg.udp(payload, sport, dport), 17, src=src, dst=dst), 0x0800)


def request(cid, method='OPTIONS', branch='1', via_extra='', body=b'', ctype=None,
            encoding=None, transport='UDP', port=5060):
    h = (f'{method} sip:bob@198.51.100.1 SIP/2.0\r\n'
         f'Via: SIP/2.0/{transport} 10.0.0.1:{port:d};branch=z9hG4bK{branch}{via_extra}\r\n'
         'From: <sip:alice@10.0.0.1>;tag=1\r\n'
         'To: <sip:bob@198.51.100.1>\r\n'
         f'Call-ID: {cid}\r\n'
         f'CSeq: 1 {method}\r\n')
    if ctype:
        h += f'Content-Type: {ctype}\r\n'
    if encoding:
        h += f'Content-Encoding: {encoding}\r\n'
    h += f'Content-Length: {len(body):d}\r\n\r\n'
    return h.encode() + body


def response(cid, method='OPTIONS', branch='1', port=5060):
    return ('SIP/2.0 200 OK\r\n'
            f'Via: SIP/2.0/UDP 10.0.0.1:{port:d};branch=z9hG4bK{branch}\r\n'
            'From: <sip:alice@10.0.0.1>;tag=1\r\n'
            'To: <sip:bob@198.51.100.1>;tag=2\r\n'
            f'Call-ID: {cid}\r\n'
            f'CSeq: 1 {method}\r\n'
            'Content-Length: 0\r\n\r\n').encode()


frames = []
CID = 'same@10.0.0.1'
oc = ';oc;oc-algo="loss";oc-validity=500;oc-seq=1700000000.250000;oc-seq=12.500000'
r1 = request(CID, branch='a', via_extra=oc)
r2 = request(CID, branch='b', port=5061)
frames.append(udp_frame(r1, 5060, 5060, C, S))                       # 1
frames.append(udp_frame(r1, 5060, 5060, C, S))                       # 2 resend of 1
frames.append(udp_frame(r2, 5061, 5060, C, S))                       # 3 other port
frames.append(udp_frame(response(CID, branch='b', port=5061), 5060, 5061, S, C))   # 4
frames.append(udp_frame(response(CID, branch='a'), 5060, 5060, S, C))              # 5
frames.append(udp_frame(r2, 5061, 5060, C, S))                       # 6 resend of 3

# compressed bodies
frames.append(udp_frame(request('def@10.0.0.1', 'MESSAGE', 'd', body=zlib.compress(b'Hello deflate'),
                                ctype='text/plain', encoding='deflate'), 5060, 5060, C, S))      # 7
frames.append(udp_frame(request('gz@10.0.0.1', 'MESSAGE', 'e', body=gzip.compress(b'Hello gzip', mtime=0),
                                ctype='text/plain', encoding='gzip'), 5060, 5060, C, S))         # 8
inner = request('inner@10.0.0.1', 'MESSAGE', 'f', body=zlib.compress(b'Hello nested'),
                ctype='text/plain', encoding='deflate')
frames.append(udp_frame(request('outer@10.0.0.1', 'MESSAGE', 'g', body=zlib.compress(inner),
                                ctype='message/sip', encoding='deflate'), 5060, 5060, C, S))     # 9

# two messages in one TCP segment
flow = cg.TcpFlow(40000, 5060, src=C, dst=S)
ta = request('ta@10.0.0.1', branch='h', transport='TCP', port=40000)
tb = request('tb@10.0.0.1', branch='i', transport='TCP', port=40000)
frames += flow.handshake()                                           # 10-12
frames.append(flow.send(ta))                                         # 13
frames.append(flow.send(ta + tb))                                    # 14 resend of 13, new request
frames.append(flow.recv(b'', cg.TCP_ACK))                            # 15

# SCTP: four messages whose body throws, then two with a text body
chunks = b''
for i in range(6):
    if i < 4:
        p = request(f's{i}@10.0.0.1', 'MESSAGE', f's{i}', body=b'\x1a', ctype='application/cbor',
                    transport='SCTP')
    else:
        p = request(f's{i}@10.0.0.1', 'MESSAGE', f's{i}', body=b'Hello %d' % i, ctype='text/plain',
                    transport='SCTP')
    chunks += cg.sctp_data(p, 100 + i, 0, sid=0, ssn=i)
frames.append(cg.eth(cg.ipv4(cg.sctp(chunks, 5060, 5060, 1, checksum=False), 132, src=C, dst=S), 0x0800))  # 16

out = sys.argv[1] if len(sys.argv) > 1 else '.'
cg.write_pcap(os.path.join(out, 'sip-robustness.pcap'), frames)
