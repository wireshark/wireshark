#!/usr/bin/env python3
# Generates test/captures/rtmpt_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RTMPT and AMF reproducers of the robustness fixes: mkrtmpt_fixes55.py <outdir>.

TCP streams (documentation addresses only):
  port 80, client port 40000  HTTP POST application/x-amf with 60 nested
                              AMF0 strict arrays (frame 4)
  port 80, client port 40001  HTTP POST application/x-amf, AMF3 values: a
                              string reference, an integer, a ByteArray and
                              an integer (frame 8)
  port 1935, client port 40002 Set Chunk Size 16777215, then an RTMP command
                              message with 60 nested AMF0 strict arrays
                              (frame 12)
  port 1935, client port 40003 RTMP: a command message whose second AMF0
                              string is cut short, a Set Chunk Size
                              message in the same segment, then a 600 byte
                              message that fits one chunk of the new size
                              (frames 16-17)
Nothing is captured from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'
C, S = '192.0.2.2', '192.0.2.1'


def http_amf(amf):
    return (b'POST /gateway HTTP/1.1\r\nHost: 192.0.2.1\r\n'
            b'Content-Type: application/x-amf\r\n'
            b'Content-Length: %d\r\n\r\n' % len(amf)) + amf


def amf_packet(version, value):
    amf = struct.pack('>HHH', version, 0, 1)
    amf += struct.pack('>H', 1) + b'a' + struct.pack('>H', 2) + b'/1'
    return amf + struct.pack('>I', len(value)) + value


def rtmp_msg(csid, mtype, body):
    return (bytes([csid]) + b'\0\0\0' + struct.pack('>I', len(body))[1:] + bytes([mtype])
            + b'\x01\0\0\0' + body)


frames = []
nested = b'\x0a\0\0\0\x01' * 60 + b'\x05'

f = TcpFlow(40000, 80, src=C, dst=S)
frames += f.handshake()
frames.append(f.send(http_amf(amf_packet(0, nested))))

f = TcpFlow(40001, 80, src=C, dst=S)
frames += f.handshake()
frames.append(f.send(http_amf(amf_packet(3, b'\x11' + b'\x06\x02' + b'\x04\x05' + b'\x0c\x07abc' + b'\x04\x07'))))

f = TcpFlow(40002, 1935, src=C, dst=S)
frames += f.handshake()
frames.append(f.send(rtmp_msg(2, 0x01, struct.pack('>I', 0xffffff))
                     + rtmp_msg(4, 0x14, b'\x02\x00\x01x' + nested)))

f = TcpFlow(40003, 1935, src=C, dst=S)
frames += f.handshake()
bad = rtmp_msg(4, 0x14, b'\x02\x00\x01x' + b'\x02\x00\x10y')
frames.append(f.send(bad + rtmp_msg(2, 0x01, struct.pack('>I', 1000))))
frames.append(f.send(rtmp_msg(3, 0x14, b'\x02' + struct.pack('>H', 597) + b'a' * 597)))

write_pcap(os.path.join(OUT, 'rtmpt_robustness.pcap'), frames)
