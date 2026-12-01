#!/usr/bin/env python3
# Generates test/captures/openwire_loops.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the OpenWire nesting and empty array capture.

Usage: mkopenwire_loops.py <outdir>

Writes openwire_loops.pcap, one TCP stream on port 61616 (found by the
heuristic from the first PDU). Frame 1: a WireFormatInfo style first PDU
(a response with an empty map). Frame 2: four ExceptionResponse PDUs whose
Throwable nests 150 causes and ends before its stack trace depth, which
throws. Frame 3: a BrokerInfo whose peerBrokerInfos array claims 65535
elements at the end of the PDU, followed by a KeepAliveInfo.
Synthetic: nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def wireformat(body):
    cmd = bytes([1]) + b'ActiveMQ' + struct.pack('!I', 12) + b'\x01' + struct.pack('!I', 0) + body
    return struct.pack('!I', len(cmd)) + cmd


def nested(depth):
    # Each level is a Throwable with a one element stack trace and a cause.
    lvl = b'\x00\x00' + struct.pack('!H', 1) + b'\x00\x00\x00' + struct.pack('!I', 7) + b'\x01'
    thr = b'\x01' + lvl * depth + b'\x00\x00'
    cmd = bytes([31]) + struct.pack('!I', 5) + b'\x00' + struct.pack('!I', 5) + thr
    return struct.pack('!I', len(cmd)) + cmd


def pdu(cmd, body):
    b = bytes([cmd]) + struct.pack('>I', 1) + b'\x00' + body
    return struct.pack('>I', len(b)) + b


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
flow = capgen.TcpFlow(52001, 61616)
broker_info = pdu(2, b'\x00\x00\x01' + struct.pack('>H', 0xFFFF))
frames = [flow.send(wireformat(struct.pack('!I', 0))),
          flow.send(nested(150) * 4),
          flow.send(broker_info + pdu(10, b''))]
capgen.write_pcap(os.path.join(outdir, 'openwire_loops.pcap'), frames)
