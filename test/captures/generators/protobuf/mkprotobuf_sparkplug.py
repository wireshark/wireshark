#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the synthetic Protobuf capture protobuf-sparkplug.pcap (committed
# as test/captures/protobuf_sparkplug.pcap.gz).
#
# One TCP segment to the MQTT port 1883 with two PUBLISH packets for a
# Sparkplug B topic. The Payload of both nests 100 PropertySet/PropertyValue
# pairs (bundled sparkplug_b.proto); the first one ends in a fixed64 field
# that is cut short, so the Protobuf dissector throws in the middle of the
# recursion. The second one is complete (the reproducer of "Protobuf: Restore
# the dissection depth after an exception").
# Usage: mkprotobuf_sparkplug.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

PAIRS = 100


def varint(v):
    b = b''
    while True:
        x = v & 0x7f
        v >>= 7
        if v:
            b += bytes([x | 0x80])
        else:
            return b + bytes([x])


def ld(tag, body):
    return bytes([tag]) + varint(len(body)) + body


def payload(truncated):
    # innermost PropertyValue: double_value (field 6, fixed64) with 1 of its
    # 8 bytes, or type = 1
    pv = b'\x31\x00' if truncated else b'\x08\x01'
    for _ in range(PAIRS):
        pv = ld(0x4a, ld(0x12, pv))      # PropertyValue.propertyset_value -> PropertySet.values
    metric = ld(0x4a, ld(0x12, pv))      # Metric.properties -> PropertySet.values
    return ld(0x12, metric)              # Payload.metrics


def publish(body):
    topic = b'spBv1.0/G/NDATA/E'
    var = struct.pack('>H', len(topic)) + topic + body
    return b'\x30' + varint(len(var)) + var


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    data = publish(payload(True)) + publish(payload(False))
    seg = cg.tcp(data, 33335, 1883, seq=1001, ack=1, src='192.0.2.1', dst='192.0.2.2')
    frame = cg.eth(cg.ipv4(seg, 6, '192.0.2.1', '192.0.2.2'), 0x0800)
    cg.write_pcap(os.path.join(outdir, 'protobuf-sparkplug.pcap'), [frame])


main()
