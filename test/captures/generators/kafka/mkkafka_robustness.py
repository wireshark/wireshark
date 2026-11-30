#!/usr/bin/env python3
# Generates test/captures/kafka_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Kafka reproducers of three length handling fixes, one TCP connection
to port 9092 each. Every packet is built here with struct and zlib;
nothing comes from a real network.

Frame 1: a Produce v2 request whose message set size is 0xffffffff and
         whose message (magic 3) has size 0xfffffff0, so that the end of
         the message wrapped around ("Kafka: Bound the message set size
         by the remaining data").
Frame 2: a Produce v2 request with an old format message that is a zlib
         compressed message set of 20 messages, each of which inflates
         to 1 MiB; the 16 MiB budget per packet is passed ("Kafka: Limit
         the total decompressed size per packet").
Frame 3: a BrokerHeartbeat v2 request with 100 tagged fields, each 3
         bytes long, whose array count claims as many UUIDs as fit in
         the rest of the packet ("Kafka: Dissect tagged field arrays
         within the field").

Usage: mkkafka_robustness.py <outdir>
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

INNER_MESSAGES = 20
INNER_SIZE = 1 << 20
TAGGED_FIELDS = 100


def pdu(body):
    return struct.pack('!I', len(body)) + body


def produce(message_set, api_version=2):
    body = struct.pack('!hhi', 0, api_version, 1)       # Produce, correlation 1
    body += struct.pack('!h', 1) + b'c'                 # client id
    body += struct.pack('!hi', 1, 1000)                 # acks, timeout
    topic = struct.pack('!h', 1) + b't' + struct.pack('!i', 1)
    topic += struct.pack('!i', 0) + struct.pack('!I', len(message_set)) + message_set
    return pdu(body + struct.pack('!i', 1) + topic)


def old_message(codec, value):
    # magic 0: crc, magic, attributes, key (null), value
    body = struct.pack('!IbB', 0, 0, codec) + struct.pack('!i', -1)
    body += struct.pack('!I', len(value)) + value
    return struct.pack('!qI', 0, len(body)) + body


def msgset_assert():
    message = struct.pack('!qIib', 0, 0xfffffff0, 0, 3) + b'\0' * 8
    body = struct.pack('!hhi', 0, 2, 1) + struct.pack('!h', 1) + b'c'
    body += struct.pack('!hi', 1, 1000) + struct.pack('!i', 1)
    topic = struct.pack('!h', 1) + b't' + struct.pack('!i', 1)
    topic += struct.pack('!i', 0) + struct.pack('!I', 0xffffffff) + message
    return pdu(body + topic)


def nested_decompress():
    # The inner message set stops at once: message size 0xffffffff
    inner = old_message(1, zlib.compress(b'\xff' * INNER_SIZE, 9))
    outer = old_message(1, zlib.compress(inner * INNER_MESSAGES, 9))
    return produce(outer)


def varint3(v):
    return bytes([0x80 | (v & 0x7f), 0x80 | ((v >> 7) & 0x7f), v >> 14])


def tagged_array():
    fields = b''
    for i in range(TAGGED_FIELDS):
        after = (TAGGED_FIELDS - i - 1) * 5     # bytes after this field's count
        fields += b'\x00\x03' + varint3(after // 16 + 1)
    body = struct.pack('!hhi', 63, 2, 1)        # BrokerHeartbeat v2
    body += struct.pack('!h', 1) + b'c' + b'\0'
    body += struct.pack('!iqq', 1, 1, 1) + b'\0\0'
    body += bytes([TAGGED_FIELDS]) + fields
    return pdu(body)


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for port, data in ((33331, msgset_assert()), (33332, nested_decompress()),
                       (33333, tagged_array())):
        frames.append(TcpFlow(port, 9092).send(data))
    write_pcap(os.path.join(out, 'kafka-robustness.pcap'), frames)
