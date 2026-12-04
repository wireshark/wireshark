#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_oci_aq.pcap: an OCI 11.2 client's Advanced
Queuing enqueues and dequeues, in the native form, on two connections.

The first connection is to a 10g server, at field version 10.2:

    Frames 1 to 4 - the TTI_PRO and TTI_DTY rounds
    Frame 5 - an enqueue to the RAW queue TEST_QUEUE: payload 'hello AQ',
              priority 7, expiration 3600, correlation 'CORR1'
    Frame 6 - a dequeue from it: wait 5 seconds, correlation 'CORR1'
    Frame 7 - the reply: the message 'hello AQ' with no properties set

The second is to an 11g server, at field version 11.2:

    Frames 8 to 11 - the TTI_PRO and TTI_DTY rounds
    Frame 12 - the same dequeue, five of its lengths ub8s
    Frame 13 - the reply: 'hello AQ', priority 7, expiration 3600,
               correlation 'CORR1'
    Frame 14 - an enqueue of the object (9, 'nine') to OBJECT_QUEUE
    Frame 15 - a dequeue from it
    Frame 16 - the reply: the object

Frames 5 to 7, 12 to 14 and 16 are what OCI 11.2 and Oracle 10.2.0.5 and
11.2.0.2 sent each other, with the queues renamed; frame 15 is frame 12
made for the object queue, and the rest is built by hand.
"""
import os
import struct

PRO = bytes([1, 6, 5, 4, 3, 2, 1, 0]) + b"python\x00"
FDO = bytearray(16)
FDO[5], FDO[6] = 2, 1
FDO[12:14] = struct.pack(">H", 2000)


def pro_reply(field_version: int) -> bytes:
    caps = bytearray(53)
    caps[7] = field_version
    return (bytes([1, 6, 0]) + b"x86_64/Linux 2.4.xx\x00"
            + struct.pack("<HBH", 873, 1, 0) + struct.pack(">H", len(FDO)) + bytes(FDO)
            + bytes([len(caps)]) + caps + bytes([11]) + bytes(11))


# OCI 11.2's TTI_DTY to 10g, and sqlplus 11.2's, with the timezone file
# version 11.2 has, to 11g; each server answers with its time zone block
# and, at 11.2, the timezone file version.
DTY_10G = bytes.fromhex(
    '02690369038327060101010f010106010101010101017fff030a030701017f01'
    '7fff01090101bf010506000107040702010000180003800000003c3c3c800000'
    '00d007'
)
DTY_11G = bytes.fromhex(
    "02690369030227060101010f010106010101010101017fff030a030701017f017fff0109"
    "0101bf010506000107040702010000180003800000003c3c3c800000000000000ed007")
TZ_BLOCK = bytes.fromhex("800000003c3c3c80000000")
DTY_REPLY_10G = b"\x02" + TZ_BLOCK
DTY_REPLY_11G = b"\x02" + TZ_BLOCK + struct.pack(">I", 14)

ENQUEUE_10G = bytes.fromhex(
    '03790cfeffffffffffffff1e0000000700000000000000100e00000f00000005'
    '434f525231000000000000000000000000000000000000000004000000160000'
    '0000000000004000000000000000000041000000000001000000010042000000'
    '0000000000004500010000002400000024002202080000000000000000000000'
    '0000020011000000000000000000000000000100010000000000000000000000'
    '0000000100000000000000000000000000000000000000000000000000020000'
    '0000000000000000000000000000000000feffffffffffffff10000000010000'
    '00000000000000feffffffffffffff08000000feffffffffffffff1000000000'
    '000000feffffffffffffff000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '000000000000000000000000000000000000000a544553545f51554555450000'
    '000000000000000000000000001768656c6c6f204151'
)
DEQUEUE_10G = bytes.fromhex(
    '037a0efeffffffffffffff1e000000fefffffffffffffffefffffffffffffffe'
    'fffffffffffffffefffffffffffffffeffffffffffffff000000000300000003'
    '0000000200000005000000000000000000000000000000feffffffffffffff0f'
    '000000feffffffffffffff100000000100fefffffffffffffffeffffffffffff'
    'ff10000000000000000000000000000000000000000000000000000000000000'
    '000a544553545f515545554505434f5252310000000000000000000000000000'
    '0017'
)
DEQUEUE_REPLY_10G = bytes.fromhex(
    '0801000000000000000000ffffffff0000000000000000000000000000000001'
    '00000007787e0b1a10122d000000000400000016000000000000000040000000'
    '0000000000004100000000000000000042000000000000000000450000000000'
    '000000000000000000000000000000000000000000000000000000000c000000'
    '01040c0000000868656c6c6f204151612f9b6d4dcf48e4e060a8c096007eb109'
    '020000000d00'
)
DEQUEUE_11G = bytes.fromhex(
    '037a0efeffffffffffffff1e00000000000000fefffffffffffffffeffffffff'
    'fffffffefffffffffffffffeffffffffffffffc0e02238000000000000000003'
    '0000000300000002000000050000000000000000000000000000000000000000'
    '000000feffffffffffffff0f00000000000000feffffffffffffff1000000001'
    '000000fefffffffffffffffeffffffffffffff10000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000a54455354'
    '5f515545554505434f52523100000000000000000000000000000017'
)
DEQUEUE_REPLY_11G = bytes.fromhex(
    '0801000700000000000000100e00000500000005434f52523100000000000000'
    '00000000000100000007787e0b1a132102000000000400000016000000000000'
    '0000400000000000000000004100000000000000000042000000000000000000'
    '4500000000000000000000000000000000000000000000000000000000000000'
    '00000c00000001040c0000000868656c6c6f2041516132524374ab5247e060a8'
    'c09600a5e009020000000d00'
)
OBJECT_ENQUEUE_11G = bytes.fromhex(
    '037912feffffffffffffff240000000000000000000000ffffffff0000000000'
    '0000000000000000000000000000000000000000000000010000002400000024'
    '0022020800000000000000000000000000020011000000000000000000000000'
    '0001000100000000000000000000000000000100000000000000000000000000'
    '0000000000000000000000000200000000000000000000000000000000000000'
    'feffffffffffffff100000000100feffffffffffffff00000000000000000000'
    '0000feffffffffffffff1000000000000000feffffffffffffff000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '00000c4f424a4543545f515545554561328569489c1b57e060a8c09600a63824'
    '000000240022020861328569489c1b57e060a8c09600a6380000000000000000'
    '0000000000010001000000000000000000000f00000001000f8401fe0000000f'
    '02c10a046e696e65'
)
OBJECT_DEQUEUE_REPLY_11G = bytes.fromhex(
    '0801000000000000000000ffffffff0000000000000000000000000000000001'
    '00000007787e0b1a132f15000000000400000016000000000000000040000000'
    '0000000000004100000000000000000042000000000000000000450000000000'
    '000000000000000000000000000024000000240022020861328569489c1b57e0'
    '60a8c09600a63800000000000000000000000000010001000000000000000000'
    '000b00000001000b84010b02c10a046e696e656132856948a31b57e060a8c096'
    '00a63809020000001300'
)


def rename(body: bytes, old: bytes, new: bytes) -> bytes:
    """Give a request another queue: its name behind a length byte in the
    data section, and the ub4 at 11 its header gives for it, three bytes a
    character."""
    counted = bytes([len(old)]) + old
    assert body.count(counted) == 1
    assert body[11:15] == struct.pack("<I", 3 * len(old))
    body = body.replace(counted, bytes([len(new)]) + new)
    return body[:11] + struct.pack("<I", 3 * len(new)) + body[15:]


RAW_QUEUE = b"TEST_QUEUE"
OBJECT_QUEUE = b"OBJECT_QUEUE"

# The object queue's dequeue: frame 12's, with no correlation - its
# pointer and its ub8 length cleared and the string gone - the object
# type's id in place of RAW's, and the next sequence number.
OBJECT_TOID = bytes.fromhex("61328569489c1b57e060a8c09600a638")
assert b"\x0c" + OBJECT_QUEUE + OBJECT_TOID in OBJECT_ENQUEUE_11G
CORR_PTR = 0x63
assert DEQUEUE_11G[CORR_PTR:CORR_PTR + 16] == bytes.fromhex("feffffffffffffff0f00000000000000")
OBJECT_DEQUEUE_11G = (DEQUEUE_11G[:CORR_PTR] + bytes(16) + DEQUEUE_11G[CORR_PTR + 16:])
OBJECT_DEQUEUE_11G = OBJECT_DEQUEUE_11G.replace(b"\x05CORR1", b"")
OBJECT_DEQUEUE_11G = rename(OBJECT_DEQUEUE_11G, RAW_QUEUE, OBJECT_QUEUE)
assert OBJECT_DEQUEUE_11G.endswith(bytes(15) + b"\x17")
OBJECT_DEQUEUE_11G = OBJECT_DEQUEUE_11G[:-16] + OBJECT_TOID
OBJECT_DEQUEUE_11G = OBJECT_DEQUEUE_11G[:2] + bytes([0x13]) + OBJECT_DEQUEUE_11G[3:]

CONN_10G, CONN_11G = 54321, 54322
frames = [
    (CONN_10G, True, PRO),
    (CONN_10G, False, pro_reply(4)),
    (CONN_10G, True, DTY_10G),
    (CONN_10G, False, DTY_REPLY_10G),
    (CONN_10G, True, ENQUEUE_10G),
    (CONN_10G, True, DEQUEUE_10G),
    (CONN_10G, False, DEQUEUE_REPLY_10G),
    (CONN_11G, True, PRO),
    (CONN_11G, False, pro_reply(6)),
    (CONN_11G, True, DTY_11G),
    (CONN_11G, False, DTY_REPLY_11G),
    (CONN_11G, True, DEQUEUE_11G),
    (CONN_11G, False, DEQUEUE_REPLY_11G),
    (CONN_11G, True, OBJECT_ENQUEUE_11G),
    (CONN_11G, True, OBJECT_DEQUEUE_11G),
    (CONN_11G, False, OBJECT_DEQUEUE_REPLY_11G),
]
OUT_NAME = "tns_oci_aq.pcap"


def ipv4_checksum(h: bytes) -> int:
    s = sum(((h[i] << 8) | h[i + 1]) for i in range(0, len(h), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def tcp_checksum(src: bytes, dst: bytes, seg: bytes) -> int:
    pseudo = src + dst + b"\x00\x06" + struct.pack(">H", len(seg))
    buf = pseudo + seg
    if len(buf) % 2:
        buf += b"\x00"
    s = sum(((buf[i] << 8) | buf[i + 1]) for i in range(0, len(buf), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


CLIENT_IP = bytes([10, 0, 0, 1])
SERVER = (bytes([10, 0, 0, 2]), 1521)


def wrap(body: bytes, client_port: int, to_server: bool, seq: int, ack: int, ip_id: int) -> bytes:
    tns = struct.pack(">HhBBhh", len(body) + 10, 0, 6, 0, 0, 0) + body
    client = (CLIENT_IP, client_port)
    (src_ip, sport), (dst_ip, dport) = (client, SERVER) if to_server else (SERVER, client)
    tcp_no_csum = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 0x50, 0x18, 65535, 0, 0)
    csum = tcp_checksum(src_ip, dst_ip, tcp_no_csum + tns)
    tcp = tcp_no_csum[:16] + struct.pack(">H", csum) + tcp_no_csum[18:]
    seg = tcp + tns
    ip_no = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(seg), ip_id, 0x4000, 64, 6, 0) + src_ip + dst_ip
    ip = ip_no[:10] + struct.pack(">H", ipv4_checksum(ip_no)) + ip_no[12:]
    return ip + seg


out = os.path.join(os.path.dirname(__file__), OUT_NAME)
with open(out, "wb") as f:
    f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    # Cumulative TCP sequence numbers per connection and direction, so a
    # smaller follow-on frame is not read as a retransmission.
    seq = {(c, d): 1 for c in (CONN_10G, CONN_11G) for d in (True, False)}
    for i, (conn, to_server, body) in enumerate(frames):
        pkt = wrap(body, conn, to_server, seq[(conn, to_server)], seq[(conn, not to_server)], i + 1)
        seq[(conn, to_server)] += len(body) + 10
        f.write(struct.pack("<IIII", 0, i, len(pkt), len(pkt)))
        f.write(pkt)
print(f"wrote {out} ({os.path.getsize(out)} bytes, {len(frames)} frames)")
