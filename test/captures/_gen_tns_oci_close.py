#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_oci_close.pcap: an OCI 11.2 client's
close-cursors piggyback, in the native form, ahead of a ping, on three
connections. Each opens with the TTI_PRO round and the client's TTI_DTY.

    Frame 4  - to 10g, at field version 10.2: an 8-byte pointer, a ub8
               count and two little-endian ub4 cursor ids, 3 and 1
    Frame 8  - to 11.2: the same with cursor 1
    Frame 12 - to 11.1: a 1-byte pointer, a ub4 count and cursor 2

The layout is the one OCI 11.2 sends Oracle 10.2.0.5 and 11.2.0.2.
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
# version 11.2 has, to 11.2. To 11.1 a type table follows 10g's; here an
# empty one.
DTY_10_2 = bytes.fromhex(
    "02690369038327060101010f010106010101010101017fff030a030701017f01"
    "7fff01090101bf010506000107040702010000180003800000003c3c3c800000"
    "00d007")
DTY_11_2 = bytes.fromhex(
    "02690369030227060101010f010106010101010101017fff030a030701017f017fff0109"
    "0101bf010506000107040702010000180003800000003c3c3c800000000000000ed007")
DTY_11_1 = DTY_10_2 + bytes(2)

CLOSE_CURSORS, PING = 105, 147


def close_cursors(seq, cursors, fv_11_1=False) -> bytes:
    """The close-cursors piggyback and the ping it rides in front of."""
    pointer = b"\x01" if fv_11_1 else b"\xfe" + b"\xff" * 7
    count = struct.pack("<I" if fv_11_1 else "<Q", len(cursors))
    return (bytes([0x11, CLOSE_CURSORS, seq]) + pointer + count
            + b"".join(struct.pack("<I", c) for c in cursors) + bytes([3, PING, seq + 1]))


CONN_10_2, CONN_11_2, CONN_11_1 = 54321, 54322, 54323
# (connection, client to server, body)
frames = [
    (CONN_10_2, True, PRO),
    (CONN_10_2, False, pro_reply(4)),
    (CONN_10_2, True, DTY_10_2),
    (CONN_10_2, True, close_cursors(8, [3, 1])),
    (CONN_11_2, True, PRO),
    (CONN_11_2, False, pro_reply(6)),
    (CONN_11_2, True, DTY_11_2),
    (CONN_11_2, True, close_cursors(22, [1])),
    (CONN_11_1, True, PRO),
    (CONN_11_1, False, pro_reply(5)),
    (CONN_11_1, True, DTY_11_1),
    (CONN_11_1, True, close_cursors(9, [2], fv_11_1=True)),
]
OUT_NAME = "tns_oci_close.pcap"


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
    return ipv4_checksum(buf)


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
    seq = {(c, d): 1 for c in (CONN_10_2, CONN_11_2, CONN_11_1) for d in (True, False)}
    for i, (conn, to_server, body) in enumerate(frames):
        pkt = wrap(body, conn, to_server, seq[(conn, to_server)], seq[(conn, not to_server)], i + 1)
        seq[(conn, to_server)] += len(body) + 10
        f.write(struct.pack("<IIII", 0, i, len(pkt), len(pkt)))
        f.write(pkt)
print(f"wrote {out} ({os.path.getsize(out)} bytes, {len(frames)} frames)")
