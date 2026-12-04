#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_lob_out_11g.pcap: a CLOB and a BLOB OUT bind
of a thin client's PL/SQL block at field version 11.2.

    Frame 1 - the client's TTI_PRO
    Frame 2 - the server's TTI_PRO reply, offering field version 6 (11.2)
    Frame 3 - the client's TTI_DTY, field version 6
    Frame 4 - a close-cursors piggyback, then "BEGIN SELECT c, b INTO
              :1 , :2  FROM LOB_TEST_TAB6 WHERE id = 1; END;" binding a
              CLOB and a BLOB OUT
    Frame 5 - the reply: the I/O vector marking both binds OUT, then each
              LOB as its locator's length and the locator, with no size
              or chunk size, then its actual length, then the status

Below 12.1 a server sends a LOB OUT bind's locator alone; from 12.1 it
puts the LOB's size and chunk size between the length and the locator.

Frame 5 is what Oracle 11.2.0.2 sent JDBC thin 11.2. Frame 4 is what
that client sent Oracle 10.2.0.5, with the table renamed and the five
fields an 11g execute adds after the al8objlist and al8objlen pointers,
all zero here. Frames 1 to 3 are built by hand.
"""
import os
import struct

PRO = bytes([1, 6, 5, 4, 3, 2, 1, 0]) + b"java\x00"
FDO = bytearray(16)
FDO[5], FDO[6] = 2, 1
FDO[12:14] = struct.pack(">H", 2000)
COMPILE_CAPS = bytearray(53)
COMPILE_CAPS[7] = 6
PRO_REPLY = (bytes([1, 6, 0]) + b"x86_64/Linux 2.4.xx\x00"
             + struct.pack("<HBH", 873, 1, 0) + struct.pack(">H", len(FDO)) + bytes(FDO)
             + bytes([len(COMPILE_CAPS)]) + COMPILE_CAPS + bytes([11]) + bytes(11))


def dty(field_version: int) -> bytes:
    """A client TTI_DTY whose compile capabilities carry field_version
    (capability 7): charsets, flag, the 38 capability bytes behind their
    length, the table header and identity map (zeros here), and the
    override list's terminator."""
    caps = bytearray(38)
    caps[7] = field_version
    return (bytes([2]) + b"\x69\x03\x69\x03\x01" + bytes([len(caps)]) + caps
            + bytes(8) + bytes(980) + b"\x00")


SELECT_LOBS_OUT = bytes.fromhex(
    "1169080101010103035e090204290001014501010d00000000027ff801010200"
    "0000000000000000" "01" "0000000000" "424547494e2053454c45435420632c2062"
    "20494e544f203a31202c203a32202046524f4d204c4f425f544553545f544142"
    "36205748455245206964203d20313b20454e443b010101010000000000000000"
    "000000700300" "00020fa000000000020369010071030000020fa0000000000203690100070000"
)
LOB_OUT_REPLY = bytes.fromhex(
    "0b05010200010100000010100701828200800001020c88000002000000010000"
    "00696b1d0004841200048411000200020369000100740065006d0070006f0072"
    "0000000000e72f9200000003000f00001db800c018d505e82900000000048411"
    "01002f1c0000002c090000000000001c00000000000100740065006d0070006f"
    "00720061007200790020007400650078007400016a6a00680001010c08000001"
    "00000001000000696b1e0004841400048411000300030000000101020304922f"
    "e700000000000000000000e72f9200000003000f00001db800c018d505e82900"
    "00000004841101002f1c00000014090000000000000400000000000101020304"
    "0008010603e72f9200010101010000000000040102010c01010000000101002f"
    "000000000003048411010400022f1c0000000900010100000000"
)

frames = [
    (True, PRO),
    (False, PRO_REPLY),
    (True, dty(6)),
    (True, SELECT_LOBS_OUT),
    (False, LOB_OUT_REPLY),
]


OUT_NAME = "tns_lob_out_11g.pcap"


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


CLIENT = (bytes([10, 0, 0, 1]), 54321)
SERVER = (bytes([10, 0, 0, 2]), 1521)


def wrap(body: bytes, to_server: bool, seq: int, ack: int, ip_id: int) -> bytes:
    tns = struct.pack(">HhBBhh", len(body) + 10, 0, 6, 0, 0, 0) + body
    (src_ip, sport), (dst_ip, dport) = (CLIENT, SERVER) if to_server else (SERVER, CLIENT)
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
    # Cumulative TCP sequence numbers per direction, so a smaller
    # follow-on frame is not read as a retransmission and dropped before
    # TNS sees it.
    seq = {True: 1, False: 1}
    for i, (to_server, body) in enumerate(frames):
        pkt = wrap(body, to_server, seq[to_server], seq[not to_server], i + 1)
        seq[to_server] += len(body) + 10
        f.write(struct.pack("<IIII", 0, i, len(pkt), len(pkt)))
        f.write(pkt)
print(f"wrote {out} ({os.path.getsize(out)} bytes, {len(frames)} frames)")
