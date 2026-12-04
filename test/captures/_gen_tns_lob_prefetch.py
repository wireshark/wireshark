#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_lob_prefetch.pcap: LOB columns fetched with
their data, as a define asking for it gets them, at field version 11.2.

    Frame 1 - the client's TTI_PRO
    Frame 2 - the server's TTI_PRO reply, offering field version 6 (11.2)
    Frame 3 - the client's TTI_DTY, field version 6

Then, for a CLOB holding 'abc', an NCLOB holding N'xyz', a BLOB holding
0A0B0C, an empty CLOB, a NULL CLOB and a CLOB of 300 characters, three
frames each:

    - the describe of the one column, LOB_COL
    - the client's define-and-fetch call: its define sets the cont flag
      0x02000000 and a max size of 4000, how much of the data it wants
    - the reply: the row, each value its locator's length, the size, the
      chunk size, for a CLOB whether a charset follows, the charset and
      the form, then the data and the locator; then the status

The replies are what Oracle 11.2.0.2 sent JDBC thin 11.2, and the CLOB's
define-and-fetch call is what that client sent it; the other defines
differ from it in their type and charset form. The rest is built by hand.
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

TTI_DCB = 16
TYPE_CLOB = 112
TYPE_BLOB = 113


def dty(field_version: int) -> bytes:
    """A client TTI_DTY whose compile capabilities carry field_version
    (capability 7): charsets, flag, the 38 capability bytes behind their
    length, the table header and identity map (zeros here), and the
    override list's terminator."""
    caps = bytearray(38)
    caps[7] = field_version
    return (bytes([2]) + b"\x69\x03\x69\x03\x01" + bytes([len(caps)]) + caps
            + bytes(8) + bytes(980) + b"\x00")


def ub4(val: int) -> bytes:
    """Variable-length unsigned integer in the Oracle ub4 form."""
    if val == 0:
        return b"\x00"
    if val <= 0xFF:
        return bytes([1, val])
    return bytes([2]) + struct.pack(">H", val)


def dcb(data_type: int, charset: int, csform: int) -> bytes:
    """A TTI_DCB of one LOB column, LOB_COL, at field version 11.2."""
    name = b"LOB_COL"
    col = (bytes([data_type, 0, 0, 0]) + ub4(4000) + ub4(0) + ub4(0) + ub4(0) + ub4(0)
           + ub4(charset) + bytes([csform]) + ub4(0)
           + b"\x01" + bytes([len(name)]) + ub4(len(name)) + bytes([len(name)]) + name
           + ub4(0) + ub4(0) + ub4(0) + ub4(0))
    return (bytes([TTI_DCB]) + bytes([16]) + bytes(16) + ub4(80) + ub4(1) + b"\x00" + col
            + ub4(0) + ub4(0) * 4 + ub4(0))


# the define-and-fetch call up to its define
DEFINE_HEAD = bytes.fromhex(
    "035e050280500102000001010d00000000047fffffff00000000000000010101"
    "000001000000000000010a000000000001010000000000"
)


def define_fetch(data_type: int, charset: int, csform: int) -> bytes:
    """The define-and-fetch call with one define asking for the data."""
    return (DEFINE_HEAD + bytes([data_type, 3, 0, 0, 0, 0]) + bytes.fromhex("0402000000")
            + b"\x00\x00" + ub4(charset) + bytes([csform]) + ub4(4000))


REPLY_C = bytes.fromhex(
    "0622010100010a0000000701560103021fc4010207d001060061006200635600"
    "540001020c80000002000000010000006ab9af0004b1ec0004b1eb0002000203"
    "690001006100620063ee00000000000000000000ee88030000000a0008000065"
    "6400c00c670c35180000000004b1eb010002d400000801060000010201010000"
    "0000000401020108010102057b00000102000300000000000304b1eb01040002"
    "02d40000000500010100000000194f52412d30313430333a206e6f2064617461"
    "20666f756e640a"
)
REPLY_N = bytes.fromhex(
    "0622010100010a0000000701560103021fc400020600780079007a5600540001"
    "044c00000002000000010000006ab9b00004b1ee0004b1eb0003000307d00001"
    "00780079007aee00000000000000000000ee88030000000a00080000656400c0"
    "0c670c35180000000004b1eb010002d400000801060000010101010000000000"
    "040102010b010102057b00000101000300000000000304b1eb0104000202d400"
    "00000800010100000000194f52412d30313430333a206e6f206461746120666f"
    "756e640a"
)
REPLY_B = bytes.fromhex(
    "0622010100010a0000000701560103021fc4030a0b0c5600540001010c000000"
    "01000000010000006ab9b30004b1f60004b1eb00070007000000010a0b0c0003"
    "88ee00000000000000000000ee88030000000a00080000656400c00c670c3518"
    "0000000004b1eb010002d4000008010600000101010100000000000401020117"
    "010102057b00000101000300000000000304b1eb0104000202d4000000140001"
    "0100000000194f52412d30313430333a206e6f206461746120666f756e640a"
)
REPLY_E = bytes.fromhex(
    "0622010100010a00000007015600021fc4010207d001005600540001020c8000"
    "0002000000010000006ab9b20004b1f20004b1eb000500050369000000000000"
    "0388ee00000000000000000000ee88030000000a00080000656400c00c670c35"
    "180000000004b1eb010002d40000080106000001010101000000000004010201"
    "11010102057b00000101000300000000000304b1eb0104000202d40000000e00"
    "010100000000194f52412d30313430333a206e6f206461746120666f756e640a"
)
REPLY_Z = bytes.fromhex(
    "0622010100010a00000007000801060000010201010000000000040102011401"
    "0102057b00000102000300000000000304b1eb0104000202d400000011000101"
    "00000000194f52412d30313430333a206e6f206461746120666f756e640a"
)
REPLY_L = bytes.fromhex(
    "0622010100010a00000007015602012c021fc4010207d001feff007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "00770077007700770077007700770077007700770077007700ff770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "7700770077007700770077007700770077007700770077007700770077007700"
    "770077007700770077007700770077007700770077007700775a007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077007700770077007700770077"
    "0077007700770077007700770077007700770077005600540001020c80000002"
    "000000010000006ab9b10004b1f00004b1eb0004000403690001007700770077"
    "0077007700770000000000ee88030000000a00080000656400c00c670c351800"
    "00000004b1eb010002d400000801060000010201010000000000040102010e01"
    "0102057b00000102000300000000000304b1eb0104000202d40000000b000101"
    "00000000194f52412d30313430333a206e6f206461746120666f756e640a"
)

LOBS = [
    (TYPE_CLOB, 873, 1, REPLY_C),
    (TYPE_CLOB, 2000, 2, REPLY_N),
    (TYPE_BLOB, 0, 0, REPLY_B),
    (TYPE_CLOB, 873, 1, REPLY_E),
    (TYPE_CLOB, 873, 1, REPLY_Z),
    (TYPE_CLOB, 873, 1, REPLY_L),
]

frames = [(True, PRO), (False, PRO_REPLY), (True, dty(6))]
for data_type, charset, csform, reply in LOBS:
    frames += [
        (False, dcb(data_type, charset, csform)),
        (True, define_fetch(data_type, charset, csform)),
        (False, reply),
    ]


OUT_NAME = "tns_lob_prefetch.pcap"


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
