#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_thin_10g.pcap: a thin client's session with
a 10g server, which runs at the server's field version, 10.2.

    Frame 1 - the client's TTI_PRO
    Frame 2 - the server's TTI_PRO reply, offering field version 4 (10.2)
    Frame 3 - the client's TTI_DTY, field version 6 (11.2)
    Frame 4 - "INSERT INTO LOB_TEST_TAB6 (id, c, b) VALUES (:1 , :2 , :3 )"
              binding a NUMBER, a CLOB and a BLOB, each LOB its locator
    Frame 5 - a close-cursors piggyback, then "BEGIN SELECT c, b INTO
              :1 , :2  FROM LOB_TEST_TAB6 WHERE id = 1; END;" binding a
              CLOB and a BLOB OUT
    Frame 6 - an end-to-end attributes piggyback setting the client
              identifier, the module and the action: no dbop slot, and
              each value its bytes alone
    Frame 7 - one clearing the client identifier

To a 10.2 server the execute has no al8blv, al8dnam and second
registration id fields, which an 11g one reads: the define count is
followed by the registration id and the al8objlist and al8objlen
pointers, then the SQL.

Frames 4 to 7 are what JDBC thin 11.2 sent Oracle 10.2.0.5, with the
table and the attributes' values renamed; frames 1 to 3 are built by
hand.
"""
import os
import struct

PRO = bytes([1, 6, 5, 4, 3, 2, 1, 0]) + b"java\x00"
FDO = bytearray(16)
FDO[5], FDO[6] = 2, 1
FDO[12:14] = struct.pack(">H", 2000)
COMPILE_CAPS = bytearray(53)
COMPILE_CAPS[7] = 4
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


INSERT_LOBS = bytes.fromhex(
    "035e070280290001013b01010d00000000047fffffff01010300000000000000"
    "000001494e5345525420494e544f204c4f425f544553545f5441423620286964"
    "2c20632c2062292056414c55455320283a31202c203a32202c203a3320290101"
    "0101000000000000000000000002030000011600000000020369010070030000"
    "020fa000000000020369010071030000020fa00000000002036901000702c102"
    "012828002600010208800300020000fb369100000000010369000a0000000100"
    "00000015b1c303acf17824012828002600010108000300010000fb3691000000"
    "00020000000a0000000100000000f8308421d26a982c"
)
SELECT_LOBS_OUT = bytes.fromhex(
    "1169080101010103035e090204290001014501010d00000000027ff801010200"
    "000000000000000001424547494e2053454c45435420632c206220494e544f20"
    "3a31202c203a32202046524f4d204c4f425f544553545f544142362057484552"
    "45206964203d20313b20454e443b010101010000000000000000000000700300"
    "00020fa000000000020369010071030000020fa0000000000203690100070000"
)

END_TO_END_SET = bytes.fromhex(
    "1187020000017901010701010601010601000000000000000000434c4e545f49"
    "444d4f44554c45414354494f4e"
)
END_TO_END_CLEAR = bytes.fromhex(
    "1187060000014101000000000000000000000000000000"
)

frames = [
    (True, PRO),
    (False, PRO_REPLY),
    (True, dty(6)),
    (True, INSERT_LOBS),
    (True, SELECT_LOBS_OUT),
    (True, END_TO_END_SET),
    (True, END_TO_END_CLEAR),
]


OUT_NAME = "tns_thin_10g.pcap"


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
