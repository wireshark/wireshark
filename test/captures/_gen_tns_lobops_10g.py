#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_lobops_10g.pcap: a thin client's LOB calls to
a 10g server, which runs at the server's field version, 10.2.

    Frame 1 - the client's TTI_PRO
    Frame 2 - the server's TTI_PRO reply, offering field version 4 (10.2)
    Frame 3 - the client's TTI_DTY, field version 6 (11.2)
    Frame 4 - a CREATE_TEMP of a CLOB: the SCN array's pointer set and its
              length 1, the amount's pointer set, a 40-byte empty locator,
              then the charset (873), the SCN slot and the duration (10)
              as the amount
    Frame 5 - its reply: the new locator, the charset, the SCN slot
              (81 02, negative), the amount 1 and the status
    Frame 6 - a CREATE_TEMP of a BLOB, its charset 1
    Frame 7 - its reply
    Frame 8 - a WRITE of 'XYZ' at offset 3 into a CLOB: behind the locator
              the amount, 3 characters, then the LOB_DATA message

Frames 4 to 8 are what JDBC thin 11.2 and Oracle 10.2.0.5 sent; frames 1
to 3 are built by hand.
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


CREATE_TEMP_CLOB = bytes.fromhex(
    "03600301012800010a0000010001020110010101010101700100000000000000"
    "5400000000000000000000000000000000000000000000000000000000000000"
    "000000000000000203690101010a"
)
CREATE_TEMP_CLOB_REPLY = bytes.fromhex(
    "08002600010208800300020000fb369100000000010369000a00000001000000"
    "0015b1c303acf178240203698102010104010101060000000000000000000000"
    "00000000000000000300010100000000"
)
CREATE_TEMP_BLOB = bytes.fromhex(
    "03600501012800010a0000010001020110010101000171010000000000000054"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "00000000000001010101010a"
)
CREATE_TEMP_BLOB_REPLY = bytes.fromhex(
    "08002600010108000300010000fb369100000000020000000a00000001000000"
    "00f8308421d26a982c0101814d01010401010108000000000000000000000000"
    "000000000000000500010100000000"
)
WRITE_CLOB = bytes.fromhex(
    "0360070101560000000000000001400000010300010000000000000054000102"
    "0c80000002000000010000002e69d7000576a5000576a4000200020369000100"
    "61006200630064006500660000000000cffcbb00000003001f000015be008007"
    "6904783f000000000576a40040626a000001030e0600580059005a"
)

frames = [
    (True, PRO),
    (False, PRO_REPLY),
    (True, dty(6)),
    (True, CREATE_TEMP_CLOB),
    (False, CREATE_TEMP_CLOB_REPLY),
    (True, CREATE_TEMP_BLOB),
    (False, CREATE_TEMP_BLOB_REPLY),
    (True, WRITE_CLOB),
]


OUT_NAME = "tns_lobops_10g.pcap"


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
