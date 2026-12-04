#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_dty_11g.pcap: the type negotiation of a thin
client that asks for the time zone block and a type table in 16-bit
entries at field version 11.2, and the server's answer to its version
call.

    Frame 1 - the client's TTI_DTY: compile capabilities naming field
              version 6 (11.2) with capability 27 set, 7 runtime
              capabilities with capability 1 set, the session's time zone
              block, a timezone file version of 0, and its table in 16-bit
              entries
    Frame 2 - the server's reply: its time zone block (+00:00:00), the
              timezone file version 14, and its table in 16-bit entries
    Frame 3 - the server's answer to the version call: TTI_RPA with the
              banner and the packed release, then the status

Frames 1 and 2 have the shape of what JDBC thin 11.2 and Oracle 11.2.0.2
sent each other, each table cut to three entries and its terminator;
frame 3 is what 11.2.0.2 sent.
"""
import os
import struct

DTY_HEAD = bytes.fromhex(
    "0269036903012606010000" "0a010106010101010101002990030703000100"
    "4f013704010000000c000006000383"
    "07020100000000" "01"
    "800000003d3c8000000000"
    "00000000"
)
DTY_REPLY_HEAD = bytes.fromhex("02" "800000003c3c3c80000000" "0000000e")
ENTRIES = bytes.fromhex(
    "0001000100010000"
    "0002000200" "0a0000"
    "0008000800010000"
    "0000"
)
VERSION_REPLY = (bytes.fromhex("0801") + bytes([73])
                 + b"Oracle Database 11g Express Edition Release 11.2.0.2.0 - 64bit Production"
                 + bytes.fromhex("04" "0b200200" "0901010103"))

frames = [
    (True, DTY_HEAD + ENTRIES),
    (False, DTY_REPLY_HEAD + ENTRIES),
    (False, VERSION_REPLY),
]


OUT_NAME = "tns_dty_11g.pcap"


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
