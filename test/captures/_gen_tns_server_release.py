#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_server_release.pcap: two servers' answers
to an OCI client's authentication, each carrying the server's release in
AUTH_VERSION_NO.

    Frame 1 - 11g's: AUTH_VERSION_STRING, AUTH_VERSION_SQL and
              AUTH_VERSION_NO 186647040 (0x0B200200, 11.2.0.2.0)
    Frame 2 - 23ai's: AUTH_VERSION_STRING, AUTH_VERSION_SQL and
              AUTH_VERSION_NO 387588096 (0x171A2000, 23.26.2.0.0)

AUTH_VERSION_NO is a decimal string of one packed number. Before 18c
its fields are major (8 bits), minor (4), update (8), patch (4) and
port-specific update (8); from 18c they are a release update's: major
(8), update (8), revision (4), increment (8) and extension (4).

At OCI's widths the reply is TTI_RPA, a ub2 pair count, then each pair a
ub4 key length and the key behind its length byte, a ub4 value length
and the value behind its length byte, and a ub4 flags word, all
little-endian, and the 136-byte status follows. Frame 1 has the shape
of what Oracle 11.2.0.2 sent sqlplus 11.2, cut to three pairs; frame 2
is built by hand in it.
"""
import os
import struct

TTI_RPA = 8

# the status that closes 11g's reply: TTI_OER and its fixed-width block
STATUS = bytes.fromhex(
    "0401000000000001000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000030000000000000000000000000000"
    "000000000000000020f6310a0000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000"
)


def pair(key: bytes, value: bytes) -> bytes:
    return (struct.pack("<I", len(key)) + bytes([len(key)]) + key
            + struct.pack("<I", len(value)) + bytes([len(value)]) + value
            + struct.pack("<I", 0))


def auth_reply(version_string: bytes, version_sql: bytes, version_no: int) -> bytes:
    pairs = [
        (b"AUTH_VERSION_STRING", version_string),
        (b"AUTH_VERSION_SQL", version_sql),
        (b"AUTH_VERSION_NO", str(version_no).encode()),
    ]
    return (bytes([TTI_RPA]) + struct.pack("<H", len(pairs))
            + b"".join(pair(k, v) for k, v in pairs) + STATUS)


frames = [
    (False, auth_reply(b"- 64bit Production", b"22", 0x0B200200)),
    (False, auth_reply(b"- Production", b"25", 0x171A2000)),
]


OUT_NAME = "tns_server_release.pcap"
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
