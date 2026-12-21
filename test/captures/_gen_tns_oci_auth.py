#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_oci_auth.pcap: an OCI 11.2 client's
authentication calls, in the native form, on three connections. Each
opens with the TTI_PRO round and the client's TTI_DTY.

To a 10g server, at field version 10.2:

    Frame 4 - a password change (115): mode CHANGE_PASSWORD |
              WITH_PASSWORD, an empty AUTH_SESSKEY, the two encrypted
              passwords, the client's identity and AUTH_ALTER_SESSION

To an 11.2 server:

    Frame 8 - the session key request (118): mode LOGON and the client's
              identity, each length three times the text's
    Frame 9 - a password change

To an 11.1 server, with 1-byte pointers and a ub4 number of pairs:

    Frame 13 - the session key request
    Frame 14 - a password change, each length three times the text's

The layout is the one OCI 11.2 sends Oracle 10.2.0.5, 11.2.0.2 and
11.1.0.6; the names and values are made up.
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

OSESSKEY, OAUTH = 118, 115
LOGON, CHANGE_PASSWORD = 0x001, 0x102


def auth(func, seq, user, mode, pairs, scale=1, fv_11_1=False) -> bytes:
    """An authentication call: pairs of (key, value, flags), every length
    declared as scale times the text's."""
    pointer = b"\x01" if fv_11_1 else b"\xfe" + b"\xff" * 7

    def text(s: bytes) -> bytes:
        return struct.pack("<I", scale * len(s)) + (bytes([len(s)]) + s if s else b"")

    return (bytes([3, func, seq]) + pointer + struct.pack("<II", scale * len(user), mode) + pointer
            + struct.pack("<I" if fv_11_1 else "<Q", len(pairs)) + pointer * 2 + bytes([len(user)]) + user
            + b"".join(text(k) + text(v) + struct.pack("<I", flags) for k, v, flags in pairs))


IDENTITY = [
    (b"AUTH_TERMINAL", b"", 0),
    (b"AUTH_PROGRAM_NM", b"client@db-client (TNS V1-V3)", 0),
    (b"AUTH_MACHINE", b"db-client", 0),
    (b"AUTH_PID", b"4242", 0),
    (b"AUTH_SID", b"osuser", 0),
]
CHANGE = [
    (b"AUTH_SESSKEY", b"", 1),
    (b"AUTH_PASSWORD", b"0123456789ABCDEF" * 4, 0),
    (b"AUTH_NEWPASSWORD", b"FEDCBA9876543210" * 4, 0),
    *IDENTITY,
    (b"AUTH_ALTER_SESSION", b"ALTER SESSION SET TIME_ZONE='+01:00'\x00", 1),
]
USER = b"SCOTT"

CONN_10_2, CONN_11_2, CONN_11_1 = 54321, 54322, 54323
# (connection, client to server, body)
frames = [
    (CONN_10_2, True, PRO),
    (CONN_10_2, False, pro_reply(4)),
    (CONN_10_2, True, DTY_10_2),
    (CONN_10_2, True, auth(OAUTH, 26, USER, CHANGE_PASSWORD, CHANGE)),
    (CONN_11_2, True, PRO),
    (CONN_11_2, False, pro_reply(6)),
    (CONN_11_2, True, DTY_11_2),
    (CONN_11_2, True, auth(OSESSKEY, 2, USER, LOGON, IDENTITY, scale=3)),
    (CONN_11_2, True, auth(OAUTH, 5, USER, CHANGE_PASSWORD, CHANGE)),
    (CONN_11_1, True, PRO),
    (CONN_11_1, False, pro_reply(5)),
    (CONN_11_1, True, DTY_11_1),
    (CONN_11_1, True, auth(OSESSKEY, 2, USER, LOGON, IDENTITY, fv_11_1=True)),
    (CONN_11_1, True, auth(OAUTH, 6, USER, CHANGE_PASSWORD, CHANGE, scale=3, fv_11_1=True)),
]
OUT_NAME = "tns_oci_auth.pcap"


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
