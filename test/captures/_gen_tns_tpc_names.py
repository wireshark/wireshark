#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate test/captures/tns_tpc_names.pcap: a thin client's transaction
switch with the internal name INTERNAL_1 and the external name
EXTERNAL_1, on four connections:

    Frames 1, 2 - field version 11.1: the TTI_DTY, then the switch, the
                  names' bytes as they are
    Frames 3, 4 - field version 11.2: the same
    Frames 5, 6 - field version 19.1: the TTI_DTY, then the switch, each
                  name behind its length, as the server waits for
    Frames 7, 8 - field version 19.1: the same, the names' bytes as they
                  are, as python-oracledb sends them

Each switch starts the branch of XID (format 4660, "gtrid-1", "bq-1")
with a 60-second timeout. The calls are built field by field as a thin
client sends them.
"""
import os
import struct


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


TTI_FUN = 3
FUNC_TPC_SWITCH = 103
GTRID, BQUAL = b"gtrid-1", b"bq-1"
XID = (GTRID + BQUAL).ljust(128, b"\x00")
INTERNAL, EXTERNAL = b"INTERNAL_1", b"EXTERNAL_1"


def switch(counted: bool) -> bytes:
    """A switch starting the branch, with both names: the operation, the
    context's pointer and length, the XID's format, parts and pointer and
    length, the flags (new) and timeout, the application value's, the
    return context's and its length's pointers, each name's pointer and
    length, the XID, the application value and the names."""
    names = INTERNAL + EXTERNAL
    if counted:
        names = bytes([len(INTERNAL)]) + INTERNAL + bytes([len(EXTERNAL)]) + EXTERNAL
    return (bytes([TTI_FUN, FUNC_TPC_SWITCH, 1]) + ub4(1) + b"\x00" + ub4(0)
            + ub4(4660) + ub4(len(GTRID)) + ub4(len(BQUAL)) + b"\x01" + ub4(len(XID))
            + ub4(1) + ub4(60) + b"\x01\x01\x01"
            + b"\x01" + ub4(len(INTERNAL)) + b"\x01" + ub4(len(EXTERNAL))
            + XID + ub4(0) + names)


CONN_11_1, CONN_11_2, CONN_19_1, CONN_19_1_RAW = 54321, 54322, 54323, 54324
frames = [
    (CONN_11_1, True, dty(5)),
    (CONN_11_1, True, switch(False)),
    (CONN_11_2, True, dty(6)),
    (CONN_11_2, True, switch(False)),
    (CONN_19_1, True, dty(12)),
    (CONN_19_1, True, switch(True)),
    (CONN_19_1_RAW, True, dty(12)),
    (CONN_19_1_RAW, True, switch(False)),
]
OUT_NAME = "tns_tpc_names.pcap"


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
    seq = {(c, d): 1 for c in (CONN_11_1, CONN_11_2, CONN_19_1, CONN_19_1_RAW) for d in (True, False)}
    for i, (conn, to_server, body) in enumerate(frames):
        pkt = wrap(body, conn, to_server, seq[(conn, to_server)], seq[(conn, not to_server)], i + 1)
        seq[(conn, to_server)] += len(body) + 10
        f.write(struct.pack("<IIII", 0, i, len(pkt), len(pkt)))
        f.write(pkt)
print(f"wrote {out} ({os.path.getsize(out)} bytes, {len(frames)} frames)")
