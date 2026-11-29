#!/usr/bin/env python3
# Generates test/captures/giop_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Small GIOP/DIOP frames for the robustness fixes of packet-giop.c.
Usage: mkgiop_robust.py <outdir>   (writes giop-robust.pcap)

  port pair 40101: an IOR whose type_id has the ':' after "IDL:" at index
                   259 and a Request using its object key (frames 1-2)
  port pair 40102: a CosEventComm push of an Any sequence<enum> with 50
                   members, values 0, 1, 49, 50 and 60 (frame 3)
  port pair 40103: a Reply with 6 IIOP profiles whose object keys have the
                   same byte sum, and Requests for two of the keys (4-6)
  port pair 40104: GIOP 1.2 ZIOP fragments inflating to 1000 bytes each
                   (frames 7-12)
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

B = 12  # GIOP_HEADER_SIZE


class CDR:
    def __init__(self):
        self.b = bytearray()

    def align(self, boundary, n=4):
        while (len(self.b) + boundary) % n:
            self.b.append(0)

    def ulong(self, v, boundary):
        self.align(boundary)
        self.b += struct.pack('>I', v)

    def ushort(self, v, boundary):
        self.align(boundary, 2)
        self.b += struct.pack('>H', v)

    def octet(self, v):
        self.b.append(v)

    def string(self, s, boundary):
        self.ulong(len(s), boundary)
        self.b += s


def giop(minor, flags, msgtype, payload, size=None):
    return b'GIOP' + bytes([1, minor, flags, msgtype]) + struct.pack(
        '>I', len(payload) if size is None else size) + payload


def profile(c, host, key):
    c.ulong(0, B)             # IOP_TAG_INTERNET_IOP
    c.ulong(64, B)            # encapsulation length (non-zero)
    pb = len(c.b)
    c.octet(0)                # big endian
    c.octet(1)                # IIOP 1.0
    c.octet(0)
    c.string(host, pb)
    c.ushort(2809, pb)
    c.ulong(len(key), pb)
    c.b += key


def reply_forward(reqid, typeid, keys):
    c = CDR()
    c.ulong(0, B)             # ServiceContextList
    c.ulong(reqid, B)
    c.ulong(3, B)             # LOCATION_FORWARD
    c.string(typeid, B)
    c.ulong(len(keys), B)
    for k in keys:
        profile(c, b'h\0', k)
    return bytes(c.b)


def request_10(reqid, key, op):
    c = CDR()
    c.ulong(0, B)             # ServiceContextList
    c.ulong(reqid, B)
    c.octet(1)                # response expected
    c.ulong(len(key), B)
    c.b += key
    c.string(op, B)
    c.ulong(0, B)             # requesting principal
    return bytes(c.b)


def push_enum(m, values):
    c = CDR()
    c.ulong(0, B)
    c.ulong(1, B)
    c.octet(1)
    c.b += b'\0\0\0'
    c.ulong(0, B)             # object key length
    c.string(b'push\0', B)
    c.ulong(0, B)
    c.ulong(19, B)            # tk_sequence
    c.ulong(0x7fffffff, B)
    seq_b = len(c.b)
    c.octet(0)
    c.ulong(17, seq_b)        # tk_enum
    c.ulong(0x7fffffff, seq_b)
    enum_b = len(c.b)
    c.octet(0)
    c.ulong(0, enum_b)        # repository id ""
    c.ulong(0, enum_b)        # name ""
    c.ulong(m, enum_b)
    for i in range(m):
        c.string(b'member%d\0' % i, enum_b)
    c.ulong(0, seq_b)         # unbounded
    c.ulong(len(values), B)
    for v in values:
        c.ulong(v, B)
    return bytes(c.b)


def keys_same_sum(k, keylen=64):
    out = []
    for p in range(keylen):
        for q in range(p + 1, keylen):
            key = bytearray(keylen)
            key[p] = key[q] = 1
            out.append(bytes(key))
            if len(out) == k:
                return out
    raise SystemExit('not enough keys')


def dgram(payload, sport, dport, a, b):
    return cg.eth(cg.ipv4(cg.udp(payload, sport, dport), 17, src=a, dst=b), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    A, Bh = '192.0.2.1', '192.0.2.2'
    frames = []

    # C1: module name index overflow
    typeid = b'IDL:' + b'A' * 255 + b':1.0\0'
    frames.append(dgram(giop(0, 0, 1, reply_forward(1, typeid, [b'KEY1'])), 40101, 40100, Bh, A))
    frames.append(dgram(giop(0, 0, 0, request_10(2, b'KEY1', b'op\0')), 40100, 40101, A, Bh))

    # C2: sequence<enum> with 50 members
    frames.append(dgram(giop(1, 0, 0, push_enum(50, [0, 1, 49, 50, 60])), 40102, 40100, A, Bh))

    # C3: equal byte sums
    keys = keys_same_sum(6)
    frames.append(dgram(giop(0, 0, 1, reply_forward(1, b'IDL:CosNaming/NamingContext:1.0\0', keys)),
                        40103, 40100, Bh, A))
    frames.append(dgram(giop(0, 0, 0, request_10(2, keys[0], b'destroy\0')), 40100, 40103, A, Bh))
    frames.append(dgram(giop(0, 0, 0, request_10(3, keys[5], b'destroy\0')), 40100, 40103, A, Bh))

    # C4: ZIOP fragments, each inflating to 1000 bytes
    plain = struct.pack('>I', 7) + bytes(996)
    z = zlib.compress(plain, 9)
    for i in range(6):
        frames.append(dgram(giop(2, 0x08 | 0x02, 0 if i == 0 else 7, z, size=len(z)),
                            40104, 40100, A, Bh))

    cg.write_pcap(os.path.join(outdir, 'giop-robust.pcap'), frames)


if __name__ == '__main__':
    main()
