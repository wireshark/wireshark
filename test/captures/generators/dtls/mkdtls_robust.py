#!/usr/bin/env python3
# Generates test/captures/dtls_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the bounds of packet-dtls.c and the Connection ID
lookup of packet-tls-utils.c.

There is no cryptography here. Every packet is built from scratch with
struct; nothing comes from a real network. DTLS is found by the "dtls_udp"
heuristic.

  frames 1-6    three DTLS 1.2 sessions (10.0.0.1 to 10.0.0.2, UDP ports
                41700+n to 50100+n); each has a ClientHello and a
                ServerHello with the connection_id extension. The client
                CIDs are 4, 4 and 6 octets long, the server CIDs 2, 2
                and 3.
  frames 7-9    one record of content type 25 (tls12_cid) per session,
                from a new client port (a conversation that has never
                seen a handshake), in the order session 2, 0, 1. The
                session is found by the CID alone.
  frames 10-12  one datagram of 450 one octet fragments of one
                ClientHello (message length 2^24-1, so it never
                completes), the fragment offsets zigzagging between the
                start and the end of the message: 1350 fragments in
                three datagrams, more than the 1000 that are
                reassembled.

Usage: mkdtls_robust.py <output directory>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

DTLS12 = 0xfefd
CLI = '10.0.0.1'
SRV = '10.0.0.2'
MSGLEN = 0xffffff
FRAGS_PER_DGRAM = 450


def filler(n, seed):
    return bytes((seed * 31 + i * 7) & 0xff for i in range(n))


def v8(b):
    return bytes([len(b)]) + b


def v16(b):
    return struct.pack('!H', len(b)) + b


def record(ctype, body, epoch=0, seq=0, cid=b''):
    return struct.pack('!BHH', ctype, DTLS12, epoch) + seq.to_bytes(6, 'big') + cid + v16(body)


def handshake(mtype, body, mseq):
    return (bytes([mtype]) + len(body).to_bytes(3, 'big') + struct.pack('!H', mseq) +
            (0).to_bytes(3, 'big') + len(body).to_bytes(3, 'big') + body)


def cid_ext(cid):
    return struct.pack('!HH', 54, 1 + len(cid)) + v8(cid)


def client_hello(cid, seed):
    ext = cid_ext(cid)
    return (struct.pack('!H', DTLS12) + filler(32, seed) + v8(b'') + v8(b'') +
            v16(struct.pack('!H', 0xc02b)) + v8(b'\x00') + v16(ext))


def server_hello(cid, seed):
    ext = cid_ext(cid)
    return (struct.pack('!H', DTLS12) + filler(32, seed + 100) + v8(b'') +
            struct.pack('!HB', 0xc02b, 0) + v16(ext))


def udp_frame(sport, dport, payload, src, dst, ident):
    u = capgen.udp(payload, sport, dport, src, dst)
    ip = capgen.ipv4(u, 17, src=src, dst=dst, ident=ident)
    return capgen.eth(ip, 0x0800)


def main(outdir):
    frames = []
    ident = 0

    def add(*args):
        nonlocal ident
        ident += 1
        frames.append(udp_frame(*args, ident))

    # (client CID, server CID) of the three sessions
    cids = [(b'\xc1\x01\x02\x03', b'\x51\x52'),
            (b'\xc2\x11\x12\x13', b'\x61\x62'),
            (b'\xc3\x21\x22\x23\x24\x25', b'\x71\x72\x73')]
    for n, (ccid, scid) in enumerate(cids):
        add(41700 + n, 50100 + n, record(22, handshake(1, client_hello(ccid, n), 0)), CLI, SRV)
        add(50100 + n, 41700 + n, record(22, handshake(2, server_hello(scid, n), 0)), SRV, CLI)

    # CID records on conversations without a handshake: client to server
    # records carry the server CID
    for k, n in enumerate((2, 0, 1)):
        body = filler(16, 40 + n)
        add(30000 + k, 50100 + n, record(25, body, epoch=1, seq=k, cid=cids[n][1]), CLI, SRV)

    # fragments zigzagging over the message
    j = 0
    for p in range(3):
        body = b''
        for _ in range(FRAGS_PER_DGRAM // 2):
            for off in (j, 5000 - j):
                body += (bytes([1]) + MSGLEN.to_bytes(3, 'big') + struct.pack('!H', 0) +
                         off.to_bytes(3, 'big') + (1).to_bytes(3, 'big') + b'\x41')
            j += 1
        add(50443, 4433, record(22, body, seq=p), '192.0.2.50', '192.0.2.60')

    capgen.write_pcap(os.path.join(outdir, 'dtls-robust.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
