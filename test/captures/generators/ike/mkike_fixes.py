#!/usr/bin/env python3
# Generates test/captures/ike_cisco_frag_nested.pcap.gz, ike_v1_null_iv.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reproducers of two IKE fixes (packet-ike.c), scaled down.

Usage: mkike_fixes.py <outdir>
Writes <outdir>/ike-cisco-frag-nested.pcap: Cisco fragments (payload 132)
that each hold a single, last fragment whose data is again an ISAKMP message
with a Cisco fragment, nested five deep in one frame (all levels use the
fixed reassembly id 12345); the frame is there twice.
Writes <outdir>/ike-v1-null-iv.pcap: an IKEv1 main mode exchange followed by
two encrypted messages; the first (message ID 0, shorter than the cipher
block) used to leave a NULL phase 1 IV for the second. The messages are
dissected with an ikev1_decryption_table entry for the initiator cookie
0102030405060708 and a placeholder key of 16 zero bytes (no key material,
no ciphertext).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap, IP4_A, IP4_B

ICOOKIE = bytes.fromhex('0102030405060708')
RCOOKIE = bytes.fromhex('1112131415161718')


def frame(payload, ident, src=IP4_A, dst=IP4_B):
    return eth(ipv4(udp(payload, 500, 500, src, dst), 17, src, dst, ident=ident), 0x0800)


def gen(nxt, body):
    return struct.pack('>BBH', nxt, 0, 4 + len(body)) + body


def isakmp(ic, rc, nxt, flags, msgid, body):
    return ic + rc + struct.pack('>BBBBII', nxt, 0x10, 2, flags, msgid, 28 + len(body)) + body


def nested_frags(depth):
    def cisco_frag(seq, last, data):
        body = struct.pack('>HBB', 1, seq, last) + data
        return struct.pack('>BBH', 0, 0, 4 + len(body)) + body
    inner = isakmp(ICOOKIE, b'\0' * 8, 0, 0, 0, b'')
    for _ in range(depth):
        inner = isakmp(ICOOKIE, b'\0' * 8, 132, 0, 0, cisco_frag(1, 1, inner))
    return inner


def v1_null_iv():
    attrs = struct.pack('>HHHHHH', 0x8001, 7, 0x8002, 2, 0x800e, 128)   # AES-CBC, SHA1, 128 bit
    transform = gen(0, struct.pack('>BBH', 1, 1, 0) + attrs)
    proposal = gen(0, struct.pack('>BBBB', 1, 1, 0, 1) + transform)
    sa = gen(4, struct.pack('>II', 1, 1) + proposal)
    return [
        frame(isakmp(ICOOKIE, b'\0' * 8, 1, 0, 0, sa + gen(0, b'\x11' * 16)), 1),
        frame(isakmp(ICOOKIE, RCOOKIE, 4, 0, 0, gen(0, b'\x22' * 16)), 2, IP4_B, IP4_A),
        frame(isakmp(ICOOKIE, RCOOKIE, 8, 1, 0, b'\x33' * 4), 3),     # E flag, 4 bytes
        frame(isakmp(ICOOKIE, RCOOKIE, 8, 1, 1, b'\x44' * 16), 4),    # E flag, new message ID
    ]


def main(outdir):
    nested = frame(nested_frags(5), 1)
    write_pcap(os.path.join(outdir, 'ike-cisco-frag-nested.pcap'), [nested, nested])
    write_pcap(os.path.join(outdir, 'ike-v1-null-iv.pcap'), v1_null_iv())


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
