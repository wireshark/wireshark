#!/usr/bin/env python3
# Generates test/captures/kerberos_walks.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Kerberos reproducers of three fixes that limit work done per capture.
Every packet is built here with struct; nothing comes from a real network
and the keys are placeholder bytes.

Frames 1-200:   100 AS-REQ and AS-REP pairs on one UDP flow to port 88; the
                request/response list of the conversation was searched from
                the head for every message ("Kerberos: Don't walk the
                conversation frame list from the head").
Frame 201:      an Authenticator whose AuthorizationData nests AD-CAMMAC
                elements 20 levels deep.
Frame 202:      a KRB-SAFE whose checksum nests GSS checksums holding an
                IAKERB-FINISHED message 20 levels deep ("Kerberos: Bound
                recursion through AD-CAMMAC and IAKERB-FINISHED").
Frames 203-204: AS-REQs with 3 PA-DATA that hold an encrypted part of
                etype 18, with a Kerberos key log (decryption secrets
                block) of 1100 keys of etype 18, of which only 1000 are
                kept ("Kerberos: Limit and index the keys from a
                decryption secrets block").

Usage: mkkerberos_walks.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import IP4_A, IP4_B, Pcapng, eth, ipv4, udp

SECRETS_KRB5KEYLOG = 0x4b524235
PAIRS = 100
LEVELS = 20
KEYS = 1100
PADATA = 3


def blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + blen(len(body)) + body


def integer(v):
    return tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big'))


def ctx(n, body):
    return tlv(0xa0 | n, body)


def seq(body):
    return tlv(0x30, body)


def octets(b):
    return tlv(0x04, b)


def app(n, body):
    return tlv(0x60 | n, body)


def gstr(s):
    return tlv(0x1b, s)


def frame(payload, sport, dport, src=IP4_A, dst=IP4_B):
    return eth(ipv4(udp(payload, sport, dport), 17, src=src, dst=dst), 0x0800)


def message(msg_type):
    # pvno 5, msg-type, nothing else (AS-REQ numbers the fields from 1)
    first = 1 if msg_type == 10 else 0
    return app(msg_type, seq(ctx(first, integer(5)) + ctx(first + 1, integer(msg_type))))


def cammac_authenticator():
    ad = seq(b'')
    for _ in range(LEVELS):
        cammac = seq(ctx(0, ad))
        ad = seq(seq(ctx(0, integer(96)) + ctx(1, octets(cammac))))
    return app(2, seq(ctx(0, integer(5)) + ctx(1, gstr(b'EXAMPLE.TEST'))
                      + ctx(2, seq(ctx(0, integer(1)) + ctx(1, seq(gstr(b'user')))))
                      + ctx(4, integer(0)) + ctx(5, tlv(0x18, b'20260101000000Z')) + ctx(8, ad)))


def iakerb_safe():
    def cksum(inner):
        return seq(ctx(0, integer(0x8003)) + ctx(1, octets(inner)))
    c = cksum(struct.pack('<II', 0, 0))
    for _ in range(LEVELS):
        fin = seq(ctx(1, c))
        c = cksum(struct.pack('<II', 0, 0) + struct.pack('!II', 1, len(fin)) + fin)
    return app(20, seq(ctx(0, integer(5)) + ctx(1, integer(20))
                       + ctx(2, seq(ctx(0, octets(b'x')))) + ctx(3, c)))


def key_trial_as_req():
    enc = seq(ctx(0, integer(18)) + ctx(2, octets(bytes(range(64)))))
    pa = seq(ctx(1, integer(2)) + ctx(2, octets(enc)))
    return app(10, seq(ctx(1, integer(5)) + ctx(2, integer(10)) + ctx(3, seq(pa * PADATA))))


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    iface = w.interface(1)
    w.secrets(SECRETS_KRB5KEYLOG,
              b''.join(b'18 %064x\n' % (0x1111 + i) for i in range(KEYS)))
    frames = []
    for i in range(PAIRS):
        frames.append(frame(message(10), 1088, 88))
        frames.append(frame(message(11), 88, 1088, src=IP4_B, dst=IP4_A))
    frames.append(frame(cammac_authenticator(), 1089, 88))
    frames.append(frame(iakerb_safe(), 1090, 88))
    frames.append(frame(key_trial_as_req(), 1091, 88))
    frames.append(frame(key_trial_as_req(), 1092, 88))
    for i, f in enumerate(frames):
        w.packet(iface, f, ts=(1700000000 + i, 0))
    w.write(os.path.join(out, 'kerberos-walks.pcapng'))
