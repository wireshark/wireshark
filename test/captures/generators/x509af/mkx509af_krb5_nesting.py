#!/usr/bin/env python3
# Generates test/captures/x509af_krb5_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate x509af_krb5_nesting.pcap: Kerberos AS-REQs inside AS-REQs with certificates.

Usage: mkx509af_krb5_nesting.py <outdir>

Kerberos port 88 over TCP, one record each. An AS-REQ carries a padata
PA-FOR-X509-USER (130) that holds a certificate with a SubjectPublicKeyInfo
(placeholder key bytes, algorithm 1.2.3), and a PA-TGS-REQ (1) that holds the
next AS-REQ. The dissection of the certificate used to reset the nesting
counter of Kerberos (limit 16), so the chain recursed once per level with no
other bound. Frame 4 nests 40 levels, frame 8 holds the same chain with
certificates that stop before the SubjectPublicKeyInfo (the control: the
limit of 16 always held), frame 12 is a single AS-REQ with a certificate.
No key or ticket is involved.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

LEVELS = 40


def tlv(tag, val):
    n = len(val)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + val


def seq(*items):
    return tlv(0x30, b''.join(items))


def ctx(n, val):
    return tlv(0xa0 | n, val)


def integer(v):
    return tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))


def octets(b):
    return tlv(0x04, b)


def bitstring(b):
    return tlv(0x03, b'\x00' + b)


def oid(arcs):
    p = [int(x) for x in arcs.split('.')]
    return tlv(0x06, bytes([p[0] * 40 + p[1]] + p[2:]))


ALG = seq(oid('1.2.3'))
CERT_SPKI = seq(seq(integer(1), ALG, seq(), seq(), seq(), seq(ALG, bitstring(b''))))
CERT_PLAIN = seq(seq(integer(1), ALG, seq(), seq(), seq()))


def as_req(cert, inner):
    pa_cert = seq(ctx(1, integer(130)), ctx(2, octets(cert)))
    pas = [pa_cert]
    if inner is not None:
        pas.append(seq(ctx(1, integer(1)), ctx(2, octets(inner))))      # PA-TGS-REQ
    return tlv(0x6a, seq(ctx(1, integer(5)), ctx(2, integer(10)), ctx(3, seq(*pas))))


def chain(cert, levels):
    msg = None
    for _ in range(levels):
        msg = as_req(cert, msg)
    return msg


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for port, msg in ((40000, chain(CERT_SPKI, LEVELS)), (40001, chain(CERT_PLAIN, LEVELS)),
                      (40002, chain(CERT_SPKI, 1))):
        flow = capgen.TcpFlow(port, 88, isn_c=1000 + port, isn_s=5000)
        frames += flow.handshake()
        frames.append(flow.send(struct.pack('!I', len(msg)) + msg))
    capgen.write_pcap(os.path.join(out, 'x509af_krb5_nesting.pcap'), frames)


if __name__ == '__main__':
    main()
