#!/usr/bin/env python3
# Generates test/captures/diameter_x509_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""One Diameter message (TCP port 3868) with five EAP-Message AVPs. Each
carries EAP-TLS with a TLS Certificate record that holds one X.509
certificate. Every packet is built here; nothing comes from a real network,
keys and signatures are placeholder bytes.

AVP 2: extension 2.5.4.14 (searchGuide) whose Criteria is a "not" chain deep
       enough to reach the nesting guard of x509sat (x509sat.nested_too_deep).
AVP 3: extension 2.5.18.6 (subtreeSpecification) whose Refinement is a "not"
       chain deep enough to reach the guard of x509if.
AVP 4: like AVP 2 (the guard must not leave the dissection depth raised).
AVP 5: a shallow Criteria chain, decodes normally.
AVP 6: a subject name with an entryUUID (GUID) of 4 octets and one of 16.
Each certificate has its own serial number (1..5 in AVP order after the
Session-Id), which shows that the AVPs after the guard decode.

The nesting is meant for gui.max_tree_depth set to 100 (the guards stop at
dissection depth + 16 >= gui.max_tree_depth).

Usage: mkdiameter_x509_nesting.py <outdir>  (writes diameter-x509-nesting.pcap)
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

DEEP = 90
SHALLOW = 3


def tlv(tag, val):
    n = len(val)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + val


def oid(dotted):
    p = [int(x) for x in dotted.split('.')]
    out = bytes([p[0] * 40 + p[1]])
    for v in p[2:]:
        enc = [v & 0x7f]
        v >>= 7
        while v:
            enc.insert(0, 0x80 | (v & 0x7f))
            v >>= 7
        out += bytes(enc)
    return tlv(0x06, out)


def seq(*a):
    return tlv(0x30, b''.join(a))


def rdn(type_oid, value_tlv):
    return tlv(0x31, seq(oid(type_oid), value_tlv))


def criteria_value(nest):
    # Guide ::= SET { criteria [1] Criteria }, Criteria "not" is [3]
    inner = tlv(0xa0, tlv(0xa0, oid('2.5.4.3')))
    for _ in range(nest):
        inner = tlv(0xa3, inner)
    return tlv(0x31, tlv(0xa1, inner))


def refinement_value(nest):
    # SubtreeSpecification ::= SEQUENCE { specificationFilter [4] Refinement }
    inner = tlv(0xa0, oid('2.5.6.0'))
    for _ in range(nest):
        inner = tlv(0xa3, inner)
    return seq(tlv(0xa4, inner))


def certificate(serial, ext=None, subject_rdns=None):
    alg = seq(oid('1.2.840.113549.1.1.11'), b'\x05\x00')
    cn = rdn('2.5.4.3', tlv(0x0c, b'test.example'))
    issuer = seq(cn)
    subject = seq(*(subject_rdns or [cn]))
    validity = seq(tlv(0x17, b'230101000000Z'), tlv(0x17, b'330101000000Z'))
    rsa_key = seq(tlv(0x02, b'\x00\xc1\x11'), tlv(0x02, b'\x01\x00\x01'))
    spki = seq(seq(oid('1.2.840.113549.1.1.1'), b'\x05\x00'), tlv(0x03, b'\x00' + rsa_key))
    parts = [tlv(0xa0, b'\x02\x01\x02'), tlv(0x02, bytes([serial])), alg, issuer, validity, subject, spki]
    if ext:
        parts.append(tlv(0xa3, seq(seq(oid(ext[0]), tlv(0x04, ext[1])))))
    return seq(seq(*parts), alg, tlv(0x03, b'\x00' + b'\x22' * 16))


def eap_tls(ident, cert):
    certs = struct.pack('>I', len(cert))[1:] + cert
    body = struct.pack('>I', len(certs))[1:] + certs
    hs = b'\x0b' + struct.pack('>I', len(body))[1:] + body
    rec = b'\x16\x03\x03' + struct.pack('>H', len(hs)) + hs
    data = b'\x0d\x00' + rec                       # EAP-TLS, flags 0 (not fragmented)
    return struct.pack('>BBH', 1, ident, 4 + len(data)) + data


def avp(code, data):
    a = struct.pack('>I', code) + bytes([0x40]) + struct.pack('>I', 8 + len(data))[1:] + data
    return a + b'\x00' * (-len(a) % 4)


def diameter():
    guid_name = [rdn('1.3.6.1.1.16.4', tlv(0x04, b'\x01\x02\x03\x04')),
                 rdn('1.3.6.1.1.16.4', tlv(0x04, bytes(range(0x30, 0x40)))),
                 rdn('2.5.4.3', tlv(0x0c, b'after.guid'))]
    certs = [
        certificate(1, ('2.5.4.14', criteria_value(DEEP))),
        certificate(2, ('2.5.18.6', refinement_value(DEEP))),
        certificate(3, ('2.5.4.14', criteria_value(DEEP))),
        certificate(4, ('2.5.4.14', criteria_value(SHALLOW))),
        certificate(5, subject_rdns=guid_name),
    ]
    avps = avp(263, b'x509.example;1;1')            # Session-Id
    for i, c in enumerate(certs):
        avps += avp(79, eap_tls(10 + i, c))         # EAP-Message
    return (bytes([1]) + struct.pack('>I', 20 + len(avps))[1:] + bytes([0x80]) +
            struct.pack('>I', 268)[1:] + struct.pack('>III', 5, 1, 1) + avps)


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = TcpFlow(40000, 3868)
    write_pcap(os.path.join(outdir, 'diameter-x509-nesting.pcap'), [flow.send(diameter())])
