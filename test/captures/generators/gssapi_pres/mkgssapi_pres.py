#!/usr/bin/env python3
# PRES context with the Kerberos GSS-API OID and a CFX wrap token
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ISO presentation (TCP 102, TPKT, COTP, SES, PRES): a CP-type whose
presentation context has the Kerberos GSS-API object identifier
1.2.840.113554.1.2.2 as abstract syntax and whose PDV carries a CFX wrap
token (token id 05 04). The PDV data reaches the GSS-API mechanism
dissector through the BER OID table; it used to get the session
structure of the SES dissector as its private data.

Usage: mkgssapi_pres.py [<output directory>]

Writes gssapi_pres_krb5.pcap.

Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap  # noqa: E402

KRB5 = '1.2.840.113554.1.2.2'
BER_TS = '2.1.1'


def blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + blen(len(content)) + content


def oid(dotted):
    parts = [int(x) for x in dotted.split('.')]
    out = bytes([parts[0] * 40 + parts[1]])
    for v in parts[2:]:
        enc = [v & 0x7f]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7f))
            v >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, out)


def integer(v):
    return tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))


def pres_cp(contexts, pdvs):
    """CP-type: normal mode, the presentation contexts, fully encoded data."""
    mode = tlv(0xa0, tlv(0x80, b'\x01'))
    ctxl = b''.join(tlv(0x30, integer(c) + oid(o) + tlv(0x30, oid(BER_TS)))
                    for c, o in contexts)
    data = tlv(0x61, b''.join(tlv(0x30, integer(c) + tlv(0xa0, d)) for c, d in pdvs))
    return tlv(0x31, mode + tlv(0xa2, tlv(0xa4, ctxl) + data))


def ses_len(n):
    return bytes([n]) if n < 255 else b'\xff' + struct.pack('!H', n)


def ses_connect(pres):
    params = bytes([193]) + ses_len(len(pres)) + pres
    return bytes([13]) + ses_len(len(params)) + params


def tpkt_cotp(data):
    d = b'\x02\xf0\x80' + data
    return struct.pack('!BBH', 3, 0, len(d) + 4) + d


def build():
    flow = TcpFlow(sport=40000, dport=102, src='10.0.0.1', dst='10.0.0.2')
    # CFX wrap token: id 05 04, flags 0, filler ff, EC 0, RRC 0, sequence, data
    token = b'\x05\x04\x00\xff' + b'\x00\x00' + b'\x00\x00' + b'\x00' * 8 + b'A' * 16
    frames = []
    frames.append(flow.send(tpkt_cotp(ses_connect(pres_cp([(1, KRB5)], [(1, token)])))))
    return frames


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'gssapi_pres_krb5.pcap'), build())
