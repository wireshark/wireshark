#!/usr/bin/env python3
# Generates test/captures/spnego_depth.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SPNEGO: the nesting counter is restored after a token that throws.

Usage: mkspnego_depth.py <outdir>   (writes spnego-depth.pcap)

Frame 1 is one TCP segment to LDAP (port 389) with nine BindRequests using
the GSS-SPNEGO mechanism.  The first eight carry a one byte Kerberos
mechToken (the Kerberos dissector throws, TCP continues with the next PDU),
the ninth has only the mechTypes list.  Before the nesting counter was
restored the ninth was reported as "SPNEGO nested too deeply".  Frame 2 is
the control: the same good BindRequest alone.  Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82]) + struct.pack('>H', n)
    return bytes([tag]) + ln + body


KRB5_OID = tlv(0x06, bytes.fromhex('2a864886f712010202'))


def spnego(mechtoken):
    inner = tlv(0xa0, tlv(0x30, KRB5_OID))
    if mechtoken is not None:
        inner += tlv(0xa2, tlv(0x04, mechtoken))
    return tlv(0xa0, tlv(0x30, inner))


def bind(msgid, cred):
    sasl = tlv(0x04, b'GSS-SPNEGO') + tlv(0x04, cred)
    br = tlv(0x02, b'\x03') + tlv(0x04, b'') + tlv(0xa3, sasl)
    return tlv(0x30, tlv(0x02, bytes([msgid])) + tlv(0x60, br))


def build(out):
    bad = b''.join(bind(i + 1, spnego(b'\x00')) for i in range(8))
    good = bind(9, spnego(None))
    f1 = cg.TcpFlow(40000, 389)
    f2 = cg.TcpFlow(40001, 389)
    frames = [f1.send(bad + good), f2.send(bind(1, spnego(None)))]
    cg.write_pcap(os.path.join(out, 'spnego-depth.pcap'), frames)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
