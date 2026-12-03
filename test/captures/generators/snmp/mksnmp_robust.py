#!/usr/bin/env python3
# Generates test/captures/snmp_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SNMP: traps and notifications in two passes, and an authenticated SNMPv3 message.

Usage: mksnmp_robust.py <outdir>   (writes snmp-robust.pcap)

Frames 1-5: five SNMPv1 traps from one source port to UDP 162 (each pass
must give the same result; the dissector must not create conversations that
make later lookups slower).
Frames 6-10: GetRequest/Response pairs with request IDs 1 and 7, then a
Report PDU with the request ID 7 (no "Response In" in any pass).
Frames 11-12: authNoPriv SNMPv3 GetRequests whose msgAuthenticationParameters
are the HMAC-MD5-96 and HMAC-SHA-96 of the whole message, keyed with the RFC
3414 A.3 test password "maplesyrup" localized to the engine ID
"synthetic-e1" (printable, so that the test can write it in a UAT entry; the key code is Python's hashlib and hmac; no
crypto is implemented here).  Users "md5user" and "shauser".
Everything is synthetic.
"""
import hashlib
import hmac
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from berlib import octets, udp, write_pcap
from mksnmp import (
    GET,
    REPORT,
    RESPONSE,
    SYSNAME,
    SYSUP,
    cnt32,
    msg,
    pdu,
    scoped,
    ticks,
    trap1,
    usm,
    v3,
    varbind,
    varbinds,
)

ENGINE = b'synthetic-e1'
PASSWORD = b'maplesyrup'


def localized_key(algo, password, engine):
    stream = (password * (1048576 // len(password) + 1))[:1048576]
    ku = hashlib.new(algo, stream).digest()
    return hashlib.new(algo, ku + engine + ku).digest()


def auth_message(algo, msgid, user, reqid):
    key = localized_key(algo, PASSWORD, ENGINE)
    body = scoped(ENGINE, b'', pdu(GET, reqid, 0, 0, varbinds(varbind(SYSNAME))))
    whole = v3(msgid, 0x05, 3, usm(ENGINE, 1, 100, user, b'\x00' * 12), body)
    mac = hmac.new(key, whole, algo).digest()[:12]
    out = v3(msgid, 0x05, 3, usm(ENGINE, 1, 100, user, mac), body)
    assert len(out) == len(whole)
    return out


def build(out):
    A, B = '192.0.2.1', '192.0.2.2'
    frames = []

    def req(p, sport, dport):
        frames.append(udp(sport, dport, p, src=A, dst=B))

    def rsp(p, sport, dport):
        frames.append(udp(sport, dport, p, rev=True, src=B, dst=A))

    for i in range(5):
        req(msg(0, 'public', trap1('1.3.6.1.4.1.99999.1', A, 6, 1 + i, 1000 + i,
                                   varbinds(varbind(SYSNAME, octets(f'trap{i}'))))), 40002, 162)
    for rid in (1, 7):
        req(msg(1, 'public', pdu(GET, rid, 0, 0, varbinds(varbind(SYSUP)))), 40005, 161)
        rsp(msg(1, 'public', pdu(RESPONSE, rid, 0, 0, varbinds(varbind(SYSUP, ticks(rid))))), 161, 40005)
    rsp(msg(1, 'public', pdu(REPORT, 7, 0, 0, varbinds(varbind('1.3.6.1.6.3.15.1.1.1.0', cnt32(1))))), 161, 40005)
    req(auth_message('md5', 11, b'md5user', 21), 40006, 161)
    req(auth_message('sha1', 12, b'shauser', 22), 40007, 161)
    write_pcap(os.path.join(out, 'snmp-robust.pcap'), frames)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
