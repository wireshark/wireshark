#!/usr/bin/env python3
# Generates test/captures/dof_sessions.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the decryption state of the DOF dissector
(packet-dof.c): PDUs that share a frame and many secure sessions.

The CCM key is the made-up test key of mkdof.py (the session key table
of the test: 000102...1f); nothing comes from a real network. DOF runs
over UDP 192.0.2.50:40100 to 192.0.2.51:3567 (default).

  frames 1-2    TEP Request and Accept (SSID 5, session key 1), Ethernet
  frame 3       a secured PDU (TEP Reject, 4 octets) of SSID 5
  frame 4       802.11 A-MSDU with two secured PDUs: the first decrypts to
                4 octets, the second to 100 octets
  frame 5       802.11 A-MSDU with a plain PDU (Ping response) and a
                secured one
  frames 6-27   TEP Request, then 21 Accepts of it: the SSIDs 100 to 109,
                the real one with SSID 6, and 110 to 119 (secure sessions)
  frames 28-29  secured PDUs of SSID 6 and of SSID 110

Usage: mkdof_sessions.py <output directory>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen
import mkdof as m

LT_80211 = 105
CLI, SRV = ('192.0.2.50', 40100), ('192.0.2.51', 3567)


def c(p):
    return m.udp(m.dnp(p), CLI[0], CLI[1], SRV[0], SRV[1])


def s(p):
    return m.udp(m.dnp(p, src=2, dst=1), SRV[0], SRV[1], CLI[0], CLI[1])


def amsdu(eth_frames):
    """802.11 QoS data frame (no DS bits) with the A-MSDU bit, one
    subframe per Ethernet frame (LLC/SNAP and the IPv4 packet)."""
    hdr = (bytes([0x88, 0x00, 0, 0]) + bytes([2, 0, 0, 0, 0, 0x01]) + bytes([2, 0, 0, 0, 0, 0x02]) +
           bytes([2, 0, 0, 0, 0, 0x03]) + b'\x10\x00' + b'\x80\x00')
    body = b''
    for i, (_, eth) in enumerate(eth_frames):
        msdu = b'\xaa\xaa\x03\x00\x00\x00\x08\x00' + eth[14:]
        sub = eth[0:12] + struct.pack('!H', len(msdu)) + msdu
        if i + 1 < len(eth_frames):
            sub += b'\0' * ((4 - len(sub) % 4) % 4)
        body += sub
    return (1, hdr + body)


def exchange(ssid, key, opid, i_nonce, r_nonce, accepts_before=(), accepts_after=()):
    req, acc, _ = m.key_exchange(m.ALICE, i_nonce, m.BOB, r_nonce, ssid, key,
                                 bytes(range(0x20, 0x60)), m.sec13_ccm(), opid)
    f = [c(m.dpp(req, 0x20, opid=m.c4(opid), delay=0))]

    def fake(n):
        a = (m.TEP + b'\x01' + bytes(64) + bytes(32) + m.tep_s(n) +
             m.key_req(m.BOB, b'\x33\x44', m.c2(0)) + m.SEC63)
        return s(m.dpp(a, 0x40 | m.RSP, opid=m.c4(opid)))
    f += [fake(n) for n in accepts_before]
    f.append(s(m.dpp(acc, 0x40 | m.RSP, opid=m.c4(opid))))
    f += [fake(n) for n in accepts_after]
    return f


def reject(text):
    """A TEP Reject (4 octets) with a text that the decryption shows."""
    return m.TEP + b'\x00' + b'\x07' + text


def main(outdir):
    f = []
    small = m.TEP + b'\x00' + b'\x07'                       # TEP Reject, 4 octets
    big = m.TEP + b'\x00' + b'\x08' + b'\x41' * 96          # code 8, 100 octets
    f += exchange(5, m.SESSION_KEY, 1, b'\x11\x22\x33\x44', b'\x55\x66\x77\x88\x99\xaa')
    f.append(s(m.ccm_dpp(m.SESSION_KEY, 5, 1, 7, small, rsp=True, pn=7)))
    f.append(amsdu([s(m.ccm_dpp(m.SESSION_KEY, 5, 1, 8, small, rsp=True, pn=8)),
                    s(m.ccm_dpp(m.SESSION_KEY, 5, 1, 9, big, rsp=True, pn=9))]))
    f.append(amsdu([s(m.dpp(m.PING, m.RSP)),
                    s(m.ccm_dpp(m.SESSION_KEY, 5, 1, 10, small, rsp=True, pn=10))]))
    # 20 Accepts of one request, only the one in the middle has the key
    f += exchange(6, m.SESSION_KEY, 2, b'\x21\x22\x23\x24', b'\x25\x26\x27\x28',
                  accepts_before=range(100, 110), accepts_after=range(110, 120))
    f.append(s(m.ccm_dpp(m.SESSION_KEY, 6, 1, 1, small, rsp=True, pn=1)))
    f.append(s(m.ccm_dpp(m.SESSION_KEY, 110, 1, 2, small, rsp=True, pn=2)))
    w = capgen.Pcapng()
    w.interface(capgen.LINKTYPE_ETHERNET)
    w.interface(LT_80211)
    for i, (ifc, data) in enumerate(f):
        w.packet(ifc, data, ts=(capgen.TS_BASE, i * 10000))
    w.write(os.path.join(outdir, 'dof-sessions.pcapng'))
    print(f'uat:custom_dof_seckey_list:"{m.SESSION_KEY.hex()}"')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
