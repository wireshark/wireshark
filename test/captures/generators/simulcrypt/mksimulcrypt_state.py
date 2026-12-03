#!/usr/bin/env python3
# Generates test/captures/simulcrypt_state.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SIMULCRYPT state that depends on the pass.

Frames 1 and 2 are Exported PDU frames naming "simulcrypt" (EIS interface
messages). Frame 1 has a valid ECM_group{ECM_id=1}. Frame 2 holds four
PDUs whose nested parameter overruns (each throws), then the same valid
PDU: it is decoded at nesting level 1 and not reported as nested too
deeply, since the nesting counter is restored after each exception.

Frames 3 and 4 are UDP (the test uses Decode As udp.port 2000 to
simulcrypt). Frame 3 is an ECM_datagram from the ECMG (source port 2000)
before the channel_setup; frame 4 is the SCS channel_setup to port 2000
with the MIKEY CA_system_ID as SUPER_CAS_ID. The datagram of frame 3 must
not be handed to MIKEY on the second pass either. Frame 5 is another
ECM_datagram after the setup: it is handed to MIKEY in both passes.

usage: mksimulcrypt_state.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def pdu(body):
    return struct.pack('!BHH', 3, 0x0401, len(body)) + body       # EIS interface message


def msg(mtype, params):
    body = b''.join(struct.pack('!HH', t, len(v)) + v for t, v in params)
    return struct.pack('!BHH', 3, mtype, len(body)) + body


bad = pdu(struct.pack('!HH', 0x0005, 4) + struct.pack('!HH', 0x0009, 0xffff))     # nested param overruns
good = pdu(struct.pack('!HH', 0x0005, 6) + struct.pack('!HHH', 0x0009, 2, 1))     # ECM_group{ECM_id=1}
# a MIKEY common header: version 1, pre-shared init, no next payload, PRF 0,
# CSB ID, no crypto sessions, SRTP ID map
mikey = bytes([1, 0, 0, 0, 0x12, 0x34, 0x56, 0x78, 0, 0])
ecm_datagram = msg(0x0202, [(0x0015, mikey)])
channel_setup = msg(0x0001, [(0x0001, struct.pack('!HH', 0x9999, 0))])            # SUPER_CAS_ID = MIKEY

out = sys.argv[1] if len(sys.argv) > 1 else '.'
w = capgen.Pcapng()
epdu = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
eth = w.interface(capgen.LINKTYPE_ETHERNET)
t = capgen.TS_BASE
for i, p in enumerate((good, bad * 4 + good)):
    w.packet(epdu, capgen.exported_pdu(p, proto='simulcrypt'), ts=(t + i, 0))
w.packet(eth, capgen.eth(capgen.ipv4(capgen.udp(ecm_datagram, 2000, 3000), 17,
                                     src='192.0.2.2', dst='192.0.2.1'), 0x0800,
                         dst=capgen.MAC_A, src=capgen.MAC_B), ts=(t + 2, 0))
w.packet(eth, capgen.eth(capgen.ipv4(capgen.udp(channel_setup, 3000, 2000), 17,
                                     src='192.0.2.1', dst='192.0.2.2'), 0x0800), ts=(t + 3, 0))
w.packet(eth, capgen.eth(capgen.ipv4(capgen.udp(ecm_datagram, 2000, 3000), 17,
                                     src='192.0.2.2', dst='192.0.2.1'), 0x0800,
                         dst=capgen.MAC_A, src=capgen.MAC_B), ts=(t + 4, 0))
w.write(os.path.join(out, 'simulcrypt_state.pcapng'))
