#!/usr/bin/env python3
# Generates test/captures/dof_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the DOF robustness capture (pcapng, Exported PDU and Ethernet).

Usage: mkdof_robust.py <outdir>

Frames 1-3 (Exported PDU): dof.dnp.frame 1, tcp.port 3567 and 8567 without
addresses, so the DOF entry points get no data or no conversation.
Frames 4-5 (Ethernet): DOF tunnel over TCP port 8567 with an unknown DNP
version, so there is no session when the TEP Accept is dissected.
Frames 6-25 (Ethernet): DOF over UDP 3567, 20 packets from new DNP source
addresses announcing the same SID, so learned SIDs are retargeted.
Nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import (LINKTYPE_ETHERNET, LINKTYPE_WIRESHARK_UPPER_PDU, MAC_A, MAC_B,  # noqa: E402
                    Pcapng, TcpFlow, eth, exported_pdu, ipv4, udp)


def epdu_frames():
    return [
        exported_pdu(b'\x81\x01\x00\x10' + b'\0' * 16, table='dof.dnp.frame', table_value=1),
        exported_pdu(b'\x81\x01\x04' + b'\0' * 4, table='tcp.port', table_value=3567),
        exported_pdu(b'\x01\x00\x08\x03' + b'\0' * 4, table='tcp.port', table_value=8567),
    ]


def tunnel(dof):
    body = b'\x03\x00' + dof          # opcode 3 (DOF), one more octet
    return bytes([0x01]) + struct.pack('!H', len(body)) + body


def oid(c):
    return bytes([0x01, 0x01, c])     # class 1, 1 data octet


def tep_frames():
    app_tep = b'\x80\x80'
    # Command with explicit OPID (SID 'A', count 5) and TEP Request Key
    dpp_cmd = bytes([0x82, 0x60]) + oid(0x41) + b'\x05' + b'\x00'
    tep_req = (app_tep + b'\x11' + oid(0x44) + b'\x00' + b'\x00\x60\x01\x00' +
               b'\x00' + b'\x01\x00' + oid(0x49) + b'\xaa' + b'\x00')
    dof_a = b'\x05' + dpp_cmd + app_tep + tep_req[2:]
    # Response with the same OPID and TEP Accept
    dpp_rsp = bytes([0x82, 0x70]) + oid(0x41) + b'\x05'
    tep_acc = (b'\x01' + b'\x11' * 64 + b'\x22' * 32 + b'\x01' + b'\x00' +
               b'\x00' + b'\x01\x00' + oid(0x52) + b'\xbb' + b'\x00' +
               b'\x00' + b'\x00' + b'\x00' + b'\x00')
    dof_b = b'\x05' + dpp_rsp + app_tep + tep_acc
    flow = TcpFlow(40000, 8567, src='10.0.0.1', dst='10.0.0.2', isn_c=1000, isn_s=5000)
    return [flow.send(tunnel(dof_a)), flow.recv(tunnel(dof_b))]


def retarget_frames(n):
    frames = []
    for i in range(n):
        port = 0x4000 + i
        # DNPv1 with a 3-byte source address, then DPPv2 Cancel All for SID 'A'
        dnp = bytes([0x81, 0x04, 0xC0 | ((port >> 16) & 0x3F), (port >> 8) & 0xFF, port & 0xFF])
        dpp = bytes([0x02, 0x00, 0xFF, 0xFF, 0x04, 0x01, 0x01, 0x41])
        frames.append(eth(ipv4(udp(dnp + dpp, 40000, 3567), 17, '192.0.2.1', '192.0.2.2', ident=i + 1),
                          0x0800, dst=MAC_B, src=MAC_A))
    return frames


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    epdu = w.interface(LINKTYPE_WIRESHARK_UPPER_PDU)
    ether = w.interface(LINKTYPE_ETHERNET)
    i = 0
    for iface, frames in ((epdu, epdu_frames()), (ether, tep_frames()),
                          (ether, retarget_frames(20))):
        for fr in frames:
            w.packet(iface, fr, ts=(1700000000 + i, 0))
            i += 1
    w.write(os.path.join(out, 'dof_robust.pcapng'))
