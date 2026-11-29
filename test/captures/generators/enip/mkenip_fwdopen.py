#!/usr/bin/env python3
# Generates test/captures/enip_fwdopen_connections.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the EtherNet/IP Forward Open handling
(packet-enip.c).

Usage: mkenip_fwdopen.py <output directory>

Writes enip_fwdopen_connections.pcapng with two interfaces:
  Ethernet: a class 1 Forward Open whose connection path starts with an
            electronic key, its reply and one class 1 I/O frame. Every
            I/O frame builds a tvb over the saved connection path for the
            tree; the tree must stay valid when it is printed as PDML or
            JSON.
  Exported PDU: a class 1 Forward Open and its reply handed to "enip.udp"
            with port tags but no address tags, so the conversation has
            no network addresses.

Every packet is built from scratch; nothing is captured from a real
network. Addresses are from the documentation ranges.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import Pcapng, exported_pdu, LINKTYPE_ETHERNET, LINKTYPE_WIRESHARK_UPPER_PDU, TS_BASE  # noqa: E402
from ciplib import Capture, ekey, fwd_open, fwd_open_rsp, cls, inst, cpt, u16, u32, enip_srrd  # noqa: E402


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    eth_if = w.interface(LINKTYPE_ETHERNET)
    pdu_if = w.interface(LINKTYPE_WIRESHARK_UPPER_PDU)

    c = Capture()
    path = ekey(4) + cls(4) + inst(1) + cpt(0x96) + cpt(0x64)
    c.pair(fwd_open(0x80000003, 0x00010003, 0x0103, path, ot_params=0x4814,
                    to_params=0x2814, ttt=0x01),
           fwd_open_rsp(0x80000003, 0x00010003, 0x0103), 'forward open class 1')
    c.io(True, 0x80000003, 1, u16(1) + u32(1) + bytes(range(16)), 'I/O O->T')
    n = 0
    for fr in c.frames:
        w.packet(eth_if, fr, ts=(TS_BASE + n, 0))
        n += 1

    # Exported PDU without address tags: only the port type and port tags.
    def epdu(sport, dport, pdu):
        extra = (struct.pack('>HHI', 24, 4, 3) + struct.pack('>HHI', 25, 4, sport) +
                 struct.pack('>HHI', 26, 4, dport))
        return exported_pdu(pdu, proto='enip.udp', extra=extra)

    path = cls(4) + inst(1) + cpt(0x65) + cpt(0x66)
    req = fwd_open(0x80000003, 0x00010003, 0x0103, path, ot_params=0x4814,
                   to_params=0x2814, ttt=0x01)
    rsp = fwd_open_rsp(0x80000003, 0x00010003, 0x0103)
    w.packet(pdu_if, epdu(50000, 44818, enip_srrd(req, 0x1111)), ts=(TS_BASE + n, 0))
    w.packet(pdu_if, epdu(44818, 50000, enip_srrd(rsp, 0x1111)), ts=(TS_BASE + n + 1, 0))
    w.write(os.path.join(out, 'enip_fwdopen_connections.pcapng'))


if __name__ == '__main__':
    main()
