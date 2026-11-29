#!/usr/bin/env python3
# Generates test/captures/h223_repro.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""H.223 reproducers of the robustness fixes.
Usage: mkh223_repro.py <outdir>   (writes h223-repro.pcapng)

One pcapng file with an Ethernet and an Exported PDU interface:
 * frames 1-4 (Ethernet): an IAX2 call with the H.223 data format, a
   MultiplexEntrySend whose MC 1 has two nested sublists of 1000 repeats
   around an until-closing element, and a MUX-PDU on MC 1 (the repeat
   count was applied after the payload was used up);
 * frame 5 (Exported PDU): dissector table iax2.dataformat value 2 without
   data (the bit-swapped circuit dissector asserted);
 * frames 6-8 (Exported PDU): an H.225 RAS message creates a UDP
   conversation, a bit-swapped H.223 PDU attaches its call info to it, and
   an H.245 MultiplexEntrySend on that conversation (H.245 used to take the
   call info for the H.223 VC info).
Reuses the encoders of mkh223.py.  Nothing comes from a real network."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg
import mkh223 as m


def tlv(tag, val):
    return struct.pack('>HH', tag, len(val)) + val


def addr_tags():
    return (tlv(20, bytes([192, 0, 2, 1])) + tlv(21, bytes([192, 0, 2, 2])) +
            tlv(24, struct.pack('>I', 3)) +                      # UDP
            tlv(25, struct.pack('>I', 5000)) + tlv(26, struct.pack('>I', 5002)))


def rec(name, pdu):
    return tlv(12, name) + addr_tags() + tlv(0, b'') + pdu


def main(out):
    w = cg.Pcapng()
    eth_if = w.interface(cg.LINKTYPE_ETHERNET)
    epdu_if = w.interface(cg.LINKTYPE_WIRESHARK_UPPER_PDU)
    n = [0]

    def add(iface, data):
        n[0] += 1
        w.packet(iface, data, ts=(cg.TS_BASE + n[0], 0))

    def udp(src, dst, payload):
        u = cg.udp(payload, 4569, 4569, src=src, dst=dst)
        add(eth_if, cg.eth(cg.ipv4(u, 17, src=src, dst=dst), 0x0800))

    ts = [100]

    def iax_a(*pdus):
        ts[0] += 20
        udp(m.A, m.B, m.iax_mini(1, ts[0], m.bitswap(b''.join(pdus))))

    udp(m.A, m.B, m.iax_full(1, 0, 0, 0, 0, 6, 1, m.DATAFMT_H223))
    udp(m.B, m.A, m.iax_full(2, 1, 0, 1, 5, 6, 7, m.DATAFMT_H223))
    mes = [(1, [('sub', [('sub', [('lc', 3, 0), ('lc', 3, 0)], 1000), ('lc', 3, 0)], 1000)])]
    iax_a(m.mux_pdu(0, m.vc0(m.h245_mes(1, mes)), end=True))
    iax_a(m.mux_pdu(1, b'payload', end=True))

    # iax2.dataformat 2 with no data
    add(epdu_if, tlv(14, b'iax2.dataformat') + tlv(32, struct.pack('>I', 2)) + tlv(0, b'')
        + bytes([0x87, 0xb2, 0x7e] + [0x00] * 8))

    # H.225 RAS URQ, H.223 PDU, H.245 MultiplexEntrySend (entry 15) on one UDP conversation
    add(epdu_if, rec(b'h225.ras', bytes([0x18, 0x00, 0x00, 0x00, 0x00])))
    add(epdu_if, rec(b'h223_bitswapped', bytes([0x7e, 0x7e] + [0x00] * 14)))
    add(epdu_if, rec(b'h245dg', bytes([0x06, 0x00, 0x00, 0x07, 0x00])))
    w.write(os.path.join(out, 'h223-repro.pcapng'))


if __name__ == '__main__':
    main(sys.argv[1])
