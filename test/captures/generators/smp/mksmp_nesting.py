#!/usr/bin/env python3
# Generates test/captures/smp_nesting.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMP (SMP over TDS, MARS): nested SMP. Exported PDU frames for "smp_tds"
and a TCP segment to port 1433 (TDS). Frame 1 is a TDS prelogin packet in
one SMP DATA PDU (valid), frame 2 has four SMP headers one after the other
(each is the payload of the previous), frame 3 is the same over TDS.
SMP in the payload of SMP is not dissected: the expert info smp.nested is
shown on the remaining bytes, and the dissection stops without the
layer limit being reached.

usage: mksmp_nesting.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def smp(length, seq):
    # SMP header: id 0x53, flags 0x08 (DATA), SID 1, length, sequence, window
    return struct.pack('<BBHIII', 0x53, 0x08, 1, length, seq, 0x1000)


# TDS pre-login packet with a VERSION token and the terminator
prelogin = (struct.pack('>BBHHBB', 0x12, 1, 8 + 12, 0, 1, 0) +
            bytes.fromhex('00 0006 0006 ff') + bytes.fromhex('0f 00 07 d0 00 00'))
valid = smp(16 + len(prelogin), 0) + prelogin
levels = 4
total = 16 * levels + len(prelogin)
nested = b''.join(smp(total - 16 * i, i) for i in range(levels)) + prelogin

out = sys.argv[1] if len(sys.argv) > 1 else '.'
w = capgen.Pcapng()
epdu = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
eth = w.interface(capgen.LINKTYPE_ETHERNET)
w.packet(epdu, capgen.exported_pdu(valid, proto='smp_tds'), ts=(capgen.TS_BASE, 0))
w.packet(epdu, capgen.exported_pdu(nested, proto='smp_tds'), ts=(capgen.TS_BASE + 1, 0))
flow = capgen.TcpFlow(40000, 1433)
w.packet(eth, flow.send(nested), ts=(capgen.TS_BASE + 2, 0))
w.write(os.path.join(out, 'smp_nesting.pcapng'))
