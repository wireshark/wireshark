#!/usr/bin/env python3
# Generates test/captures/cotp_reassembly.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the COTP reassembly state capture.

Usage: mkcotp_reassembly.py <outdir>

Writes cotp_reassembly.pcap, TPKT over TCP port 102. Stream 1 (frame 1):
one segment with two complete class 2 TSDUs that use the same dst-ref,
each as a DT without EOT and a DT with EOT. Stream 2 (frames 2-5): a CR,
a class 0 DT sent before the CC that sets the reference, the CC and
another DT, to show that the dst-ref of a DT is the same in every pass.
Synthetic: nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def tpkt(cotp):
    return struct.pack('>BBH', 3, 0, 4 + len(cotp)) + cotp


def dt2(ref, eot, data):
    return tpkt(bytes([4, 0xF0]) + struct.pack('>H', ref) + bytes([0x80 if eot else 0x00]) + data)


outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
f1 = capgen.TcpFlow(40000, 102)
f2 = capgen.TcpFlow(40001, 102)
cr = tpkt(bytes([6, 0xE0]) + struct.pack('>HHB', 0x0000, 0x1111, 0x00))
cc = tpkt(bytes([6, 0xD0]) + struct.pack('>HHB', 0x1111, 0x2222, 0x00))
dt0 = tpkt(bytes([2, 0xF0, 0x80]) + b'\xee' * 8)
seg = (dt2(0x1234, False, b'A' * 8) + dt2(0x1234, True, b'B' * 8)
       + dt2(0x1234, False, b'C' * 8) + dt2(0x1234, True, b'D' * 8))
frames = [f1.send(seg), f2.send(cr), f2.send(dt0), f2.recv(cc), f2.send(dt0)]
capgen.write_pcap(os.path.join(outdir, 'cotp_reassembly.pcap'), frames)
