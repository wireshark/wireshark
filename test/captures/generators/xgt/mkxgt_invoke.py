#!/usr/bin/env python3
# Generates test/captures/xgt_invoke_ids.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XGT invoke ID capture: mkxgt_invoke.py <outdir>.

XGT FEnet over UDP port 2005, read requests and responses of a continuous block
(one word). The two requests in flight have the same length but different
invoke IDs and variables (%DB100 and %MB200), the responses come in the
other order; then an invoke ID is used again for another variable.
Writes xgt_invoke_ids.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap

C, S = '192.0.2.10', '192.0.2.20'


def xgt(source, invoke, instr):
    hdr = b'LSIS-XGT' + struct.pack('<HHBBHHBB', 0, 0, 0xA4, source, invoke, len(instr), 0, 0)
    return hdr + instr


def read_req(invoke, var):
    v = var.encode()
    return xgt(0x33, invoke, struct.pack('<HHHH', 0x54, 0x14, 0, 1) + struct.pack('<H', len(v)) + v
               + struct.pack('<H', 4))


def read_resp(invoke, value):
    return xgt(0x11, invoke, struct.pack('<HHHHH', 0x55, 0x14, 0, 0, 1) + struct.pack('<H', 2)
               + struct.pack('<H', value))


def req(payload):
    return eth(ipv4(udp(payload, 40000, 2005), 17, src=C, dst=S), 0x0800)


def resp(payload):
    return eth(ipv4(udp(payload, 2005, 40000), 17, src=S, dst=C), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        req(read_req(1, '%DB100')),
        req(read_req(2, '%MB200')),
        resp(read_resp(2, 0x2222)),
        resp(read_resp(1, 0x1111)),
        req(read_req(1, '%DB300')),
        resp(read_resp(1, 0x3333)),
    ]
    write_pcap(os.path.join(outdir, 'xgt_invoke_ids.pcap'), frames)


if __name__ == '__main__':
    main()
