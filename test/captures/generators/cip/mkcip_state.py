#!/usr/bin/env python3
# Generates test/captures/cip_fwdopen_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the CIP dissector (packet-cip.c): a null
Forward Open request, its success response and a Forward Open error
response with the same sender context (the error response used to clear
the connection information of the success response, so the second pass
decoded it differently), followed by a Find Next Object Instance exchange
whose response lists UINT (two byte) instances.

Every packet is built from scratch with struct; nothing is captured.

Usage: mkcip_state.py <output directory>

Writes cip-fwdopen-state.pcap.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

CLI = dict(mac=capgen.mac('02:00:00:00:00:01'), ip=capgen.ip4('192.0.2.1'), port=50123)
SRV = dict(mac=capgen.mac('02:00:00:00:00:02'), ip=capgen.ip4('192.0.2.2'), port=44818)
seq = {id(CLI): 1000, id(SRV): 5000}


def tcp_frame(src, dst, payload):
    seg = capgen.tcp(payload, src['port'], dst['port'], seq[id(src)], seq[id(dst)],
                     src=src['ip'], dst=dst['ip'])
    seq[id(src)] += len(payload)
    return capgen.eth(capgen.ipv4(seg, 6, src['ip'], dst['ip']), 0x0800,
                      dst=dst['mac'], src=src['mac'])


def enip_rr(cip, ctx):
    cpf = struct.pack('<IHH', 0, 0, 2) + struct.pack('<HH', 0, 0) + \
        struct.pack('<HH', 0xB2, len(cip)) + cip
    return struct.pack('<HHII8sI', 0x6F, len(cpf), 0x11223344, 0, ctx, 0) + cpf


triad = struct.pack('<HHI', 0x1234, 0x0001, 0x0BADF00D)
fo_req = bytes([0x54, 0x02, 0x20, 0x06, 0x24, 0x01, 0x07, 0xF9]) + \
    struct.pack('<II', 0, 0x11) + triad + bytes([1, 0, 0, 0]) + \
    struct.pack('<IHIH', 10000, 0x0000, 10000, 0x0000) + bytes([0xA3, 3]) + \
    bytes([0x01, 0x00, 0x20, 0x02, 0x24, 0x01])
fo_ok = bytes([0xD4, 0, 0, 0]) + struct.pack('<II', 0x21, 0x11) + triad + \
    struct.pack('<II', 10000, 10000) + bytes([0, 0])
fo_err = bytes([0xD4, 0, 0x01, 0x01]) + struct.pack('<H', 0x0100) + triad + bytes([0, 0])

# Find Next Object Instance (0x11) on class 0x64: three UINT instances
fn_req = bytes([0x11, 0x02, 0x20, 0x64, 0x24, 0x00]) + bytes([3])
fn_rsp = bytes([0x91, 0, 0, 0]) + bytes([3]) + struct.pack('<HHH', 0x0101, 0x0202, 0x0303)


def main(outdir):
    frames = [
        tcp_frame(CLI, SRV, enip_rr(fo_req, b'ctx00001')),
        tcp_frame(SRV, CLI, enip_rr(fo_ok, b'ctx00001')),
        tcp_frame(SRV, CLI, enip_rr(fo_err, b'ctx00001')),
        tcp_frame(CLI, SRV, enip_rr(fn_req, b'ctx00002')),
        tcp_frame(SRV, CLI, enip_rr(fn_rsp, b'ctx00002')),
    ]
    path = os.path.join(outdir, 'cip-fwdopen-state.pcap')
    capgen.write_pcap(path, frames)
    print(path, len(frames), 'frames')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
