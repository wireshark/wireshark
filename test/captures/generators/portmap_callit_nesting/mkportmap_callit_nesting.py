#!/usr/bin/env python3
# Generates test/captures/portmap_callit_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# One TCP segment to port 111 (ONC RPC record marking) with five Portmap
# CALLIT calls: four with a truncated argument (the indirect call throws) and
# a fifth, well formed one. The fifth must be decoded, not refused as nested.
# usage: mkportmap_callit_nesting.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, tcp, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def rpc_call(xid, proc, args):
    hdr = struct.pack('>IIIIII', xid, 0, 2, 100000, 2, proc)
    hdr += struct.pack('>IIII', 0, 0, 0, 0)          # AUTH_NULL credentials and verifier
    return hdr + args


def record(msg):
    return struct.pack('>I', 0x80000000 | len(msg)) + msg


bad = struct.pack('>IIII', 123456, 1, 1, 1000)                  # opaque length too large
good = struct.pack('>IIII', 123456, 1, 1, 4) + b'ABCD'
data = b''.join(record(rpc_call(0x100 + i, 5, bad)) for i in range(4))
data += record(rpc_call(0x200, 5, good))
frame = eth(ipv4(tcp(data, 40000, 111, 1000, 1), 6), 0x0800)
path = os.path.join(out, 'portmap_callit_nesting.pcap')
write_pcap(path, [frame])
with open(path, 'rb') as f:
    d = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(d, 9, mtime=0))
os.remove(path)
