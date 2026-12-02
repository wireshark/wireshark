#!/usr/bin/env python3
# Generates test/captures/pvfs2_tag_reuse.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# PVFS2 over TCP port 3334: two exchanges of request, response and flow data
# with the same BMI tag. The flow data frames must be dissected the same way
# in one pass and in two passes. usage: mkpvfs2_tag_reuse.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
TAG = 7


def pdu(mode, server_op, body):
    rest = struct.pack('<III', 0, 0, server_op) + body
    return struct.pack('<IIQQ', 51903, mode, TAG, len(rest)) + rest


req = pdu(2, 3, bytes(64))             # TCP_MODE_UNEXP, PVFS_SERV_IO request
resp = pdu(4, 3, bytes(16))            # TCP_MODE_EAGER response
flow = pdu(4, 0x55555555, bytes(32))   # flow data with the same tag
f = TcpFlow(sport=33337, dport=3334, isn_c=1000, isn_s=5000)
frames = []
for _ in range(2):
    frames.append(f.send(req))
    frames.append(f.recv(resp))
    frames.append(f.recv(flow))
path = os.path.join(out, 'pvfs2_tag_reuse.pcap')
write_pcap(path, frames)
with open(path, 'rb') as fh:
    data = fh.read()
with open(path + '.gz', 'wb') as fh:
    fh.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
