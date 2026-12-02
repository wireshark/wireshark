#!/usr/bin/env python3
# Generates test/captures/rua_depth_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RUA over SCTP (PPID 19, port 29169). One SCTP packet with 260 DATA chunks,
# each a Connect whose Context-ID IE (24 bits) is cut to one octet, so the
# dissection throws; SCTP goes on with the next chunk. The dissection depth
# used to leak 2 levels per chunk, which reached the depth assertion at
# chunk 251. The last chunk is a valid Connect (Context-ID 1): it must be
# dissected after all the exceptions.
# usage: mkrua_depth_leak.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, sctp, sctp_data, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def per_len(n):
    return bytes([n]) if n < 128 else bytes([0x80 | (n >> 8), n & 0xff])


def connect(context_id):
    ie = struct.pack('!H', 3) + b'\x40' + per_len(len(context_id)) + context_id
    msg = b'\x00' + b'\x00\x01' + ie
    return b'\x00\x01\x40' + per_len(len(msg)) + msg


chunks = b''
for i in range(260):
    chunks += sctp_data(connect(b'\xff'), i + 1, 19, ssn=i)
chunks += sctp_data(connect(b'\x00\x00\x01'), 261, 19, ssn=260)
frame = eth(ipv4(sctp(chunks, 29169, 29169, 0x01020304), 132), 0x0800)

path = os.path.join(out, 'rua_depth_leak.pcap')
write_pcap(path, [frame])
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
