#!/usr/bin/env python3
# Generates test/captures/pgm_option_length.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# PGM ODATA (IP protocol 113) with an OPT_LENGTH option, a JOIN option whose
# length (12) is larger than the fields of the dissector (8) and an
# OPT_FRAGMENT option behind it. The FRAGMENT option must be decoded from its
# own start. usage: mkpgm_option_length.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, write_pcap, inet_checksum

out = sys.argv[1] if len(sys.argv) > 1 else '.'
join = struct.pack('>BBBB', 0x03, 12, 0, 0) + struct.pack('>I', 0x01020304) + b'\xAA\xBB\xCC\xDD'
frag = struct.pack('>BBBB', 0x81, 16, 0, 0) + struct.pack('>III', 1, 2, 3)
opts = struct.pack('>BBH', 0x00, 4, 4 + len(join) + len(frag)) + join + frag
payload = b'hello'
# sport, dport, type ODATA, options present, checksum 0, GSI, TSDU length, sqn, trail
pgm = struct.pack('>HHBBH', 1000, 2000, 0x04, 0x01, 0) + b'\x02\x00\x00\x00\x00\x01' + \
    struct.pack('>H', len(payload)) + struct.pack('>II', 7, 1) + opts + payload
pgm = pgm[:6] + struct.pack('>H', inet_checksum(pgm)) + pgm[8:]
frame = eth(ipv4(pgm, 113, '192.0.2.1', '198.51.100.1'), 0x0800)
path = os.path.join(out, 'pgm_option_length.pcap')
write_pcap(path, [frame])
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
