#!/usr/bin/env python3
# Generates test/captures/ldss_proxy.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""LDSS reached through a PROXY protocol header, a 32 byte digest and a
compression value that does not fit in 8 bits. Every packet is built here;
nothing comes from a real network.

Frames 1-5: a broadcast offer from 192.0.2.1 naming TCP port 40000, an
outer TCP connection 192.0.2.2:50001 -> 192.0.2.1:50002 and a PROXY v1
header that names the proxied connection to port 40000, followed by an LDSS
pull request. The PROXY dissector hands the proxied ports to the TCP
dissector, which finds the LDSS conversation, but the outer ports have no
LDSS data (this used to be a dissector assertion).
Frames 6-10: a broadcast offer from 192.0.2.4 (port 40001) and a pull
request with a "sha256:" digest of 32 bytes and "Compression: 300".
Frames 11-15: a search from 192.0.2.5 (port 41000) for a 10 byte file and
the 10 byte file the client pushes.

Usage: mkldss_proxy.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

M1 = capgen.mac('02:00:00:00:00:01')
M3 = capgen.mac('02:00:00:00:00:03')
M4 = capgen.mac('02:00:00:00:00:04')
M5 = capgen.mac('02:00:00:00:00:05')
CLI = '192.0.2.2'


def bcast(msgid, mtype, size, offset, port, src, smac):
    b = struct.pack('!HBBI', msgid, mtype, 0, 0x11223344) + bytes(range(32))
    b += struct.pack('!QQI', size, offset, 0) + b'\0' * 4 + struct.pack('!HHHH', port, 0, 0, 0)
    return capgen.eth(capgen.ipv4(capgen.udp(b, 6087, 6087, src=src, dst='192.0.2.255'),
                                  17, src=src, dst='192.0.2.255'),
                      0x0800, dst=b'\xff' * 6, src=smac)


def flow(sport, dport, server, smac):
    return capgen.TcpFlow(sport, dport, src=CLI, dst=server, smac=capgen.MAC_B, dmac=smac)


frames = []
# 1. PROXY header with proxied ports
frames.append(bcast(1, 1, 100, 100, 40000, '192.0.2.1', M1))
f = flow(50001, 50002, '192.0.2.1', M1)
frames += f.handshake()
frames.append(f.send(b'PROXY TCP4 192.0.2.2 192.0.2.1 5555 40000\r\nmd5:00112233\r\nSize: 100\r\n'))
# 2. 32 byte digest, compression 300
frames.append(bcast(1, 3, 100, 100, 40001, '192.0.2.4', M4))
f = flow(33333, 40001, '192.0.2.4', M4)
frames += f.handshake()
digest = bytes(range(0x10, 0x30)).hex().encode()
frames.append(f.send(b'sha256:' + digest + b'\nSize: 100\nStart: 0\nCompression: 300\n'))
# 3. a push of 10 bytes, less than the 32 byte digest
frames.append(bcast(0, 3, 10, 0, 41000, '192.0.2.5', M5))
f = flow(34444, 41000, '192.0.2.5', M5)
frames += f.handshake()
frames.append(f.send(b'0123456789'))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
capgen.write_pcap(os.path.join(out, 'ldss_proxy.pcap'), frames)
