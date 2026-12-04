#!/usr/bin/env python3
# Generates test/captures/whois_query_noeol.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate whois_query_noeol.pcap: a WHOIS query that never ends in CRLF.

Usage: mkwhois_noeol.py <outdir>

Connection 1 (client port 40000) sends 45 segments of 100 octets without a
CRLF. Before the fix every segment asked TCP for one more segment, so the
reassembly was rebuilt for every segment and never ended; now the
dissector stops waiting at 4096 octets, so the segment that brings the
query to 4100 octets (frame 44) completes the reassembly and is
dissected. Connection 2 (client port 40001) is a normal query that ends in
CRLF with an answer closed by FIN.
All addresses are documentation addresses.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

NSEG = 45
SEGLEN = 100


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    bad = capgen.TcpFlow(40000, 43)
    frames += bad.handshake()
    for _ in range(NSEG):
        frames.append(bad.send(b'a' * SEGLEN))
    good = capgen.TcpFlow(40001, 43, isn_c=2000, isn_s=6000)
    frames += good.handshake()
    frames.append(good.send(b'example.net\r\n'))
    frames.append(good.recv(b'Domain Name: EXAMPLE.NET\r\nRegistrar: Example Registrar\r\n'))
    frames.append(good.recv(b'', capgen.TCP_FIN | capgen.TCP_ACK))
    capgen.write_pcap(os.path.join(out, 'whois_query_noeol.pcap'), frames)


if __name__ == '__main__':
    main()
