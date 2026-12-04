#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for do_irp_cred.pcap (committed as test/captures/do_irp_cred.pcap.gz).

Usage: mkdo_irp_cred.py <outdir>

One TCP connection (192.0.2.1 to 192.0.2.2, port 2641; the three handshake
segments are frames 1 to 3):
  4  one segment with two DO-IRP resolution requests (request IDs 1 and 2).
     The credential of the first has 6 octets after its fields inside its
     stated length; the second message starts after the credential length
     and must be decoded from there.
  5  a request with the EC flag: an encrypted message, shown as data and
     marked "(encrypted)" instead of being parsed as a header
Placeholder octets only; no real credentials.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkdo_irp as m


def cred_with_trailer(trailer):
    body = bytes(8) + m.u32(3) + m.s('HS_MAC') + m.u32(0) + trailer
    return m.u32(len(body)) + body


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    f = []
    c = m.Tcp(40021, f)
    first = m.pdu(1, m.message(1, 0, m.s('10.1000/1') + m.u32(0) + m.u32(0),
                               cred=cred_with_trailer(b'\xa5' * 6)))
    second = m.pdu(2, m.message(1, 0, m.s('10.1000/2') + m.u32(0) + m.u32(0)))
    c.send(True, first + second)
    c.send(True, m.pdu(3, b'\xe0' * 40, flags=m.EC))
    m.pcap(os.path.join(outdir, 'do_irp_cred.pcap'), f)


if __name__ == '__main__':
    main()
