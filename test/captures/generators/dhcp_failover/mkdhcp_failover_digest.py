#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for dhcp_failover_digest.pcap (committed as
test/captures/dhcp_failover_digest.pcap.gz).

Usage: mkdhcp_failover_digest.py <outdir>

One TCP connection (192.0.2.1 to 192.0.2.2, port 647) with five DHCPFO
messages that carry a message digest option (17):
  1  HMAC-MD5 (type 1) with the 16 byte digest
  2  type 1 with 8 bytes
  3  type 1 with 24 bytes
  4  Microsoft type 2 with 32 bytes
  5  type 2 with 3 bytes
Only the type 1 messages of the wrong length (2 and 3) get the expert info
"Message digest length does not match its type"; the length of the type 2
digest is not documented and not checked.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkdhcp_failover as m


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    c = m.Tcp(frames, '192.0.2.1', '192.0.2.2', 40011)
    for i, (dtype, n) in enumerate(((1, 16), (1, 8), (1, 24), (2, 32), (2, 3))):
        c.send(0, m.msg(3, m.opt(17, m.u8(dtype) + bytes(range(1, n + 1))), xid=0x3000 + i))
    m.write_pcap(os.path.join(outdir, 'dhcp_failover_digest.pcap'), frames)


if __name__ == '__main__':
    main()
