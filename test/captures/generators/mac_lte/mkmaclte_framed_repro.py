#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for maclte_framed_robustness.pcap (committed as
test/captures/maclte_framed_robustness.pcap.gz).

Usage: mkmaclte_framed_repro.py <outdir>

GSMTAP (UDP 4729, type LTE MAC framed) frames over Ethernet:
 1. a valid DL frame (C-RNTI 0x10, padding only)
 2. a frame with an unknown context tag (0x7f)
 3. the valid frame again
 4. an UL frame with C-RNTI 0x20 whose CCCH SDU is cut in the capture, so
    that copying the 6 bytes of the Msg3 CCCH throws
 5. a DL frame for RNTI 0x20 with a UE Contention Resolution Identity
Everything is synthetic; the addresses are documentation addresses.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def gsmtap_mac_framed(framed):
    # version 2, header length 4 words, type 0x0f (LTE MAC framed)
    return struct.pack('!BBBBHBBIBBBB', 2, 4, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, 0) + framed


def frame(framed, n):
    pkt = gsmtap_mac_framed(framed)
    u = capgen.udp(pkt, 40000, 4729, src='192.0.2.%d' % n, dst='192.0.2.100')
    return capgen.eth(capgen.ipv4(u, 17, src='192.0.2.%d' % n, dst='192.0.2.100'), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    rnti = 0x0020
    good = bytes([1, 1, 3, 0x02, 0x00, 0x10, 0x01, 0x1f, 0x00, 0x00])
    bad = bytes([1, 1, 3, 0x7f, 0x00, 0x00])
    ul = bytes([1, 0, 3, 0x02]) + struct.pack('!H', rnti) + bytes([0x01, 0x00]) + bytes(range(0x41, 0x4b))
    dl = bytes([1, 1, 3, 0x02]) + struct.pack('!H', rnti) + bytes([0x01, 0x1c]) + bytes(range(0x41, 0x47))
    f4 = frame(ul, 4)
    frames = [frame(good, 1), frame(bad, 2), frame(good, 3), (f4[:-7], len(f4)), frame(dl, 5)]
    capgen.write_pcap(os.path.join(outdir, 'maclte_framed_robustness.pcap'), frames)


if __name__ == '__main__':
    main()
