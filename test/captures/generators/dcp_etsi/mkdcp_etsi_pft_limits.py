#!/usr/bin/env python3
# Generates test/captures/dcp_etsi_pft_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the limits of the PFT FEC recovery in
packet-dcp-etsi.c.

Every packet is built from scratch with struct; nothing comes from a real
network. A DRM content server (192.0.2.1) sends PFT fragments with
Reed-Solomon FEC over UDP to a transmitter (192.0.2.2), found by the DCP
UDP heuristic.

  frames 1-20    Pseq 200: Fcount 5000 (above MAX_FRAGMENTS, 4096), one
                 octet fragments: reassembly is not attempted
  frames 21-154  Pseq 201: Fcount 4000, 134 one octet fragments with a gap
                 of 30 between Findex values; the recovery (the dummy
                 fragments for the missing ones) runs once, when the 112th
                 fragment arrives, and never again
  frames 155-161 Pseq 202: a valid RS(255,207) case, an AF packet of 150
                 octets over 8 fragments of which fragment 6 is lost; the
                 recovery still reassembles it

Usage: mkdcp_etsi_pft_limits.py <output directory>
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mkdcp_etsi import Pcap, af, fec_encode, pft, tpl_sized  # noqa: E402


def main(outdir):
    m = Pcap()

    # 1-20: Fcount above MAX_FRAGMENTS
    for i in range(20):
        m.add(pft(b'\x00', 200, i * 40, 5000, fec=(1, 0)))

    # 21-154: Fcount within the limit, many fragments
    for i in range(134):
        m.add(pft(b'\x00', 201, i * 30, 4000, fec=(1, 0)))

    # 155-161: a recoverable AF packet, fragment 6 of 8 lost
    a = af(tpl_sized(28, 138), 28)
    assert len(a) == 150
    rsk, rsz, plen, frags = fec_encode(a, 8)
    assert (rsk, rsz, plen) == (150, 0, 25)
    for i in (0, 1, 2, 3, 4, 5, 7):
        m.add(pft(frags[i], 202, i, 8, fec=(rsk, rsz)))

    m.write(os.path.join(outdir, 'dcp-etsi-pft-limits.pcap'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
