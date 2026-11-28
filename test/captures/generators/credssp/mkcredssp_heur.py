#!/usr/bin/env python3
# Generates test/captures/credssp_heur_bounds.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the CredSSP heuristic dissector.

Every frame is an Exported PDU record naming the heuristic "credssp_tls".
The BER headers of these 8-octet PDUs promise more octets than the
heuristic checked for; it used to throw a bounds error from inside the
heuristic. Now it rejects them and the data is shown as data.
  1  SEQUENCE with a 4-octet length, then a context tag with a 4-octet length
  2  the same with a short length field cut in the middle
  3  a plausible TSRequest start: SEQUENCE, [0] version, but cut short

Usage: mkcredssp_heur.py <output directory>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    pdus = [b'\x30\x84\x00\x00\x00\x10\xa0\x84',
            b'\x30\x84\x00\x00\x00\x10\xa0\x83',
            b'\x30\x82\x01\x00\xa0\x03\x02\x01']
    capgen.write_pcap(os.path.join(out, 'credssp_heur_bounds.pcap'),
                      [capgen.exported_pdu(p, heur='credssp_tls') for p in pdus],
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
