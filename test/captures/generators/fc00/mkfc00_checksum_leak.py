#!/usr/bin/env python3
# Generates test/captures/fc00_checksum_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""CryptoAuth packets cut inside the 32 byte public key. With a tree the
dissector created its GChecksum before reading the key, so the exception
for the missing bytes leaked the checksum.

fc00 has no default port; the packets are Exported PDU records that name
the dissector.

Usage: mkfc00_checksum_leak.py <output directory>
  fc00-checksum-leak.pcap  records of 40..71 bytes in every session state
                           (frames 1-8), and complete 120 byte headers
                           (frames 9-10)
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for state in (0, 1, 2, 3):
        for ln in (40, 71):
            frames.append(capgen.exported_pdu(struct.pack('>I', state) + b'\x01' * (ln - 4), proto='fc00'))
    for state in (0, 1):
        frames.append(capgen.exported_pdu(struct.pack('>I', state) + b'\x01' * 116, proto='fc00'))
    capgen.write_pcap(os.path.join(out, 'fc00-checksum-leak.pcap'), frames,
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


main()
