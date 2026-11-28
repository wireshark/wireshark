#!/usr/bin/env python3
# BSSGP RAN-INFORMATION-REQUEST with a SON Transfer application container
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""A BSSGP RAN-INFORMATION-REQUEST RIM container for the SON Transfer
application (RIM application identity 4) with a RAN-INFORMATION-REQUEST
application container (an S1AP Global eNB ID and a SON Transfer Request
container), followed by the SON Transfer Application Identity. The offset
after the application container was computed as a byte offset where a bit
offset was meant, so the length came out negative, the RIM container read far
past its IE and the SON Transfer Application Identity was lost.

Usage: mkbssgp_son.py [<output directory>]

Writes bssgp-son.pcap: NS-UNITDATA over UDP port 2157 (the NSIP default).
Every packet is built here; nothing comes from a real network.
"""

import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap  # noqa: E402


def telv(iei, value):
    assert len(value) < 128
    return bytes([iei, 0x80 | len(value)]) + value


def frame():
    # The application container: a Global eNB ID of 7 octets and a SON Transfer
    # Request container (cell load reporting) of 4 bits, all zeros
    app = bytes(8)
    rim = (telv(0x4b, b'\x04') +               # RIM Application Identity: SON Transfer
           telv(0x4c, b'\x00\x00\x00\x01') +   # RIM Sequence Number
           telv(0x4f, b'\x01') +               # RIM PDU Indications
           telv(0x4d, app) +                   # RAN-INFORMATION-REQUEST Application Container
           telv(0x84, b'\x00'))                # SON Transfer Application Identity
    bssgp = (b'\x71' +                         # RAN-INFORMATION-REQUEST
             telv(0x54, b'\x0f') +             # Destination RIM routing information
             telv(0x54, b'\x0f') +             # Source RIM routing information
             telv(0x57, rim))                  # RAN-INFORMATION-REQUEST RIM Container
    ns = b'\x00\x00' + b'\x00\x02' + bssgp     # NS-UNITDATA, control bits, BVCI 2
    src, dst = '192.0.2.1', '192.0.2.2'
    return eth(ipv4(udp(ns, 2157, 2157, src=src, dst=dst), 17, src=src, dst=dst), 0x0800,
               dst='02:00:00:00:00:02', src='02:00:00:00:00:01')


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'bssgp-son.pcap'), [frame()])


if __name__ == '__main__':
    main()
