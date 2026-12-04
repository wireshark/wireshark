#!/usr/bin/env python3
# Generates test/captures/netsync_size.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Netsync messages whose size does not fit the data.

The loop over the messages of a PDU decoded the size into 32 bits and added
it to an unsigned offset. A size such as 0xFFFFFFF5 moved the offset back
to the start of the message so the loop never ended ("NetSync: Check the
PDU size against the remaining data"). The dissector now reports the
netsync.bad_size expert info and stops.

Usage: mknetsync_size.py [<output directory>]

Writes netsync-size.pcapng, Exported PDU records (dissector "netsync", so
that the PDU is not cut by TCP):
  1  two Done messages whose sizes are 0xFFFFFFFE and 0xFFFFFFF5
  2  one valid Done message
  3  two valid Done messages in one PDU
  4  a valid Done message followed by a message with size 0xFFFFFFF5
Every record is built here; nothing comes from a real network.
"""

import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

import capgen

WRAP1 = bytes([0x06, 0x07, 0xFE, 0xFF, 0xFF, 0xFF, 0x0F, 0x01, 0x00])
WRAP2 = bytes([0x06, 0x07, 0xF5, 0xFF, 0xFF, 0xFF, 0x0F, 0x01, 0x00])


def done(level=1, typ=0):
    """Version 6, Done (7), size 2, level, type, 4 octets of checksum."""
    return bytes([0x06, 0x07, 0x02, level, typ]) + b'\x00\x00\x00\x00'


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    pdus = [WRAP1 + WRAP2, done(), done(1, 0) + done(2, 1),
            done() + WRAP2]
    w = capgen.Pcapng()
    iface = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    for i, pdu in enumerate(pdus):
        w.packet(iface, capgen.exported_pdu(pdu, proto='netsync'), ts=capgen.ts_seconds(i))
    w.write(os.path.join(outdir, 'netsync-size.pcapng'))


main()
