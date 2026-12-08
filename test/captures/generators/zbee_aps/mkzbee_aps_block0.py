#!/usr/bin/env python3
# Generates test/captures/zbee_aps_block0.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic ZigBee APS fragments for the block count of a first fragment.

usage: mkzbee_aps_block0.py [outdir]

Writes zbee_aps_block0.pcapng.gz (gzip of the pcapng, no timestamp in the
gzip header): IEEE 802.15.4 / ZigBee NWK / APS frames from the short
address 0x0060.
  1  first fragment whose block count is 0 (invalid)
  2  a ZCL On/Off frame without fragmentation, from the same node
  3  first fragment with block count 2, counter 5
  4  second block of that message: the message is complete
  5  a ZCL On/Off frame without fragmentation
Nothing is captured.
"""
import gzip
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from zbeelib import LT_IEEE802_15_4_NOFCS, Pcapng, aps_data, nwk, wpan_data

SRC = 0x0060
ZCL_ON = bytes([0x01, 0x01, 0x01])      # ZCL On/Off cluster: On
FIRST, MIDDLE = 0x01, 0x02              # APS extended header fragmentation field


def build():
    p = Pcapng()
    seq = [0]

    def add(aps):
        seq[0] += 1
        p.add(LT_IEEE802_15_4_NOFCS,
              wpan_data(nwk(aps, src=SRC, dst=0x0000, seq=seq[0]), seq=seq[0], src=SRC, dst=0x0000))

    add(aps_data(bytes(6), 0x0006, counter=0x77, ext=bytes([FIRST, 0])))
    add(aps_data(ZCL_ON, 0x0006, counter=0x78))
    add(aps_data(ZCL_ON[:2], 0x0006, counter=5, ext=bytes([FIRST, 2])))
    add(aps_data(ZCL_ON[2:], 0x0006, counter=5, ext=bytes([MIDDLE, 1])))
    add(aps_data(ZCL_ON, 0x0006, counter=0x79))
    return p


def main(outdir):
    p = build()
    tmp = os.path.join(outdir, 'zbee_aps_block0.pcapng')
    p.write(tmp)
    with open(tmp, 'rb') as i, gzip.GzipFile(os.path.join(outdir, 'zbee_aps_block0.pcapng.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(tmp)
    print(f'zbee_aps_block0: {len(p)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
