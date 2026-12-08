#!/usr/bin/env python3
# Generates test/captures/zbee_nwk_extsrc.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic ZigBee NWK frames for the extended source address table.

usage: mkzbee_nwk_extsrc.py [outdir]

Writes zbee_nwk_extsrc.pcapng.gz (gzip of the pcapng, no timestamp in the
gzip header): 40 data frames from 40 short addresses, each with an
extended source address that differs from the others only in the high 32
bits (the low 32 bits are the same), then 40 data frames from the same
short addresses without an extended source address. The dissector has to
fill in the right address for each of them. Nothing is captured.
"""
import gzip
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from zbeelib import LT_IEEE802_15_4_NOFCS, Pcapng, aps_data, nwk, wpan_data

COUNT = 40
ZCL_ON = bytes([0x01, 0x01, 0x01])      # ZCL On/Off cluster: On


def build():
    p = Pcapng()
    for with_ext in (True, False):
        for i in range(COUNT):
            ext = ((i + 1) << 32) | 0x00000001 if with_ext else False
            src = 0x0100 + i
            n = len(p)
            aps = aps_data(ZCL_ON, 0x0006, counter=n)
            p.add(LT_IEEE802_15_4_NOFCS,
                  wpan_data(nwk(aps, src=src, dst=0x0000, seq=n, ext_src=ext), seq=n, src=src, dst=0x0000))
    return p


def main(outdir):
    p = build()
    tmp = os.path.join(outdir, 'zbee_nwk_extsrc.pcapng')
    p.write(tmp)
    with open(tmp, 'rb') as i, gzip.GzipFile(os.path.join(outdir, 'zbee_nwk_extsrc.pcapng.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(tmp)
    print(f'zbee_nwk_extsrc: {len(p)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
