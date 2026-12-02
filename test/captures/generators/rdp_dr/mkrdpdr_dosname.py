#!/usr/bin/env python3
# Generates test/captures/rdp_dr_dosname.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RDPDR Device List Announce with DOS names that need more than 8 bytes in
# UTF-8 (the whole converted name is kept) and an ASCII name.  Each
# announce is followed by a Printer Using XPS PDU and a Device Reply, which
# show the stored name.
# Usage: mkrdpdr_dosname.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rdplib import Cap

OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else '.'


def build():
    cap = Cap()
    X = lambda p, c2s=True: cap.exp('rdpdr', p, c2s)
    for typ, did, name in ((4, 7, b'ABC\xff\xff\xff\xff\xff'), (4, 8, 'abéèêëàâ'.encode('latin-1')),
                           (1, 9, b'COM1\0\0\0\0')):
        dev = struct.pack('<II', typ, did) + name + struct.pack('<I', 0)
        X(struct.pack('<HHI', 0x4472, 0x4441, 1) + dev)
        X(struct.pack('<HHI', 0x5052, 0x5543, did))                    # printer using XPS: shows the stored name
        X(struct.pack('<HHII', 0x4472, 0x6472, did, 0), False)         # device reply: the name is in the Info column
    cap.write(os.path.join(OUT, 'rdp_dr_dosname.pcapng'))


if __name__ == '__main__':
    build()
