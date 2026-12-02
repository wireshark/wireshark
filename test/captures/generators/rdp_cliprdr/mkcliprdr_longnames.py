#!/usr/bin/env python3
# Generates test/captures/rdp_cliprdr_longnames.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# CLIPRDR Format List PDUs sent before and after the Clipboard Capabilities
# PDU that turns the long format names on.  The setting must be kept per
# frame, so the Format Lists decode the same in one pass and in two.
# Usage: mkcliprdr_longnames.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rdplib import Cap

OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else '.'


def longlist(*names):
    return b''.join(struct.pack('<I', 0xc004 + i) + n.encode('utf-16le') + b'\0\0' for i, n in enumerate(names))


def build():
    cap = Cap()
    X = lambda p, c2s=False: cap.exp('rdp_cliprdr', p, c2s)
    lst = lambda body: struct.pack('<HHI', 2, 0, len(body)) + body
    names = longlist('Native', 'OwnerLink')
    names += bytes(-len(names) % 36)
    X(lst(names))                                                       # before the Capabilities PDU
    X(lst(names), True)
    caps = struct.pack('<HH', 1, 0) + struct.pack('<HHII', 1, 12, 2, 0x2)   # long format names
    X(struct.pack('<HHI', 7, 0, len(caps)) + caps)
    X(struct.pack('<HHI', 7, 0, len(caps)) + caps, True)
    X(lst(longlist('Native', 'OwnerLink', 'Long format name ' + 'x' * 40)))      # after: long names
    X(lst(longlist('Native')), True)
    cap.write(os.path.join(OUT, 'rdp_cliprdr_longnames.pcapng'))


if __name__ == '__main__':
    build()
