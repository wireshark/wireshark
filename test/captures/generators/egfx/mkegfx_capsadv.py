#!/usr/bin/env python3
# Generates test/captures/egfx_capsadv_wrap.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# EGFX CAPSADVERTISE and CAPSCONFIRM PDUs whose capsDataLength is larger than
# the rest of the PDU (0xfffffff8 used to move the offset back to the start
# of the same capability set), next to valid ones.  Exported PDU records
# naming "rdp_egfx" carry an uncompressed ZGFX segment (0xe0 0x00).
# Usage: mkegfx_capsadv.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rdplib import Cap

OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else '.'


def pdu(cmd, body):
    return struct.pack('<HHI', cmd, 0, 8 + len(body)) + body


def build():
    cap = Cap()
    X = lambda p: cap.exp('rdp_egfx', b'\xe0\x00' + p, c2s=False)
    # valid advertise: one set with 4 bytes of capability data
    X(pdu(0x0012, struct.pack('<H', 1) + struct.pack('<II', 0x000a0100, 4) + bytes(4)))
    # the length wraps back to the start of the set (used to repeat the set capsSetCount times)
    X(pdu(0x0012, struct.pack('<H', 200) + struct.pack('<II', 0, 0xfffffff8)))
    X(pdu(0x0012, struct.pack('<H', 200) + struct.pack('<II', 0, 0xfffffff8)) * 4)
    # a second set whose length is too large
    X(pdu(0x0012, struct.pack('<H', 2) + struct.pack('<II', 0x000a0100, 4) + bytes(4)
          + struct.pack('<II', 0x000a0200, 1000)))
    # valid confirm and a confirm with a length beyond the PDU
    X(pdu(0x0013, struct.pack('<II', 0x000a0100, 4) + bytes(4)))
    X(pdu(0x0013, struct.pack('<II', 0x000a0100, 0xfffffff8)))
    cap.write(os.path.join(OUT, 'egfx_capsadv_wrap.pcapng'))


if __name__ == '__main__':
    build()
