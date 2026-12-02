#!/usr/bin/env python3
# Generates test/captures/rdp_drdynvc_zgfxctx.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Synthetic RDP session with many DRDYNVC Create Requests and one channel
# that carries ZGFX compressed PDUs (packet-rdp_drdynvc.c creates the ZGFX
# contexts of a channel when its first compressed PDU arrives, not at
# Create Request).  Usage: mkdrdynvc_zgfxctx.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from dvclib import (
    caps_req,
    caps_resp,
    create_req,
    create_resp,
    data,
    zseg_literals,
    zseg_raw,
    zsingle,
)
from rdplib import Cap, Session

OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else '.'
CLIP_READY = struct.pack('<HHI', 1, 0, 0)                                # cliprdr monitor ready
CLIP_LIST = struct.pack('<HHI', 2, 0, 36) + struct.pack('<I', 1) + b'CF_TEXT'.ljust(32, b'\0')


def build():
    cap = Cap()
    s = Session(cap, 50000, ['drdynvc'], msgchan=True)
    S = lambda p: s.chan('drdynvc', p, False)
    C = lambda p: s.chan('drdynvc', p, True)
    S(caps_req(3))
    C(caps_resp(3))
    # channels that never carry a compressed PDU: no ZGFX context is needed
    for cid in range(1, 33):
        S(create_req(cid, f'plain{cid}'))
        C(create_resp(cid, 0))
    S(data(5, b'uncompressed data'))
    # a channel with compressed PDUs after its Create Request, both directions
    S(create_req(100, 'cliprdr'))
    C(create_resp(100, 0))
    S(data(100, zsingle(zseg_raw(CLIP_READY)), compressed=True))
    S(data(100, zsingle(zseg_literals(CLIP_LIST)), compressed=True))
    C(data(100, zsingle(zseg_raw(CLIP_READY)), compressed=True))
    cap.write(os.path.join(OUT, 'rdp_drdynvc_zgfxctx.pcapng'))


if __name__ == '__main__':
    build()
