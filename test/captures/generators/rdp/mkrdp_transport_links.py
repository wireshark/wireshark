#!/usr/bin/env python3
# Generates test/captures/rdp_transport_links.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Links between the TCP connection of an RDP session and the UDP transports
# of MS-RDPEMT.  The MultiTransport requests on the message channel use
# cookies with the same byte sum (they used to share one hash bucket) and
# each UDP tunnel carries DRDYNVC data for a channel created over TCP;
# the data is only decoded as CLIPRDR when the UDP conversation is linked
# to the TCP one.  A tunnel nobody requested is included.  The cap of
# 10000 links is not tested.
# (A tunnel that comes before its request is not included: its link is only
# completed when the request is dissected, so the second pass differs.)
# Usage: mkrdp_transport_links.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from dvclib import caps_req, caps_resp, create_req, create_resp, data
from rdplib import Cap, Session

OUT = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else '.'
CLIP_READY = struct.pack('<HHI', 1, 0, 0)                                # cliprdr monitor ready


def cookie(i):
    a = [(i >> (8 * k)) & 0xff for k in range(4)] + [0] * 4
    return bytes(x for v in a for x in (v, 255 - v))                    # the byte sum is always 8 * 255


def mt(action, payload=b''):
    return struct.pack('<BHB', action, len(payload), 4) + payload


def build():
    cap = Cap()
    s = Session(cap, 50000, ['drdynvc'], msgchan=True)
    req = lambda rid, c: s.msg(struct.pack('<HH', 0x0002, 0) + struct.pack('<IHH', rid, 2, 0) + c)
    for i in range(1, 7):
        req(i, cookie(i))
    s.chan('drdynvc', caps_req(3), False)
    s.chan('drdynvc', caps_resp(3), True)
    s.chan('drdynvc', create_req(7, 'cliprdr'), False)
    s.chan('drdynvc', create_resp(7, 0), True)

    def tunnel(sport, rid, c, n=2):
        kw = {'sport': sport, 'pt': 3}
        cap.exp('rdpmt', mt(0, struct.pack('<II', rid, 0) + c), True, **kw)
        cap.exp('rdpmt', mt(1, struct.pack('<i', 0)), False, **kw)
        for _ in range(n):
            cap.exp('rdpmt', mt(2, data(7, CLIP_READY)), False, **kw)

    for i in range(1, 4):
        tunnel(50050 + i, i, cookie(i))                                  # linked to the TCP request
    tunnel(50060, 99, cookie(99))                                       # nobody requested this tunnel
    cap.write(os.path.join(OUT, 'rdp_transport_links.pcapng'))


if __name__ == '__main__':
    build()
