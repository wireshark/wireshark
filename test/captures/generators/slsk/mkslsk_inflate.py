#!/usr/bin/env python3
# Generates test/captures/slsk_inflate.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SoulSeek: zlib compressed messages on TCP port 2234.

mkslsk_inflate.py <outdir> writes slsk-inflate.pcap. All data is synthetic.

One connection with a Shared File List (code 5), a File Search Result (9) and
a Folder Contents Response (37), all compressed, and a File Search Result with
300 files (about 20 KB inflated, 2 KB compressed). Uses the message builders
of mkslsk.py.
"""
import os
import sys
import zlib

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(here, '..', 'shared'))
sys.path.insert(1, here)
import capgen as cg
import mkslsk as m

big = m.S('') + m.I(77) + m.I(300) + b''.join(m.fileent(f'song{i:03d}.mp3') for i in range(300))
big += m.B(1) + m.I(4096) + m.I(3)

flow = cg.TcpFlow(40000, 2234)
frames = flow.handshake()                                    # 1-3
for code, body in ((5, m.shared_list()), (9, m.search_result()), (37, m.folder_contents()), (9, big)):
    frames.append(flow.recv(m.M(code, zlib.compress(body))))   # 4-7

out = sys.argv[1] if len(sys.argv) > 1 else '.'
cg.write_pcap(os.path.join(out, 'slsk-inflate.pcap'), frames)
