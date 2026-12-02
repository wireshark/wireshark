#!/usr/bin/env python3
# Generates test/captures/rtsp_interleaved_remap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RTSP over TCP port 554. A SETUP reply maps interleaved channel 0 to
# RTP, an interleaved frame follows (frame 5, dissected as RTP), a later
# SETUP reply maps channel 0 to RDT and a second interleaved frame
# follows (frame 7, RDT). In two passes frame 5 must still be RTP: the
# channel map used to be updated on every pass.
# usage: mkrtsp_interleaved_remap.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
rtp = struct.pack('!BBHII', 0x80, 0, 1, 160, 0x11223344) + b'\xff' * 20
flow = TcpFlow(sport=40000, dport=554)
frames = flow.handshake()
for m in (b'RTSP/1.0 200 OK\r\nCSeq: 1\r\nTransport: RTP/AVP/TCP;interleaved=0-1\r\n\r\n',
          b'$\x00' + struct.pack('!H', len(rtp)) + rtp,
          b'RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: x-real-rdt/tcp;interleaved=0\r\n\r\n',
          b'$\x00' + struct.pack('!H', len(rtp)) + rtp):
    frames.append(flow.recv(m))
path = os.path.join(out, 'rtsp_interleaved_remap.pcap')
write_pcap(path, frames)
with open(path, "rb") as f:
    data = f.read()
with open(path + ".gz", "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
