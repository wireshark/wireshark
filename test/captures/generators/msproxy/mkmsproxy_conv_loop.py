#!/usr/bin/env python3
# Generates test/captures/msproxy_conv_loop.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MS Proxy Connect Ack whose server port equals the requested remote port.

  frame 1  client 192.0.2.1:3000 -> proxy 192.0.2.2:1745/udp, Connect
           (remote port 5000, client port 6000)
  frame 2  proxy -> client, Connect Ack with server_int_port 5000, which makes
           the dissector set up a TCP conversation (proxy:5000, client:6000)
           handled by MS Proxy
  frame 3  TCP proxy:5000 -> client:6000 with a short payload; it is handed
           back to MS Proxy by that conversation
Synthetic addresses only.

Usage: mkmsproxy_conv_loop.py [outdir]
"""
import gzip
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def msproxy(cmd, fields):
    b = bytearray(300)
    b[36:38] = struct.pack('!H', cmd)
    for off, val in fields:
        b[off:off + len(val)] = val
    return bytes(b)


def main(out):
    cli, srv = '192.0.2.1', '192.0.2.2'
    # dissect_request_connect: +20 remote port, +22 remote address, +34 client port
    req = msproxy(0x071e, [(58, struct.pack('!H', 5000)), (60, bytes([198, 51, 100, 7])),
                           (72, struct.pack('!H', 6000))])
    ack = msproxy(0x0703, [(58, struct.pack('!H', 5000))])
    frames = [
        capgen.eth(capgen.ipv4(capgen.udp(req, 3000, 1745), 17, src=cli, dst=srv), 0x0800),
        capgen.eth(capgen.ipv4(capgen.udp(ack, 1745, 3000), 17, src=srv, dst=cli), 0x0800),
        capgen.eth(capgen.ipv4(capgen.tcp(b'hello through the proxy\r\n', 5000, 6000, seq=1, ack=1),
                               6, src=srv, dst=cli), 0x0800),
    ]
    pcap = os.path.join(out, 'msproxy_conv_loop.pcap')
    capgen.write_pcap(pcap, frames)
    with open(pcap, 'rb') as f:
        data = f.read()
    with open(pcap + '.gz', 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))
    os.unlink(pcap)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
