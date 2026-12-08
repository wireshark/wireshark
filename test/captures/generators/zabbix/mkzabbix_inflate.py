#!/usr/bin/env python3
# Generates test/captures/zabbix_inflate_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the Zabbix inflate limit capture: mkzabbix_inflate.py <outdir>.

Compressed Zabbix PDUs to TCP port 10051 (the default port), one
connection each:
  - a valid compressed request that inflates to its declared length;
  - a PDU declaring 15 uncompressed bytes whose zlib stream inflates to
    300000 bytes (the output must stop at the declared length);
  - a PDU declaring an uncompressed length above 16 MiB (only the header
    field says so, the data is a small zlib stream);
  - one connection with a proxy config request and an active checks
    request, to compare the flags of each frame in one and two passes.
Writes zabbix_inflate_limits.pcap."""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap

JSON = b'{"request":"x"}'


def pdu(data, flags=0x01, declared=None):
    if flags & 0x02:
        comp = zlib.compress(data, 9)
        return b'ZBXD' + bytes([flags]) + struct.pack('<II', len(comp),
            len(data) if declared is None else declared) + comp
    return b'ZBXD' + bytes([flags]) + struct.pack('<II', len(data), 0) + data


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    port = 40000

    def one(data, **kw):
        nonlocal port
        flow = TcpFlow(port, 10051)
        port += 1
        frames.extend(flow.handshake())
        frames.append(flow.send(pdu(data, **kw)))
        return flow

    # valid compressed request
    one(b'{"request":"active checks","host":"agent1"}', flags=0x03)
    # 300000 bytes of spaces behind a JSON object, declared as 15 bytes
    comp = zlib.compress(JSON + b' ' * 300000, 9)
    flow = TcpFlow(port, 10051)
    port += 1
    frames.extend(flow.handshake())
    frames.append(flow.send(b'ZBXD' + bytes([0x03]) + struct.pack('<II', len(comp), len(JSON)) + comp))
    # declared uncompressed length of 32 MiB
    one(JSON, flags=0x03, declared=32 << 20)
    # one connection: proxy config request and response, active checks
    # request and response (the agent flag of frame 3 must not reach back
    # to frame 1 on the second pass)
    flow = TcpFlow(port, 10051)
    frames.extend(flow.handshake())
    frames.append(flow.send(pdu(b'{"request":"proxy config","host":"proxy1"}')))
    frames.append(flow.recv(pdu(b'{"response":"success"}')))
    frames.append(flow.send(pdu(b'{"request":"active checks","host":"agent2"}')))
    frames.append(flow.recv(pdu(b'{"response":"success"}')))
    write_pcap(os.path.join(outdir, 'zabbix_inflate_limits.pcap'), frames)


if __name__ == '__main__':
    main()
