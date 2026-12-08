#!/usr/bin/env python3
# Generates test/captures/zebra_pdu_length.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the Zebra PDU length capture: mkzebra_pdu_len.py <outdir>.

One TCP segment to port 2600 (the default port) with a FRR ZAPI v6
NEXTHOP_UPDATE of 73 bytes that declares 3 nexthops of 255 labels each
(far more than the PDU holds), followed by 30 HELLO PDUs; a second
segment with a HELLO PDU, to check that the stream goes on; a third
segment with a NEXTHOP_UPDATE without nexthops and three HELLO PDUs.
Writes zebra_pdu_length.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from capgen import TcpFlow, write_pcap
from mkzebra import CMDS6, hello, pdu

PDU_LEN = 73


def nexthop_update(count):
    hdr = struct.pack('>HBBIH', PDU_LEN, 0xFE, 6, 0, CMDS6.index('NEXTHOP_UPDATE'))
    # family 0, prefix length, type, instance, distance, metric, nexthop count
    body = struct.pack('>HBBHBIB', 0, 0, 0, 0, 0, 0, count)
    # nexthop type 0xff (no address), 255 labels
    nh = bytes([0xFF, 0xFF])
    return (hdr + body + nh).ljust(PDU_LEN, b'\xff')


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = TcpFlow(40000, 2600)
    frames = flow.handshake()
    hello_pdu = pdu(6, CMDS6.index('HELLO'), hello(6, notify=1))
    frames.append(flow.send(nexthop_update(3) + hello_pdu * 30))
    frames.append(flow.send(hello_pdu))
    frames.append(flow.send(nexthop_update(0) + hello_pdu * 3))
    write_pcap(os.path.join(outdir, 'zebra_pdu_length.pcap'), frames)


if __name__ == '__main__':
    main()
