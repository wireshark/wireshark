#!/usr/bin/env python3
# Generates test/captures/zbncp_fragments.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Synthetic ZBOSS NCP capture of fragmented packets for the fragment
# context of packet-zbncp.c.  Part one: 80 groups (first, middle and last
# fragment, no dump header) of two alternating calls.  Part two: 20 rounds
# of fragments of both directions (dump header with the direction bit)
# interleaved, each direction a different call.
# Usage: mkzbncp_fragments.py <outdir>
# Writes zbncp_fragments.pcap.gz (gzip of the pcap).  Nothing is captured.
import gzip
import os
import sys

from zbnlib import LINKTYPE_ZBOSS_NCP, REQ, RSP, dump, hl, ll, write_pcap

FIRST, MIDDLE, LAST = 0x40, 0x00, 0x80
DIR_NCP_TO_HOST = 0x01
GET_MODULE_VERSION, GET_ZIGBEE_ROLE = 0x0001, 0x0004


def fragments(ptype, call_id, fill):
    first = ll(hl(ptype, call_id), FIRST)
    mid = ll(b'\x00\x00' + bytes([fill]) * 8, MIDDLE)
    last = ll(b'\x00\x00' + bytes([fill + 1]) * 8, LAST)
    return first, mid, last


def build():
    frames = []
    for i in range(80):
        call = GET_MODULE_VERSION if i % 2 == 0 else GET_ZIGBEE_ROLE
        frames.extend(fragments(REQ, call, 0x11))
    for i in range(20):
        h = fragments(REQ, GET_MODULE_VERSION, 0x30)
        n = fragments(RSP, GET_ZIGBEE_ROLE, 0x50)
        if i % 2:
            h, n = (fragments(REQ, GET_ZIGBEE_ROLE, 0x30),
                    fragments(RSP, GET_MODULE_VERSION, 0x50))
        for k in range(3):
            frames.append(dump(h[k], 0))
            frames.append(dump(n[k], DIR_NCP_TO_HOST))
    return frames


def main(outdir):
    frames = build()
    pcap = os.path.join(outdir, 'zbncp-fragments.pcap')
    write_pcap(pcap, LINKTYPE_ZBOSS_NCP, frames)
    with open(pcap, 'rb') as i, gzip.GzipFile(
            os.path.join(outdir, 'zbncp_fragments.pcap.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(pcap)
    print(f'zbncp_fragments: {len(frames)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
