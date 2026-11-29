#!/usr/bin/env python3
# Generates test/captures/etch_depth_leak.pcap.gz
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Etch: the dissection depth leaked across the PDUs of one frame. Each PDU
# nests 100 CUSTOM structs and is truncated; the exception ends the PDU, but
# the depth was not restored, so the fifth PDU of a frame hit the depth
# assertion. One Exported PDU frame names the "etch_tcp" heuristic and holds
# 6 such PDUs.
# Usage: mketch_depth_leak.py <outdir>
# Everything is built with struct; nothing comes from a real network.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

NPDU = 6


def build():
    body = b'\x01' + b'\x95' * 101      # version, then nested CUSTOM type codes
    pdu = b'\xde\xad\xbe\xef' + struct.pack('>I', len(body)) + body
    return [capgen.exported_pdu(pdu * NPDU, heur='etch_tcp')]


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    capgen.write_pcap(os.path.join(outdir, 'etch_depth_leak.pcap'), build(),
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
