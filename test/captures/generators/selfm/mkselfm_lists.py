#!/usr/bin/env python3
# Generates test/captures/selfm_lists.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SEL Protocol: Fast Meter configurations, data items and unknown analog channels.

Usage: mkselfm_lists.py <outdir>   (writes selfm-lists.pcap)

Exported PDU frames naming the "selfm" dissector (one conversation).
Frame 1: Fast Meter configuration (0xA5C1) with one 16-bit analog channel.
Frame 2: Fast Meter data (0xA5D1): decoded with the configuration of frame 1.
Frame 3: a later configuration (0xA5C1) with two analog channels.
Frame 4: data decoded with the configuration of frame 3.  Frame 2 must keep
frame 1's configuration on a second pass.
Frame 5: a configuration with three analog channels of an unknown type (0x7F)
and 255 samples; frame 6: data for it (4 bytes): an expert info, the loop
stops at the first channel.
Frames 7-10: Data Format Response for base address 0x1000 with two items, a
Read Response decoded with it, a Data Format Response that starts a new
sequence for the same address with one other item, and a Read Response
decoded with the new item list.
Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from mkselfm import Cap, datafmt, fm_config, fm_data, readresp


def build(out):
    c = Cap()
    one = [('IA', 0, 0xFF, 0)]
    two = [('IA', 0, 0xFF, 0), ('IB', 0, 0xFF, 0)]
    unknown = [(f'AN{i}', 0x7F, 0xFF, 0) for i in range(3)]
    c.exp(fm_config(0xA5C1, 1, 0, 0, one, 1, 0, 0, 4, 0xFFFF, 0xFFFF))
    c.exp(fm_data(0xA5D1, 0, struct.pack('>h', 11)))
    c.exp(fm_config(0xA5C1, 1, 0, 0, two, 1, 0, 0, 4, 0xFFFF, 0xFFFF))
    c.exp(fm_data(0xA5D1, 0, struct.pack('>hh', 21, 22)))
    c.exp(fm_config(0xA5C1, 1, 0, 0, unknown, 255, 0, 0, 4, 0xFFFF, 0xFFFF))
    c.exp(fm_data(0xA5D1, 0, b'\x00\x01\x00\x02'))
    c.exp(datafmt(0x1000, [('FIRST', 1, 0x32), ('SECOND', 1, 0x32)], seq=0xC0))
    c.exp(readresp(0x1000, struct.pack('>HH', 7, 8)))
    c.exp(datafmt(0x1000, [('OTHER', 1, 0x34)], seq=0xC0))
    c.exp(readresp(0x1000, struct.pack('>I', 99)))
    c.write(os.path.join(out, 'selfm-lists.pcapng'))


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
