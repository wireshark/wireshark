#!/usr/bin/env python3
# Generates test/captures/scte35_descriptor_length.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SCTE-35: splice descriptors whose length is below the 4 octet identifier.

mkscte35_desc_len.py <outdir> writes scte35-descriptor-length.pcap. All data
is synthetic. Each frame is one transport stream packet with a time_signal
splice_info_section (as in mkscte35.py):

1. a descriptor of length 0, then a valid avail descriptor
2. a descriptor of length 3 (tag 0 and three octets), then an avail descriptor
3. a DTMF tag with length 1, then an avail descriptor
4. only a valid avail descriptor (no expert info)
"""
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(here, '..', 'shared'))
sys.path.insert(1, here)
import mkscte35 as m
from mpeglib import LINKTYPE_ETHERNET, TS, udp_frame, write_pcap

ts = TS()
frames = []


def add(descs):
    sect = m.splice_info(0x06, m.pts_field(0x1000), descs=descs)
    frames.append(udp_frame(b''.join(ts.sections(0x40, [sect])), dport=5004))


add(b'\x00\x00' + m.avail(0x1111))
add(b'\x00\x03\x01\x02\x03' + m.avail(0x2222))
add(b'\x01\x01\x7f' + m.avail(0x3333))
add(m.avail(0x4444))

out = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(out, 'scte35-descriptor-length.pcap'), frames, LINKTYPE_ETHERNET)
