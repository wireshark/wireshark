#!/usr/bin/env python3
# Generates test/captures/smpte_291_vanc_st2010_passes.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ST 2010 (SCTE-104 over ANC) reassembly in one pass and in two passes,
through Exported PDU frames for "st2110_40".

Frame 1: one ST 2110-40 payload with four ST 2010 ANC packets, message A
(first and last fragment) and message B (first and last), so two messages
complete in one frame. Frame 2: an orphan "following" fragment. Frame 3:
message C in two fragments, the first in frame 3 and the second in frame 4.

usage: mkst2010-passes.py <outdir>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def par(v):
    """A 10 bit word: 8 data bits, even parity b8 and its complement b9."""
    v &= 0xff
    p = bin(v).count('1') & 1
    return v | (p << 8) | ((p ^ 1) << 9)


def anc(did, sdid, udw):
    words = [par(did), par(sdid), par(len(udw))] + [par(x) for x in udw]
    cs = sum(x & 0x1ff for x in words) & 0x1ff
    words.append(cs | ((~cs >> 8 & 1) << 9))
    # C=0, line number 9 (11 bits), horizontal offset 0 (12 bits), S=0, stream 0
    v, n = 0, 0
    for val, bits in ((0, 1), (9, 11), (0, 12), (0, 8)):
        v = (v << bits) | val
        n += bits
    for x in words:
        v = (v << 10) | x
        n += 10
    while n % 32:
        v <<= 1
        n += 1
    return v.to_bytes(n // 8, 'big')


def st2110_40(packets):
    body = b''.join(packets)
    return b'\x00\x01' + len(body).to_bytes(2, 'big') + bytes([len(packets), 0, 0, 0]) + body


FIRST, LAST = 0x08 | 0x04, 0x08 | 0x02       # version 1 + continued / following
msgs = [
    st2110_40([anc(0x41, 0x07, [FIRST] + list(b'AAAA-first')),
               anc(0x41, 0x07, [LAST] + list(b'AAAA-last')),
               anc(0x41, 0x07, [FIRST] + list(b'BBBB-first')),
               anc(0x41, 0x07, [LAST] + list(b'BBBB-last'))]),
    st2110_40([anc(0x41, 0x07, [LAST] + list(b'orphan'))]),
    st2110_40([anc(0x41, 0x07, [FIRST] + list(b'CCCC-first'))]),
    st2110_40([anc(0x41, 0x07, [LAST] + list(b'CCCC-last'))]),
]
out = sys.argv[1] if len(sys.argv) > 1 else '.'
capgen.write_pcap(os.path.join(out, 'smpte_291_vanc_st2010_passes.pcap'),
                  [capgen.exported_pdu(m, proto='st2110_40') for m in msgs],
                  linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
