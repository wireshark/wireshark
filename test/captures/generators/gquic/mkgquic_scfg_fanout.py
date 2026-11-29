#!/usr/bin/env python3
# Generates test/captures/gquic_scfg_fanout.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build GQUIC Public Resets with nested SCFG tag lists.
Usage: mkgquic_scfg_fanout.py <outdir>

Writes gquic_scfg_fanout.pcap.  Every tag list has F tags: F-1 SCFG tags of
length 0 (the same end offset as the tag before) and one SCFG tag that
carries the next nested list.  The innermost SCFG has no nested tags.  A
dissector that re-reads the nested list for every zero-length sibling does
work that grows as F**depth; one that bounds the list to its own tag decodes
F * (depth + 1) tags.  The five packets use (F, depth) = (3, 1), (3, 3),
(4, 4), (6, 3) and (6, 4); FRAMES is the table the test relies on.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

FRAMES = [(3, 1), (3, 3), (4, 4), (6, 3), (6, 4)]


def scfg(f, depth):
    """Content of an SCFG tag with `depth` further levels below it."""
    if depth == 0:
        return b'SCFG' + struct.pack('<I', 0)
    return b'SCFG' + struct.pack('<I', f) + tag_list(f, depth - 1)


def tag_list(f, depth):
    child = scfg(f, depth)
    hdrs = (b'SCFG' + struct.pack('<I', 0)) * (f - 1)
    hdrs += b'SCFG' + struct.pack('<I', len(child))
    return hdrs + child


def prst(f, depth):
    # flags VRSN|RST|CID, 8 byte CID, version, PRST with f tags
    return (bytes([0x0b]) + bytes(8) + b'Q039' + b'PRST' + struct.pack('<HH', f, 0)
            + tag_list(f, depth))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for i, (f, depth) in enumerate(FRAMES):
        udp = capgen.udp(prst(f, depth), 40000 + i, 443,
                         src='192.0.2.1', dst='192.0.2.2')
        ip = capgen.ipv4(udp, 17, src='192.0.2.1', dst='192.0.2.2', ident=i + 1)
        frames.append(capgen.eth(ip, 0x0800))
    capgen.write_pcap(os.path.join(outdir, 'gquic_scfg_fanout.pcap'), frames)


main()
