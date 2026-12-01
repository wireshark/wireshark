#!/usr/bin/env python3
# Generates test/captures/nas_5gs_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NAS-5GS payload containers and NAS message containers that nest.

Exported PDU records (dissector "nas-5gs"), all synthetic:
  frame 1  UL NAS transport, payload container type 15 ("multiple payloads"),
           12 levels whose second entry overlaps the first (7 octets/level)
  frame 2  the same shape with 20 entries of 6 octets (Fibonacci fan-out)
  frame 3  Security mode complete with 8 nested NAS message containers
  frame 4  Security mode complete with 3 nested NAS message containers
           (within the nesting limit)
  frame 5  an ordinary Security mode complete

Usage: mknas_5gs_nesting.py [outdir]
"""
import gzip
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def epdu(nas):
    return capgen.exported_pdu(nas, proto='nas-5gs')


def pldcont_overlap(depth):
    level = bytes([0x02, 0x00, 0x01, 0x1F, 0x01, 0x01, 0x0F])
    cont = level * depth + b'\x00'
    return bytes([0x7E, 0x00, 0x67, 0x0F]) + struct.pack('>H', len(cont)) + cont


def pld_fanout(n):
    ent = b''
    for i in range(n):
        k = 2 if i < n - 2 else (1 if i == n - 2 else 0)
        ent += bytes([0, 4, 0x1F, 0, 0, k])
    cont = bytes([n]) + ent
    return bytes([0x7E, 0x00, 0x67, 0x0F]) + struct.pack('>H', len(cont)) + cont


def msg_cont(levels):
    msg = bytes([0x7E, 0x00, 0x5E])
    for _ in range(levels):
        msg = bytes([0x7E, 0x00, 0x5E, 0x71]) + struct.pack('>H', len(msg)) + msg
    return msg


def main(out):
    frames = [epdu(pldcont_overlap(12)), epdu(pld_fanout(20)), epdu(msg_cont(8)),
              epdu(msg_cont(3)), epdu(bytes([0x7E, 0x00, 0x5E]))]
    pcap = os.path.join(out, 'nas_5gs_nesting.pcap')
    capgen.write_pcap(pcap, frames, linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    with open(pcap, 'rb') as f:
        data = f.read()
    with open(pcap + '.gz', 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))
    os.unlink(pcap)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
