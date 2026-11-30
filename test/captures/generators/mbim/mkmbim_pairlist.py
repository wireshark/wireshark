#!/usr/bin/env python3
# Generates test/captures/mbim_pairlist_bound.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the MBIM dissector with offset/size pair lists in
which every pair references the same region. Exported PDU frames (dissector
name "mbim.control"), MBIM COMMAND_DONE messages:
  1: DEVICE_SERVICES with 300 pairs that all reference one device service
     element holding 100 CIDs
  2: SUBSCRIBER_READY_STATUS with 300 pairs that all reference one 20 byte
     telephone number string
  3: DEVICE_SERVICES with 2 pairs that reference two different elements
     (the pair lists are accepted without an expert info)
The dissector accepts pairs only while the bytes they reference together
fit the information buffer.

Usage: mkmbim_pairlist.py <output directory>   (writes mbim_pairlist_bound.pcap)"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap  # noqa: E402

UUID_BC = bytes.fromhex('a289cc33bcbb8b4fb6b0133ec2aae6df')
COMMAND_DONE = 0x80000003


def command_done(cid, info, tid):
    body = UUID_BC + struct.pack('<III', cid, 0, len(info)) + info
    msg = struct.pack('<IIIII', COMMAND_DONE, 20 + len(body), tid, 1, 0) + body
    return exported_pdu(msg, proto='mbim.control')


def device_services(pairs, elems):
    """elems: list of (cid_count); pair k points at element elems[k % len]"""
    blobs = []
    for c in elems:
        blobs.append(UUID_BC + struct.pack('<III', 0, 0, c)
                     + b''.join(struct.pack('<I', i % 64) for i in range(c)))
    base = 8 + 8 * pairs
    offs, pos = [], base
    for b in blobs:
        offs.append(pos)
        pos += len(b)
    info = struct.pack('<II', pairs, 1)
    for k in range(pairs):
        j = k % len(blobs)
        info += struct.pack('<II', offs[j], len(blobs[j]))
    return info + b''.join(blobs)


def subscriber_ready(n, size):
    base = 28 + 8 * n
    info = struct.pack('<IIIIIII', 1, 0, 0, 0, 0, 0, n)
    info += struct.pack('<II', base, size) * n
    return info + b'1\x00' * (size // 2)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        command_done(16, device_services(300, [100]), 1),
        command_done(2, subscriber_ready(300, 20), 2),
        command_done(16, device_services(2, [4, 6]), 3),
    ]
    write_pcap(os.path.join(out, 'mbim_pairlist_bound.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main()
