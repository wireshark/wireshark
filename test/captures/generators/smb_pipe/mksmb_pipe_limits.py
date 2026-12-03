#!/usr/bin/env python3
# Generates test/captures/smb_pipe_lanman_z.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""LANMAN requests whose data descriptor has string pointer ('z') items,
for the length bound of get_stringz_pointer_value() in packet-smb-pipe.c
("SMB Pipe: Bound the length of LANMAN string pointers").

Usage: mksmb_pipe_limits.py [<output directory>]

Writes smb-pipe-lanman-z.pcap, SMB1 Transaction requests to \\PIPE\\LANMAN
over TCP 445 (192.0.2.1 -> 192.0.2.2), function 0xfffe (unknown, so the
generic descriptor table is used), data descriptor "zzz":
  1  pointers to strings of 3, 255 and 200 octets (all within the bound)
  2  pointers to strings of 3, 256 and 1000 octets (the last two are cut)
  3  20 pointers to the same string of 1000 octets
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap


def lanman_request(strings, npointers=None, mid=1):
    """One pointer per string, or npointers pointers to the first string."""
    name = b'\\PIPE\\LANMAN\x00'
    wc = 14
    bc_off = 32 + 1 + 2 * wc
    po = bc_off + 2 + len(name)
    n = npointers or len(strings)
    params = struct.pack('<H', 0xfffe) + b's\x00' + b'z' * n + b'\x00'
    od = po + len(params)
    # the strings follow the pointers in the data area
    data_strings = b''
    ptrs = []
    for s in strings:
        ptrs.append(4 * n + len(data_strings))
        data_strings += b'a' * s + b'\x00'
    if npointers:
        ptrs = [ptrs[0]] * n
    # request: the pointer is (value & 0xffff) + 1
    data = b''.join(struct.pack('<I', (p - 1) & 0xffff) for p in ptrs) + data_strings
    smb = b'\xffSMB' + bytes([0x25]) + b'\0' * 4 + bytes([0x18]) + struct.pack('<H', 0x0001)
    smb += struct.pack('<H', 0) + b'\0' * 8 + b'\0\0'
    smb += struct.pack('<HHHH', 1, 0x1234, 1, mid)
    words = struct.pack('<HHHHBBHIHHHHHBB', len(params), len(data), 1024, 65535, 0, 0, 0, 0, 0,
                        len(params), po, len(data), od, 0, 0)
    smb += bytes([wc]) + words + struct.pack('<H', len(name) + len(params) + len(data))
    smb += name + params + data
    return struct.pack('>I', len(smb)) + smb


def main(outdir):
    flow = TcpFlow(sport=40000, dport=445)
    frames = [
        flow.send(lanman_request([3, 255, 200], mid=1)),
        flow.send(lanman_request([3, 256, 1000], mid=2)),
        flow.send(lanman_request([1000], npointers=20, mid=3)),
    ]
    write_pcap(os.path.join(outdir, 'smb-pipe-lanman-z.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
