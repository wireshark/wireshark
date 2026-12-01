#!/usr/bin/env python3
# Generates test/captures/ncp_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the NCP robustness capture. Usage: mkncp_robust.py <outdir>
NCP over UDP port 524, every case with its own client port:
  frame 1       NDS Iterator request (Set Filter) whose search item count
                and string lengths are 0xffffffff
  frames 2-3    NDS Read Replicas request (info flags 0) and a reply that
                announces 0xffffffff replicas
  frames 4-5    123/17 request and reply with 70000 addresses of an unknown
                type whose length is 0xfffffff8
  frame 6       NDS Iterator request with 400 nested OR search filters
  frames 7-    a request, 200 replies without a request, then the reply
                to the request
Everything is synthetic."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.dont_write_bytecode = True
import capgen  # noqa: E402

CLI, SRV = '192.0.2.1', '192.0.2.2'


def udp_frame(payload, cport, to_server=True):
    if to_server:
        sport, dport, src, dst, smac, dmac = cport, 524, CLI, SRV, capgen.MAC_A, capgen.MAC_B
    else:
        sport, dport, src, dst, smac, dmac = 524, cport, SRV, CLI, capgen.MAC_B, capgen.MAC_A
    seg = capgen.udp(payload, sport, dport, src, dst)
    return capgen.eth(capgen.ipv4(seg, 17, src, dst), 0x0800, dst=dmac, src=smac)


def nds_iterator_setfilter(filter_part):
    """NCP 0x2222 function 104/2, NDS verb 0x6e, iterator verb 16 (Set Filter)."""
    body = struct.pack('>HBBBB', 0x2222, 1, 1, 1, 0) + bytes([0x68, 0x02])
    body += struct.pack('<I', 0xffffffff) + struct.pack('<III', 0, 0, 0)
    body += struct.pack('<I', 0x6e) + struct.pack('<I', 0)           # verb iterator, buffer size
    body += struct.pack('<IIIII', 0, 0, 0, 0x01020304, 0)           # ver, rflags, iteration, EID, scope
    body += struct.pack('<I', 0) + struct.pack('<IIII', 0, 0, 0, 0)  # iterator, info type/flags/time/all
    body += struct.pack('<I', 0)                                     # number of attributes
    body += struct.pack('<I', 16)                                    # IT_SETFILTER
    return body + filter_part


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []

    # OR filter with 0xffffffff items whose first item has a string of length -1
    f = struct.pack('<I', 1) + struct.pack('<I', 0xffffffff)
    f += struct.pack('<III', 0, 16, 0xffffffff) + b'\0\0'
    item = struct.pack('<III', 0, 16, 0xffffffff)
    while len(f) < 1800:
        f += item
    frames.append(udp_frame(nds_iterator_setfilter(f), 40001))

    # NDS Read Replicas (verb 0x16, version 1, info flags 0) and its reply
    seq, conn, task = 5, 1, 1
    req = struct.pack('>HBBBB', 0x2222, seq, conn, task, 0) + bytes([0x68, 0x02])
    req += struct.pack('<I', 0xffffffff) + struct.pack('<III', 0, 0, 0)
    req += struct.pack('<I', 0x16) + struct.pack('<I', 0) + struct.pack('<I', 1)
    req += struct.pack('<H', 0) + struct.pack('<I', 0) + struct.pack('<HH', 0, 0) + b'\0' * 4
    rep = struct.pack('>HBBBB', 0x3333, seq, conn, task, 0) + bytes([0, 0])
    rep += struct.pack('<III', 0, 0xffffffff, 0) + struct.pack('<I', 0)
    rep += struct.pack('<I', 2) + b'A\0' + b'\0\0'
    rep += struct.pack('<I', 0xffffffff) + b'\0' * 8
    frames += [udp_frame(req, 40002), udp_frame(rep, 40002, False)]

    # 123/17 Enumerate NCP Service Network Addresses, 70000 items
    seq = 7
    req = struct.pack('>HBBBB', 0x2222, seq, conn, task, 0)
    req += bytes([0x7b]) + struct.pack('>H', 5) + bytes([0x11]) + struct.pack('<I', 0)
    rep = struct.pack('>HBBBB', 0x3333, seq, conn, task, 0) + bytes([0, 0])
    rep += b'\0' * 28 + struct.pack('<I', 70000)
    rep += bytes([9, 0, 0, 0]) + struct.pack('<I', 0xfffffff8) + b'\0' * 8
    frames += [udp_frame(req, 40003), udp_frame(rep, 40003, False)]

    # 400 nested OR filters
    f = struct.pack('<II', 1, 1) * 400 + struct.pack('<III', 0, 15, 0) + b'\0' * 16
    frames.append(udp_frame(nds_iterator_setfilter(f), 40004))

    # Negotiate Buffer Size request, unmatched replies, then its reply
    req = struct.pack('>HBBBB', 0x2222, 1, conn, task, 0) + bytes([0x21]) + struct.pack('>H', 1024)
    rep1 = struct.pack('>HBBBB', 0x3333, 1, conn, task, 0) + bytes([0, 0]) + struct.pack('>H', 1024)
    rep2 = struct.pack('>HBBBB', 0x3333, 2, conn, task, 0) + bytes([0, 0]) + struct.pack('>H', 1024)
    frames.append(udp_frame(req, 40005))
    frames += [udp_frame(rep2, 40005, False)] * 200
    frames.append(udp_frame(rep1, 40005, False))

    capgen.write_pcap(os.path.join(out, 'ncp_robust.pcap'), frames)


if __name__ == '__main__':
    main()
