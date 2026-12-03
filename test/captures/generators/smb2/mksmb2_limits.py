#!/usr/bin/env python3
# Generates test/captures/smb2_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMB2 captures for the limits and the decoding fixes of packet-smb2.c:
chains walked in loops with a bound of 256 elements (compound requests,
transform headers, create contexts, network interface info), the
NextEntryOffset check of Find responses, the hashes of the matching
tables and the error context and WSL symlink decoding.

Usage: mksmb2_limits.py [<output directory>]

Writes smb2-limits.pcap, SMB2 over TCP 445 (client 192.0.2.1:49152,
server 192.0.2.2). The frame numbers are listed by the table at the end
of the script. Per chain there is a short valid one and one with 300
elements, which gets smb2.chain_too_long after 256.
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

CREATE, CLOSE, ECHO, IOCTL, FIND = 0x05, 0x06, 0x0d, 0x0b, 0x0e
OVER = 300      # more than the bound of 256 elements


def hdr(cmd, flags=0, nxt=0, mid=0, status=0, tid=1, sesid=0x1000):
    return (b'\xfeSMB' + struct.pack('<HHIHHII', 64, 0, status, cmd, 1, flags, nxt) +
            struct.pack('<QIIQ', mid, 0, tid, sesid) + b'\0' * 16)


def nbss(msg):
    return struct.pack('>I', len(msg)) + msg


def u16s(s):
    return s.encode('utf-16-le')


def echo(mid, reply=False, sesid=0x1000, nxt=0, related=False):
    flags = (1 if reply else 0) | (4 if related else 0)
    return hdr(ECHO, flags=flags, mid=mid, nxt=nxt, sesid=sesid) + struct.pack('<HH', 4, 0) + b'\0' * 4


def compound(n):
    return b''.join(echo(i + 1, nxt=72 if i < n - 1 else 0, related=i > 0) for i in range(n))


def transforms(n):
    th = b'\xfdSMB' + b'\0' * 16 + b'\0' * 16 + struct.pack('<IHHQ', 0, 0, 0, 0x1000)
    return th * n


def create_with_contexts(n, mid):
    ctx = b''
    for i in range(n):
        nxt = 24 if i < n - 1 else 0
        ctx += struct.pack('<IHHHHI', nxt, 16, 4, 0, 0, 0) + b'AAAA' + b'\0' * 4
    body = struct.pack('<HBBIQQIIIII', 57, 0, 0, 2, 0, 0, 0x80, 0x80, 7, 1, 0)
    body += struct.pack('<HHII', 120, 2, 128, len(ctx))
    return hdr(CREATE, mid=mid) + body + b'a\0' + b'\0' * 6 + ctx


def netif_response(n, mid):
    out = b''
    for i in range(n):
        nxt = 152 if i < n - 1 else 0
        sa = struct.pack('<HH4s', 2, 445, bytes([192, 0, 2, 9])) + b'\0' * 120
        out += struct.pack('<IIIIQ', nxt, i + 1, 0, 0, 1000000000) + sa
    body = struct.pack('<HHI', 49, 0, 0x001401FC) + struct.pack('<QQ', 2 ** 64 - 1, 2 ** 64 - 1)
    body += struct.pack('<IIIIII', 112, 0, 112, len(out), 0, 0)
    return hdr(IOCTL, flags=1, mid=mid) + body + out


FID = struct.pack('<QQ', 1, 1)


def find_request(mid):
    return hdr(FIND, mid=mid) + struct.pack('<HBBI', 33, 0x0c, 0, 0) + FID + \
        struct.pack('<HHI', 96, 2, 65536) + b'*\0'


def find_response(mid, entries, last_next=None):
    """FileNamesInformation entries; the last one may have a NextEntryOffset."""
    buf = b''
    for i, name in enumerate(entries):
        n = u16s(name)
        ent = struct.pack('<III', 0, 0, len(n)) + n
        ent += b'\0' * (-len(ent) % 8)
        if i < len(entries) - 1:
            ent = struct.pack('<I', len(ent)) + ent[4:]
        elif last_next is not None:
            ent = struct.pack('<I', last_next) + ent[4:]
        buf += ent
    return hdr(FIND, flags=1, mid=mid) + struct.pack('<HHI', 9, 72, len(buf)) + buf


def create_request(mid, name):
    n = u16s(name)
    body = struct.pack('<HBBIQQIIIII', 57, 0, 0, 2, 0, 0, 0x80, 0x80, 7, 1, 0)
    body += struct.pack('<HHII', 120, len(n), 0, 0)
    return hdr(CREATE, mid=mid) + body + n


def create_response(mid, fid_persistent, fid_volatile):
    body = struct.pack('<HBBI', 89, 0, 0, 1) + b'\0' * 32 + struct.pack('<QQII', 0, 0, 0x80, 0)
    body += struct.pack('<QQII', fid_persistent, fid_volatile, 0, 0)
    return hdr(CREATE, flags=1, mid=mid) + body


def close_request(mid, fid_persistent, fid_volatile):
    return hdr(CLOSE, mid=mid) + struct.pack('<HHI', 24, 0, 0) + struct.pack('<QQ', fid_persistent, fid_volatile)


def error_with_contexts(mid, sizes):
    ctxs = b''
    for i, size in enumerate(sizes):
        ctxs += struct.pack('<II', size, 0x100 + i) + bytes([0x41 + i]) * size
    return hdr(CREATE, flags=1, mid=mid, status=0xc0000022) + \
        struct.pack('<HBBI', 9, len(sizes), 0, len(ctxs)) + ctxs


def set_reparse(mid, tag, length, data):
    reparse = struct.pack('<IHH', tag, length, 0) + data
    body = struct.pack('<HHI', 57, 0, 0x000900A4) + struct.pack('<QQ', 2 ** 64 - 1, 2 ** 64 - 1)
    body += struct.pack('<IIIIIIII', 120, len(reparse), 0, 0, 0, 0, 1, 0)
    return hdr(IOCTL, mid=mid) + body + reparse


def main(outdir):
    c = TcpFlow(sport=49152, dport=445)
    s2c = lambda m: c.recv(nbss(m))
    c2s = lambda m: c.send(nbss(m))
    frames = []
    # 1-8: chains, short and over the bound
    frames.append(c2s(compound(5)))
    frames.append(c2s(compound(OVER)))
    frames.append(c2s(transforms(5)))
    frames.append(c2s(transforms(OVER)))
    frames.append(c2s(create_with_contexts(3, 1001)))
    frames.append(c2s(create_with_contexts(OVER, 1002)))
    frames.append(s2c(netif_response(3, 1003)))
    frames.append(s2c(netif_response(OVER, 1004)))
    # 9-12: Find responses, FileNamesInformation
    frames.append(c2s(find_request(1011)))
    frames.append(s2c(find_response(1011, ['one.txt', 'two.txt', 'three.txt'])))
    frames.append(c2s(find_request(1012)))
    frames.append(s2c(find_response(1012, ['one.txt', 'two.txt', 'three.txt'], last_next=4)))
    # 13-28: requests and responses with MessageIds that differ only above bit 31
    for i in range(1, 9):
        frames.append(c2s(echo(i << 32)))
        frames.append(s2c(echo(i << 32, reply=True)))
    # 29-44: SessionIds with the same sum of the high and the low half
    for i in range(1, 9):
        sid = (i << 32) | (0x80000000 - i)
        frames.append(c2s(echo(1100 + i, sesid=sid)))
        frames.append(s2c(echo(1100 + i, reply=True, sesid=sid)))
    # 45-56: opens with the same persistent FID and different volatile FIDs, then closes
    for i in range(1, 7):
        frames.append(c2s(create_request(1200 + i, f'dir\\file{i}.txt')))
        frames.append(s2c(create_response(1200 + i, 1, i)))
    # 57-62: close requests: the file names come from the FID
    for i in range(1, 7):
        frames.append(c2s(close_request(1300 + i, 1, 7 - i)))
    # 63: error response with three error contexts of 8, 16 and 24 octets
    frames.append(c2s(create_request(1400, 'x')))
    frames.append(s2c(error_with_contexts(1400, [8, 16, 24])))
    # 65-67: WSL symlink reparse data: ok (4 + 'abc'), length 2, length 0
    frames.append(c2s(set_reparse(1500, 0xA000001D, 7, struct.pack('<I', 2) + b'abc')))
    frames.append(c2s(set_reparse(1501, 0xA000001D, 2, struct.pack('<I', 2) + b'abc')))
    frames.append(c2s(set_reparse(1502, 0xA000001D, 0, struct.pack('<I', 2) + b'abc')))
    write_pcap(os.path.join(outdir, 'smb2-limits.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
