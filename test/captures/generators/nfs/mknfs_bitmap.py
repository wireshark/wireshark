#!/usr/bin/env python3
# Generates test/captures/nfs_bitmap_callbacks.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NFSv4 attribute bitmaps with a huge count, and NFSv4 callback programs
taken from the packets (packet-nfs.c), over UDP port 2049.

Usage: mknfs_bitmap.py [<output directory>]
writes nfs-bitmap-callbacks.pcap

Frames 1 and 2: a READDIR call and a reply whose directory entry has an
attribute bitmap count of 0x3FFFFFFD words, which wrapped the offset back
to the start of the entry.
Frames 3 and 4: a SETCLIENTID that registers callback program 0x40000000 and
a CB_COMPOUND with a CB_NOTIFY whose bitmap count is 0x3FFFFFFE, and 0xFFFFFFFF
changes.
Frames 5 to 44: SETCLIENTID calls with the callback programs 0x40000001 to
0x40000028, then CB_COMPOUND calls (no operations) to programs 0x4000001f,
0x40000020 and 0x40000028: 32 programs can be registered, so the first is
an NFS callback and the other two are not.
Frames 48 and 49: a SETCLIENTID with cb_program 100003 (the NFS program
itself) and a COMPOUND with PUTROOTFH to program 100003.
Every packet is built with struct; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

CLI, SRV = '192.0.2.1', '192.0.2.2'
NFS = 100003
CBPROG = 0x40000000


def u32(*v):
    return b''.join(struct.pack('>I', x & 0xffffffff) for x in v)


def opaque(b):
    return u32(len(b)) + b + b'\0' * (-len(b) % 4)


frames = []
xid = [0x1000]


def udp_frame(payload, to_server):
    a, b = (CLI, SRV) if to_server else (SRV, CLI)
    sp, dp = (800, 2049) if to_server else (2049, 800)
    m1, m2 = (capgen.MAC_A, capgen.MAC_B) if to_server else (capgen.MAC_B, capgen.MAC_A)
    u = capgen.udp(payload, sp, dp, src=a, dst=b)
    frames.append(capgen.eth(capgen.ipv4(u, 17, src=a, dst=b, ident=len(frames) + 1),
                             0x0800, dst=m2, src=m1))


def call(prog, vers, proc, body, x=None):
    if x is None:
        xid[0] += 1
        x = xid[0]
    udp_frame(u32(x, 0, 2, prog, vers, proc, 0, 0, 0, 0) + body, True)
    return x


def setclientid(cbprog):
    """NFSv4.0 COMPOUND with one SETCLIENTID (op 35)."""
    ops = u32(0, 0, 1, 35) + b'\0' * 8 + opaque(b'clid')
    ops += u32(cbprog) + opaque(b'tcp') + opaque(b'192.0.2.1.3.1') + u32(1)
    call(NFS, 4, 1, ops)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'

    # READDIR reply with a wrapping bitmap count
    x = call(NFS, 4, 1, u32(0, 0, 1, 26) + b'\0' * 16 + u32(4096, 4096, 0), x=0x11223344)
    reply = u32(x, 1, 0, 0, 0, 0)
    reply += u32(0, 0, 1, 26, 0) + b'\0' * 8                 # status, tag, 1 result, READDIR OK, cookieverf
    entry = u32(1) + u32(0, 0xFFFFFFF4) + u32(0) + u32(0x3FFFFFFD)
    reply += entry + u32(0, 0) * 4
    udp_frame(reply, False)

    # CB_NOTIFY with a wrapping bitmap count
    setclientid(CBPROG)
    cb = u32(0, 0, 1) + u32(1, 6) + b'\0' * 16 + opaque(b'\x01' * 8)
    cb += u32(0xFFFFFFFF) + u32(0x3FFFFFFE, 0) + u32(0) * 4
    call(CBPROG, 1, 1, cb)

    # More callback programs than can be registered
    for i in range(1, 41):
        setclientid(CBPROG + i)
    for p in (CBPROG + 31, CBPROG + 32, CBPROG + 40):
        call(p, 1, 1, u32(0, 0, 1, 0))                        # CB_COMPOUND, no ops

    # A callback program that is the NFS program itself
    setclientid(NFS)
    call(NFS, 4, 1, u32(0, 0, 1, 24))                         # COMPOUND PUTROOTFH

    capgen.write_pcap(os.path.join(outdir, 'nfs-bitmap-callbacks.pcap'), frames)


if __name__ == '__main__':
    main()
