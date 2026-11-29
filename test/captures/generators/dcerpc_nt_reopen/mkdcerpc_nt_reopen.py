#!/usr/bin/env python3
# Generates test/captures/dcerpc_nt_polhnd_reopen.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the policy handle list of
packet-dcerpc-nt.c when one handle value is opened again and again.

usage: mkdcerpc_nt_reopen.py <outdir>

Writes dcerpc-nt-polhnd-reopen.pcap with:
- one TCP connection to port 445 with SMB2 CREATE responses that all
  return the same FileId (the dcerpc-nt_polhnd_reopen.py reproducer, 8
  responses instead of 20000) and a CLOSE of that FileId at the end;
- one TCP connection to LSARPC with OpenPolicy2 replies that all return
  the same handle (the dcerpc_polhnd_reopen.py reproducer, 8 instead of
  20000) and a Close.

Every open ends the previous instance of the handle, so each response
shows its own frame as the frame in which the handle was opened. Addresses
are from the documentation ranges and locally administered MACs.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'dcerpc'))
from mkdcerpc import (CO, NDR32, Pcap, TCP, nbss, smb2_hdr, tcp_co)  # noqa: E402

N = 8
FILEID = bytes(range(16))
LSA = ('12345778-1234-abcd-ef00-0123456789ab', 0, 0)
LSA_HANDLE = b'\0' * 4 + b'\x11' * 16


def smb2_reopen(cap):
    t = TCP(cap, 50301, 445)
    for i in range(N):
        body = struct.pack('<HBBI', 0x59, 0, 0, 1) + b'\0' * 32
        body += struct.pack('<QQII', 0, 0, 0x80, 0) + FILEID + struct.pack('<II', 0, 0) + b'\0'
        t.s2c(nbss(smb2_hdr(5, i + 1, True) + body))
    t.c2s(nbss(smb2_hdr(6, N + 1) + struct.pack('<HHI', 24, 0, 0) + FILEID))
    t.s2c(nbss(smb2_hdr(6, N + 1, True) + struct.pack('<HHI', 60, 0, 0) + b'\0' * 32 +
               struct.pack('<QQI', 0, 0, 0)))
    t.fin()


def lsa_reopen(cap):
    t, r = tcp_co(cap, 50302, 49160)
    t.c2s(r.bind([(0, LSA, [(NDR32, 2)])], 1))
    t.s2c(r.bind_ack([(0, 0, (NDR32, 2))], 1))
    # OpenPolicy2: system_name NULL, empty object attributes, access mask
    req = struct.pack('<I', 0) + struct.pack('<IIIIII', 24, 0, 0, 0, 0, 0) + struct.pack('<I', 0x02000000)
    for i in range(N):
        cid = r.call(44, req, LSA_HANDLE + struct.pack('<I', 0))
    r.call(0, LSA_HANDLE, LSA_HANDLE.replace(b'\x11', b'\0') + struct.pack('<I', 0))   # Close
    t.fin()


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    cap = Pcap()
    smb2_reopen(cap)
    lsa_reopen(cap)
    cap.write(os.path.join(out, 'dcerpc-nt-polhnd-reopen.pcap'))
    print('dcerpc-nt-polhnd-reopen.pcap', len(cap.frames), 'frames')


if __name__ == '__main__':
    main()
