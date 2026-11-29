#!/usr/bin/env python3
# Generates test/captures/dcerpc_depth_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small DCE/RPC capture for two robustness fixes of
packet-dcerpc.c.

usage: mkdcerpc_robust.py <outdir>

Writes dcerpc-depth-leak.pcap with:
- one TCP connection: a WINREG bind, then 600 truncated SetValue requests
  (the data array claims 1000 bytes, none follow) and a well-formed
  SetValue request, all in one TCP segment. Each truncated request threw
  from inside the array loop and left the dissection depth one higher, so
  the 500th level was reached and the well-formed request ended in an
  assertion;
- connectionless requests over UDP with fragment numbers 8191, 8192 (the
  limit), 8193 and 65535.

Addresses are from the documentation ranges and locally administered MACs.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'dcerpc'))
from mkdcerpc import (CL, CO, NDR32, Pcap, TCP, WINREG, cl_pdu, tcp_co)  # noqa: E402

TRUNCATED = 600


def setvalue(count, data):
    """winreg SetValue stub: handle, NULL name, REG_SZ and a data array of
    `count` bytes of which `data` follow."""
    stub = b'\x11' * 20                          # [ref] policy_handle
    stub += struct.pack('<HHI', 0, 0, 0)         # winreg_String, NULL pointer
    stub += struct.pack('<I', 1)                 # REG_SZ
    stub += struct.pack('<I', count) + data
    if len(data) == count:
        stub += b'\0' * ((4 - len(stub) % 4) % 4) + struct.pack('<I', count)
    return stub


def depth_leak(cap):
    t, r = tcp_co(cap, 40004, 49700)
    t.c2s(r.bind([(0, WINREG, [(NDR32, 2)])], 1))
    seg = b''
    for i in range(TRUNCATED):
        seg += r.request(2 + i, 22, setvalue(1000, b''))
    seg += r.request(2 + TRUNCATED, 22, setvalue(4, b'abcd'))     # well-formed
    t.c2s(seg)
    t.fin()


def dg_fragments(cap):
    u = CL(cap, 49310, 135)
    for seq, frag, flags1 in ((1, 8191, 0x04), (2, 8192, 0x04), (3, 8193, 0x04),
                              (4, 65535, 0x06)):
        u.c(cl_pdu(0, WINREG, 22, seq, setvalue(4, b'abcd'), flags1=flags1, frag=frag))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    cap = Pcap()
    depth_leak(cap)
    dg_fragments(cap)
    cap.write(os.path.join(out, 'dcerpc-depth-leak.pcap'))
    print('dcerpc-depth-leak.pcap', len(cap.frames), 'frames')


if __name__ == '__main__':
    main()
