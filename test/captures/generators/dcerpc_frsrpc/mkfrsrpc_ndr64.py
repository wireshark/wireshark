#!/usr/bin/env python3
# Generates test/captures/dcerpc_frsrpc_subcontext.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the SUBCONTEXT code that Pidl generates.

A subcontext clears DCERPC_IS_NDR64 in the flags of the call while it
dissects the subcontext and restores the flag afterwards. When the
dissector of the subcontext throws (a short frame), the flag used to stay
cleared, so the rest of the call and the dissection of the call in the
second pass used the wrong NDR format.

The client binds FRSRPC with the NDR64 transfer syntax and sends
FrsSendCommPkt requests whose ctr subcontext holds only two octets (a
chunk type and no data), each answered with a WERROR. The last request has a
subcontext of a chunk type 0 and an empty body.

Usage: mkfrsrpc_ndr64.py <output directory>

Writes:
  dcerpc_frsrpc-subcontext.pcap   NDR64 FrsSendCommPkt requests with a
                                  truncated subcontext
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rpcgen import TCP, RPC, pcap  # noqa: E402

UUID_FRSRPC = 'f5cc59b4-4264-101a-8c59-08002b2f8426'


def send_comm_pkt(sub):
    """NDR64 FrsSendCommPktReq with the given subcontext octets"""
    stub = struct.pack('<IIIIII', 0, 0, 1, 14, 2, 0)    # major .. upk_len
    stub += struct.pack('<Q', 0x20000)                  # ctr, unique pointer
    stub += struct.pack('<QQ', 0, 0)                    # data_name, data_handle
    stub += struct.pack('<Q', len(sub))                 # subcontext size
    stub += sub
    return stub + b'\0' * ((-len(stub)) % 8)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    t = TCP(frames, 50001)
    r = RPC(t, UUID_FRSRPC, (1, 1), ndr64=True)
    r.bind()
    for _ in range(3):
        r.call(0, send_comm_pkt(struct.pack('<H', 1)), struct.pack('<I', 0))
    # a chunk type 0 with an empty body
    r.call(0, send_comm_pkt(struct.pack('<HH', 0, 0)), struct.pack('<I', 0))
    t.fin()
    pcap(os.path.join(out, 'dcerpc_frsrpc-subcontext.pcap'), frames)


if __name__ == '__main__':
    main()
