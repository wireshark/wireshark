#!/usr/bin/env python3
# Generates test/captures/rpcrdma_readlist.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RPC-over-RDMA (RoCEv2) with read lists of several read chunks.

A read chunk is the run of read segments that have the same XDR position;
RPCoRDMA groups the segments of the read list into chunks while it
dissects the header.
  frame 4   RDMA_MSG, one SEND, read list of 6 segments: positions P, P, P
            (one chunk of three), P+8, P+16 and P+16 (a chunk of one and
            a chunk of two); P is the XDR position of the WRITE data
  frames 5-7 RDMA_MSG as a SEND First, Middle and Last: 40 read segments
            with 40 different XDR positions, which RPCoRDMA reassembles
  frame 8   RDMA_MSG, one SEND, 40 read segments whose 20 positions each
            occur twice, not next to each other
Usage: mkrpcrdma_readlist.py <outdir>; writes rpcrdma-readlist.pcapng
(committed gzipped as rpcrdma_readlist.pcapng.gz).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mkrpcrdma as m

P = m.CALL_HDR + 32     # XDR position of the data of a WRITE call


def main(outd):
    cap = m.Cap()
    ib = m.Ib(cap)
    ib.connect()
    xid = 0x51
    reads = [(P, 0x1000, 8, 0x10000), (P, 0x1001, 8, 0x10008), (P, 0x1002, 8, 0x10010),
             (P + 8, 0x1003, 8, 0x10018), (P + 16, 0x1004, 8, 0x10020), (P + 16, 0x1005, 8, 0x10028)]
    ib.send(True, m.rdma_msg(xid, m.nfs3_write_call_reduced(xid, 8), reads=reads))
    xid = 0x52
    reads = [(P + 8 * i, 0x2000 + i, 8, 0x20000 + 8 * i) for i in range(40)]
    msg = m.rdma_msg(xid, m.nfs3_write_call_reduced(xid, 8), reads=reads)
    ib.send_frags(True, msg, [200, 200, len(msg) - 400])
    xid = 0x53
    reads = [(P + 8 * (i % 20), 0x3000 + i, 8, 0x30000 + 8 * i) for i in range(40)]
    ib.send(True, m.rdma_msg(xid, m.nfs3_write_call_reduced(xid, 8), reads=reads))
    cap.write(os.path.join(outd, 'rpcrdma-readlist.pcapng'))


main(sys.argv[1] if len(sys.argv) > 1 else '.')
