#!/usr/bin/env python3
# Generates test/captures/rpc_indirect.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ONC RPC: indirect calls (portmap CALLIT) and a reply that precedes its call.

  frames 1-6  portmap v2 CALLIT of an NFS v3 GETATTR and its reply, three
              times: the port in the reply is 2049, 7 and 36 (the argument
              length of the call is 36); the results are matched to the
              indirect call by the XID, not by one of those words
  frames 7-12 RPC over RDMA (RoCEv2): the reply with XID 0x77 comes before
              any call, then the NFS v3 GETATTR call and a second copy of
              the reply (frame 12); the first reply is dissected the same
              way in one pass and in two
Usage: mkrpc_indirect.py <outdir>; writes rpc-indirect.pcapng (committed
gzipped as rpc_indirect.pcapng.gz).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rpcrdma'))

import mkrpcrdma as m

PORTMAP = 100000


def main(outd):
    cap = m.Cap()
    fh = b'\x01' * 32
    args = m.u(len(fh)) + fh                       # GETATTR3args: nfs_fh3
    # status NFS3_OK and a (shortened) fattr3
    attrs = m.u(0) + m.u(1, 0o644, 1, 0, 0) + m.u(0, 0) * 2 + m.u(0, 0) * 2 + m.u(0, 0) * 3 + m.u(0, 0) * 3
    for xid, port in ((0x1111, 2049), (0x2222, 7), (0x3333, len(args))):
        callit = m.u(m.NFS, 3, 1, len(args)) + args
        cap.udp(700, 111, m.call(xid, PORTMAP, 2, 5, callit))
        cap.udp(111, 700, m.reply(xid, m.u(port, len(attrs)) + attrs), to_server=False)
    # reply before call over RDMA
    ib = m.Ib(cap)
    ib.connect()
    xid = 0x77
    rep = m.reply(xid, attrs)
    ib.send(False, m.rdma_msg(xid, rep))
    ib.send(True, m.rdma_msg(xid, m.call(xid, m.NFS, 3, 1, m.FH)))
    ib.send(False, m.rdma_msg(xid, rep))
    cap.write(os.path.join(outd, 'rpc-indirect.pcapng'))


main(sys.argv[1] if len(sys.argv) > 1 else '.')
