#!/usr/bin/env python3
# Generates test/captures/tcg_storage_joins.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic capture for the TCG Storage joined atom and undo list fixes.
Usage: mktcg-storage-joins.py <output directory>

Writes tcg-storage-joins.pcap (Ethernet): one NVMe/TCP connection (port
4420) with in-capsule Security Send commands (SECP 01h, ComID 1000h), built
with the helpers of ../nvme_tcp/mknvme_tcp.py and mktcg-storage.py.  Over
NVMe-MI a Send is limited to 4096 bytes, too little for the join limit, so
the capture uses NVMe/TCP.  After the connection setup (frames 1-8) the
Security Send commands, each followed by its response:

  9-10   4 subpackets that each finish a continued atom and start the next
         one: every join decodes
  11-12  300 such subpackets, more than the 256 joins the dissector makes in
         one frame
  13-14  a ComPacket of 300 empty Packets, each for another session (one undo
         record per Packet)
  15-16  a ComPacket of 300 empty Packets for one session
All packets are built here; nothing comes from a real network.
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'nvme_tcp'))
sys.path.insert(1, os.path.join(HERE, '..', 'shared'))
import capgen
import mknvme_tcp as nt

spec = importlib.util.spec_from_file_location('mktcg_storage', os.path.join(HERE, 'mktcg-storage.py'))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def chain(n):
    """n subpackets: a continued short atom (0xA1: 1 byte follows) split over
    the subpackets, each subpacket ends one atom and starts the next."""
    return (base.subpacket(b'\xa1') + base.subpacket(b'\x55\xa1') * n
            + base.subpacket(b'\x55'))


def main(out):
    frames = []
    c = nt.Conn(40001, frames=frames)
    c.handshake()
    c.send(True, nt.icreq())
    c.send(False, nt.icresp())
    c.send(True, nt.pdu(4, 0, 72, nt.connect_sqe(7, 0)))
    c.send(False, nt.rsp_pdu(7))
    cid = 8
    for data in (base.compacket(base.packet(chain(4))),
                 base.compacket(base.packet(chain(300))),
                 base.compacket(b''.join(base.packet(b'', hsn=i + 1) for i in range(300))),
                 base.compacket(b''.join(base.packet(b'', hsn=1) for i in range(300)))):
        cid += 1
        s = nt.sqe(0x81, cid, nsid=0, sgl=nt.sgl_inline(len(data)),
                   cdw10=(1 << 24) | (0x1000 << 8), cdw11=len(data))
        c.send(True, nt.pdu(4, 0, 72, s, data))
        c.send(False, nt.rsp_pdu(cid))
    capgen.write_pcap(os.path.join(out, 'tcg-storage-joins.pcap'), frames)
    print(f'joins capture: {len(frames)} frames')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
