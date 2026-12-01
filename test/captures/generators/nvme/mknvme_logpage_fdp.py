#!/usr/bin/env python3
# Generates test/captures/nvme_devpers_fdp.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NVMe over TCP (port 4420): a Get Log Page for Device Personalities at a
huge Log Page Offset and a Get Features for FDP Events whose data PDU comes
before the completion (packet-nvme.c).

Usage: mknvme_logpage_fdp.py [<output directory>]
writes nvme-devpers-fdp.pcap

Connection 1 (host port 40001): Connect, then a Get Log Page for LID 1Dh
with NUMDL 3 (16 bytes) at offset 0xfffffff0, answered by one C2HData PDU
with 16 bytes and the completion. The entries before the window used to be
walked one by one.
Connection 2 (host port 40002): Connect, then Get Features FID 1Eh with the
C2HData PDU (512 bytes) before the completion, whose Dword 0 gives 4 event
types: one pass shows the data frame raw, two passes decode it.
Every packet is built with struct; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def sqe(op, cid, cdw10=0, cdw11=0, cdw12=0, cdw13=0):
    """CapsuleCmd PDU with a 64-byte command and no in-capsule data."""
    b = bytearray(64)
    b[0] = op
    struct.pack_into('<HI', b, 2, cid, 1)
    b[24:40] = struct.pack('<QI', 0, 0x1000) + b'\0\0\0\x01'    # SGL: keyed? (data block)
    struct.pack_into('<IIII', b, 40, cdw10, cdw11, cdw12, cdw13)
    return struct.pack('<BBBBI', 4, 0, 72, 0, 72) + bytes(b)


def connect(qid=0):
    conn = bytearray(64)
    conn[0] = 0x7f
    struct.pack_into('<H', conn, 2, 1)
    conn[4] = 1
    conn[24:40] = struct.pack('<QI', 0, 1024) + b'\0\0\0\x01'
    return struct.pack('<BBBBI', 4, 0, 72, 72, 72 + 1024) + bytes(conn) + bytes(1024)


def c2h(cid, data):
    return (struct.pack('<BBBBI', 7, 4, 24, 24, 24 + len(data)) +
            struct.pack('<HHII4s', cid, 0, 0, len(data), bytes(4)) + data)


def rsp(cid, dw0=0):
    return struct.pack('<BBBBI', 5, 0, 24, 0, 24) + struct.pack('<IIHHHH', dw0, 0, 0, 0, cid, 0)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []

    f1 = capgen.TcpFlow(sport=40001, dport=4420, src='192.0.2.11', dst='192.0.2.12',
                        smac='02:00:00:00:00:11', dmac='02:00:00:00:00:12')
    frames += f1.handshake()
    frames.append(f1.send(connect()))
    frames.append(f1.recv(rsp(1)))
    lpo = 0xfffffff0
    frames.append(f1.send(sqe(0x02, 2, cdw10=0x1d | (3 << 16), cdw12=lpo)))
    frames.append(f1.recv(c2h(2, bytes([5] * 16))))
    frames.append(f1.recv(rsp(2)))

    f2 = capgen.TcpFlow(sport=40002, dport=4420, src='192.0.2.11', dst='192.0.2.12',
                        smac='02:00:00:00:00:11', dmac='02:00:00:00:00:12')
    frames += f2.handshake()
    frames.append(f2.send(connect()))
    frames.append(f2.recv(rsp(1)))
    frames.append(f2.send(sqe(0x0a, 2, cdw10=0x1e, cdw11=1 << 16)))   # Get Features FDP Events
    frames.append(f2.recv(c2h(2, bytes([0, 1, 1, 0, 2, 1, 3, 0]) + bytes(504))))
    frames.append(f2.recv(rsp(2, dw0=4)))                             # NOET = 4

    capgen.write_pcap(os.path.join(outdir, 'nvme-devpers-fdp.pcap'), frames)


if __name__ == '__main__':
    main()
