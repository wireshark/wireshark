#!/usr/bin/env python3
# Generates test/captures/nvme_rdma_null_data.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NVMe/RDMA heuristics called without InfiniBand data (packet-nvme-rdma.c).

Usage: mknvme_rdma_null.py [<output directory>]
writes nvme-rdma-null-data.pcap (Exported PDU frames, link type 252)

Frame 1: Exported PDU "eth_withoutfcs" with a RoCE v2 (UDP 4791) CM REQ
whose IP CM service id names TCP port 4420. The InfiniBand dissector
creates the conversations for the IPv4 addresses and queue pairs.
Frame 2: Exported PDU with the same IPv4 addresses and ports naming the
heuristic "nvme_rdma_cm_private".
Frame 3: the same for the heuristic "nvme_rdma".
Both heuristics used to read the InfiniBand data they do not get from an
Exported PDU and crashed; now they decline and the frames stay data. Every
packet is built with struct; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

IP4A = '192.0.2.1'
IP4B = '192.0.2.2'
UD_SEND_ONLY = 100
EXP_PDU_TAG_IPV4_SRC, EXP_PDU_TAG_IPV4_DST = 20, 21
EXP_PDU_TAG_SRC_PORT, EXP_PDU_TAG_DST_PORT = 25, 26


def bth(op, dqp, psn=0):
    return struct.pack('>BBHB', op, 0, 0xffff, 0) + dqp.to_bytes(3, 'big') + b'\x00' + psn.to_bytes(3, 'big')


def deth(sqp, qkey=0x80010000):
    return struct.pack('>IB', qkey, 0) + sqp.to_bytes(3, 'big')


def roce_frame(ibpart):
    u = capgen.udp(ibpart + b'\0' * 4, 49152, 4791, src=IP4A, dst=IP4B)
    return capgen.eth(capgen.ipv4(u, 17, src=IP4A, dst=IP4B), 0x0800)


def mad(cls, method, attr, tid, data):
    h = struct.pack('>BBBBHHQHHI', 1, cls, 1, method, 0, 0, tid, attr, 0, 0)
    return h + data.ljust(232, b'\0')[:232]


def cm_req(comm_id, sid, qpn, priv=b''):
    d = bytearray(232)
    struct.pack_into('>I', d, 0, comm_id)
    struct.pack_into('>Q', d, 8, sid)
    struct.pack_into('>Q', d, 16, 0x0002c90300aabbcc)
    struct.pack_into('>I', d, 28, 0x80010000)
    d[32:35] = qpn.to_bytes(3, 'big')
    d[35] = 0x10
    d[39] = 0x10
    d[43] = 0x1f
    d[44:47] = (0x000100).to_bytes(3, 'big')
    struct.pack_into('>H', d, 48, 0xffff)
    d[50] = 0x40
    d[51] = 0x73
    struct.pack_into('>HH', d, 52, 1, 2)
    d[56 + 12:56 + 16] = capgen.ip4(IP4A)
    d[72 + 12:72 + 16] = capgen.ip4(IP4B)
    d[88:90] = b'\x00\x01'
    d[140:140 + len(priv)] = priv
    return bytes(d)


def addr_tags(src, dst, sport, dport):
    return (capgen.exp_pdu_tag(EXP_PDU_TAG_IPV4_SRC, capgen.ip4(src)) +
            capgen.exp_pdu_tag(EXP_PDU_TAG_IPV4_DST, capgen.ip4(dst)) +
            capgen.exp_pdu_tag(EXP_PDU_TAG_SRC_PORT, struct.pack('>I', sport)) +
            capgen.exp_pdu_tag(EXP_PDU_TAG_DST_PORT, struct.pack('>I', dport)))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    sid = 0x0000000001060000 | 4420
    priv = bytes([0x00, 4 << 4]) + struct.pack('>H', 0x1234) + b'\0' * 12 + capgen.ip4(IP4A) + b'\0' * 12 + capgen.ip4(IP4B)
    priv += struct.pack('<HHHHH', 0, 1, 128, 127, 0xffff).ljust(56, b'\0')
    req = roce_frame(bth(UD_SEND_ONLY, 1) + deth(1) + mad(7, 3, 0x10, 0x1111, cm_req(0x100, sid, 1, priv)))
    f1 = capgen.exported_pdu(req, proto='eth_withoutfcs')
    f2 = capgen.exported_pdu(b'\0' * 32, heur='nvme_rdma_cm_private', extra=addr_tags(IP4A, IP4B, 1, 1))
    f3 = capgen.exported_pdu(b'\0' * 64, heur='nvme_rdma', extra=addr_tags(IP4B, IP4A, 1, 1))
    capgen.write_pcap(os.path.join(outdir, 'nvme-rdma-null-data.pcap'), [f1, f2, f3],
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
