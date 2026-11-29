#!/usr/bin/env python3
# Generates test/captures/dns_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the bounds of packet-dns.c: compression pointer
loops, EDNS options with odd lengths and A6 prefix lengths.

Every packet is built from scratch with struct; nothing comes from a real
network. A resolver (192.0.2.53) answers a client (192.0.2.1) over UDP.

  frame 1   16 answers whose names are pointers to a run of twenty 63
            octet labels that ends in a pointer back to its own start
  frame 2   an answer whose name is a pointer to itself
  frame 3   OPT with a KEY_TAG option of 3 octets, then a KEY_TAG option
            with the tag 0x2222
  frame 4   OPT with a CLIENT_SUBNET option of 2 octets, then a KEY_TAG
            option with the tag 0x3333
  frame 5   OPT with a COOKIE option of 5 octets, then a KEY_TAG option
            with the tag 0x4444
  frame 6   an A6 record with the prefix length 200
  frame 7   a valid A6 record (prefix length 120)

Usage: mkdns_robust.py <output directory>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

CLI = '192.0.2.1'
SRV = '192.0.2.53'
TYPE_A, TYPE_A6, TYPE_OPT = 1, 38, 41
O_CLIENT_SUBNET, O_COOKIE, O_KEY_TAG = 8, 10, 14


def header(an, ar=0):
    return struct.pack('>HHHHHH', 0x1234, 0x8180, 0, an, 0, ar)


def rr(name, rtype, rdata, rclass=1, ttl=60):
    return name + struct.pack('>HHIH', rtype, rclass, ttl, len(rdata)) + rdata


def opt_rr(options):
    """An OPT pseudo record (root name, UDP size 4096) with the options,
    each (code, data)."""
    rdata = b''.join(struct.pack('>HH', code, len(data)) + data for code, data in options)
    return rr(b'\x00', TYPE_OPT, rdata, rclass=4096, ttl=0)


def ptr_loop():
    """16 A answers named by a pointer to the label run R; R ends in a
    pointer to its own start."""
    n = 16
    r_off = 12 + n * 16
    ans = b''.join(rr(struct.pack('>H', 0xc000 | r_off), TYPE_A, bytes([192, 0, 2, 1]))
                   for _ in range(n))
    run = b''.join(b'\x3f' + b'a' * 63 for _ in range(20))
    return header(n) + ans + run + struct.pack('>H', 0xc000 | r_off)


def self_pointer():
    return header(1) + rr(struct.pack('>H', 0xc000 | 12), TYPE_A, bytes([192, 0, 2, 2]))


def key_tag_after(code, data, tag):
    return header(0, 1) + opt_rr([(code, data), (O_KEY_TAG, struct.pack('>H', tag))])


def main(outdir):
    msgs = [
        ptr_loop(),                                                              # 1
        self_pointer(),                                                          # 2
        header(0, 1) + opt_rr([(O_KEY_TAG, b'\x11\x11\xff'),
                               (O_KEY_TAG, b'\x22\x22')]),                       # 3
        key_tag_after(O_CLIENT_SUBNET, b'\x00\x01', 0x3333),                     # 4
        key_tag_after(O_COOKIE, b'\x01\x02\x03\x04\x05', 0x4444),                # 5
        header(1) + rr(b'\x01a\x07example\x03com\x00', TYPE_A6,
                       bytes([200]) + bytes(16)),                                # 6
        header(1) + rr(b'\x01a\x07example\x03com\x00', TYPE_A6,
                       bytes([120, 0x42]) + b'\x01p\x07example\x03com\x00'),     # 7
    ]
    frames = []
    for i, msg in enumerate(msgs):
        u = capgen.udp(msg, 53, 50053, SRV, CLI)
        ip = capgen.ipv4(u, 17, src=SRV, dst=CLI, ident=i + 1)
        frames.append(capgen.eth(ip, 0x0800, dst=capgen.MAC_A, src=capgen.MAC_B))
    capgen.write_pcap(os.path.join(outdir, 'dns-robust.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
