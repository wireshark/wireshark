#!/usr/bin/env python3
# Generates test/captures/pim_register_depth.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# PIM Registers inside rpcap packets: four Registers whose encapsulated
# packet is a truncated PIM message (the nested dissection throws), then one
# Register with a valid UDP packet. rpcap goes on after each exception in the
# same frame, so the last Register must still be decoded.
# usage: mkpim_register_depth.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, inet_checksum, tcp, udp, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
A, B = '198.51.100.1', '198.51.100.2'


def pim_register(inner):
    hdr = bytes([0x21, 0, 0, 0]) + struct.pack('!I', 0)
    # the Register checksum covers the PIM header and the flags word only
    return hdr[:2] + struct.pack('!H', inet_checksum(hdr)) + hdr[4:] + inner


def captured(inner):
    return eth(ipv4(pim_register(inner), 103), 0x0800)


def rpcap(msg_type, payload):
    return struct.pack('>BBHI', 0, msg_type, 0, len(payload)) + payload


def rpcap_packet(data, n):
    return rpcap(7, struct.pack('>IIIII', 1700000000, 0, len(data), len(data), n) + data)


bad = ipv4(b'\x21', 103, A, B)         # PIM with a 1 byte payload
good = ipv4(udp(b'abcd', 1000, 2000), 17, A, B)
pkts = [captured(bad) for _ in range(4)] + [captured(good)]
open_reply = rpcap(0x83, struct.pack('>Ii', 1, 0))
seg = b''.join(rpcap_packet(p, i + 1) for i, p in enumerate(pkts))
frames = [eth(ipv4(tcp(open_reply, 40002, 40001, 1000, 5000), 6), 0x0800),
          eth(ipv4(tcp(seg, 40002, 40001, 1000 + len(open_reply), 5000), 6), 0x0800)]
path = os.path.join(out, 'pim_register_depth.pcap')
write_pcap(path, frames)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
