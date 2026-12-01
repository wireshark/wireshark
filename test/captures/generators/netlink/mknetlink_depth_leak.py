#!/usr/bin/env python3
# Netlink: attribute nesting depth after an exception
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Netlink attribute nesting depth restored after an exception. The
attribute dissector raised the dissection depth once per nesting level
and lowered it only on a normal return. An exception inside a nested
attribute (here an NL80211_ATTR_CIPHER_SUITES attribute of one byte, whose
u32 is read past the end) leaked up to 32 levels. rpcap catches the
exception for each captured packet and goes on with the next one, so 20
captured packets in one TCP segment pushed the depth past the limit and
tshark aborted ("Netlink: Restore the dissection depth when an attribute
throws").

Usage: mknetlink_depth_leak.py [<output directory>]

Writes netlink-depth-leak.pcap: rpcap over TCP (192.0.2.1:40002 to
192.0.2.2:40001, 40002 is the rpcap server port):
  1  the OPEN reply announcing link type 253 (netlink)
  2  20 PACKET messages in one segment; each holds a generic netlink
     NEWFAMILY message that maps family 0x20 to nl80211, and an nl80211
     message with 31 levels of nested attributes ending in the short
     CIPHER_SUITES attribute
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import eth, ipv4, tcp, write_pcap  # noqa: E402

NPDU = 20
NL80211_ATTR_CIPHER_SUITES = 57
NL80211_ATTR_IFTYPE_EXT_CAPA = 230
NLA_F_NESTED = 0x8000
SRV = '192.0.2.1'
CLI = '192.0.2.2'


def attr(t, d, pad=True):
    a = struct.pack('<HH', 4 + len(d), t) + d
    if pad:
        a += bytes((4 - len(a) % 4) % 4)
    return a


def nlmsg(t, p):
    return struct.pack('<IHHII', 16 + len(p), t, 0, 1, 0) + p


def netlink_packet():
    cooked = struct.pack('>HHH8sH', 4, 824, 0, bytes(8), 16)  # protocol generic
    ctrl = nlmsg(0x10, struct.pack('<BBH', 1, 2, 0) +
                 attr(1, struct.pack('<H', 0x20)) + attr(2, b'nl80211\0'))
    inner = attr(NL80211_ATTR_CIPHER_SUITES, b'\x01', pad=False)
    for _ in range(31):
        inner = attr(NL80211_ATTR_IFTYPE_EXT_CAPA | NLA_F_NESTED, inner, pad=False)
    nl = nlmsg(0x20, struct.pack('<BBH', 1, 1, 0) + inner)
    return cooked + ctrl + nl


def rpcap(msg_type, payload):
    return struct.pack('>BBHI', 0, msg_type, 0, len(payload)) + payload


def rpcap_packet(data, n):
    hdr = struct.pack('>IIIII', 1700000000, 0, len(data), len(data), n)
    return rpcap(7, hdr + data)


def frame(seq, payload):
    seg = tcp(payload, 40002, 40001, seq=seq, ack=5000, src=SRV, dst=CLI)
    return eth(ipv4(seg, 6, src=SRV, dst=CLI), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    open_reply = rpcap(0x83, struct.pack('>Ii', 253, 0))
    seg = b''.join(rpcap_packet(netlink_packet(), i + 1) for i in range(NPDU))
    frames = [frame(1000, open_reply), frame(1000 + len(open_reply), seg)]
    write_pcap(os.path.join(outdir, 'netlink-depth-leak.pcap'), frames)


main()
