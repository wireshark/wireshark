#!/usr/bin/env python3
# swIPe nesting counter capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""swIPe: the nesting counter was raised before the IPv6 dissector was called and not
restored when IPv6 threw. tcp_dissect_pdus() (here reached through SSTP) catches the
exception and dissects the next PDU of the same frame, so after four such PDUs every
later swIPe header in the frame reported "swIPe nested too deeply" and its IPv6
payload was skipped.

Exported PDU for the dissector "sstp": one PDU run of a good SSTP data packet (PPP IP,
IPv4 protocol 53 = swIPe, IPv6 with no next header), four packets whose swIPe payload
is a truncated IPv6 header, and a last good packet. Both good packets must decode the
IPv6 header.

Usage: mkswipe_depth.py [<output directory>]

Writes swipe_depth_leak.pcap. Every packet is built here; nothing comes from a real
network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, ipv4, write_pcap


def swipe(inner):
    return struct.pack('>BBHI', 0, 8, 1, 1) + inner


def sstp_data(ppp):
    return struct.pack('>BBH', 0x10, 0, (4 + len(ppp)) & 0x0fff) + ppp


def main(out):
    ppp_ip = b'\xff\x03\x00\x21'
    bad = sstp_data(ppp_ip + ipv4(swipe(b'\x60\x00\x00\x00'), 53))      # IPv6 cut: throws
    ipv6 = struct.pack('>IHBB16s16s', 0x60000000, 0, 59, 64,
                       bytes.fromhex('20010db8000000000000000000000001'),
                       bytes.fromhex('20010db8000000000000000000000002'))   # no next header
    good = sstp_data(ppp_ip + ipv4(swipe(ipv6), 53))
    write_pcap(os.path.join(out, 'swipe_depth_leak.pcap'),
               [exported_pdu(good + bad * 4 + good, proto='sstp')],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
