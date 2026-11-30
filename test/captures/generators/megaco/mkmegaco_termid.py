#!/usr/bin/env python3
# Generates test/captures/megaco_termid_overlong_utf8.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic MEGACO capture: one Modify command whose TermID holds 100
overlong UTF-8 sequences (C1 81), which tvb_format_text() shortens.
Every packet is built here; nothing comes from a real network.

Usage: mkmegaco_termid.py <outdir>
Writes megaco_termid_overlong_utf8.pcap.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def frames():
    termid = b'a' + b'\xc1\x81' * 100
    msg = (b'MEGACO/1 [192.0.2.1]:2944\r\nTransaction = 1 {\r\n Context = 1 {\r\n'
           b'  Modify = ' + termid + b' {\r\n'
           b'   Media { LocalControl { Mode = SendReceive } }\r\n  }\r\n }\r\n}\r\n')
    udp = capgen.udp(msg, 2944, 2944, capgen.IP4_A, capgen.IP4_B)
    return [capgen.eth(capgen.ipv4(udp, 17), 0x0800)]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    capgen.write_pcap(os.path.join(out, 'megaco_termid_overlong_utf8.pcap'), frames())


if __name__ == '__main__':
    main()
