#!/usr/bin/env python3
# UCP IRA string and LEN capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""UCP: IRA strings (hex text of 7-bit characters) with bad hex pairs, and a
LEN field that is not made of digits.

ucp_handle_IRAstring() skipped each pair of characters that is not hex by
calling tvb_get_string_bytes() again on the rest of the field, which
copies the whole rest each time: quadratic work in the field length. The
five LEN characters were not checked to be digits either, so 'D0000'
made PDUs of about 2 MB acceptable.

UCP has no registered port; it is found by the TCP heuristic dissector
"ucp_tcp", so every frame uses its own connection.

  1  OT 60 session management, PWD "414243" (ABC)
  2  the same, PWD "4142" + 1500 pairs "ZZ" + "43" + odd last character
  3  the same, PWD of 1500 pairs "ZZ" (no valid pair at all)
  4  LEN "D0000" in a PDU whose real length is short: not UCP

Usage: mkucp_irastring.py [<output directory>]

Writes ucp_irastring.pcap. Every packet is built here; nothing comes from a
real network.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, tcp, write_pcap

SRC, DST = '192.0.2.1', '192.0.2.2'


def pdu(pwd, lenfield=None):
    """<STX>TRN/LEN/O/60/OAdC/OTON/ONPI/STYP/PWD/NPWD/VERS/.../CS<ETX>"""
    body = '/' + '/' * 4 + pwd + '/' + '/' * 8
    total = len('01/00000/O/60' + body) + 2
    h = '01/' + (lenfield or f'{total:05d}') + '/O/60' + body
    cs = sum(h.encode()) & 0xff
    return b'\x02' + h.encode() + (f'{cs:02X}').encode() + b'\x03'


def main(out):
    pdus = [pdu('414243'),
            pdu('4142' + 'ZZ' * 1500 + '43' + 'Z'),
            pdu('ZZ' * 1500),
            pdu('41', lenfield='D0000')]
    frames = []
    for i, p in enumerate(pdus):
        seg = tcp(p, 40001 + i, 40101 + i, seq=1000, ack=1, src=SRC, dst=DST)
        frames.append(eth(ipv4(seg, 6, SRC, DST, ident=i + 1), 0x0800))
    write_pcap(os.path.join(out, 'ucp_irastring.pcap'), frames)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
