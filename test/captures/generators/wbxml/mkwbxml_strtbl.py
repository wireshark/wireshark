#!/usr/bin/env python3
# Generates test/captures/wbxml_strtbl.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Small WBXML documents (Exported PDU naming the wbxml dissector) that
refer to the string table: valid references, an index outside the table, a
string that is not terminated inside the table and many references to one
long string.

Usage: mkwbxml_strtbl.py <outdir>
Writes wbxml-strtbl.pcap into the output directory. Everything is synthetic.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

import capgen

LITERAL, LITERAL_C, STR_T, END = 0x04, 0x44, 0x83, 0x01


def uintvar(v):
    out = [v & 0x7f]
    v >>= 7
    while v:
        out.insert(0, 0x80 | (v & 0x7f))
        v >>= 7
    return bytes(out)


def doc(strtbl, body):
    # version 1.3, unknown public id 1, charset UTF-8, string table, body
    return bytes([0x03, 0x01, 0x6a]) + uintvar(len(strtbl)) + strtbl + body


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    docs = []
    # 1: valid references: element "hello" (index 0) with the content
    # "world" (STR_T index 6)
    docs.append(doc(b'hello\x00world\x00',
                    bytes([LITERAL_C, 0, STR_T, 6, END])))
    # 2: LITERAL with an index outside the string table (the table is 12
    # octets, the index is 200) and a STR_T with the index 12
    docs.append(doc(b'hello\x00world\x00',
                    bytes([LITERAL_C, 0x81, 0x48, STR_T, 12, END])))
    # 3: the table "abcd" has no NUL; the octets after it do: the name ends
    # at the end of the table, not at the next NUL in the packet
    docs.append(doc(b'abcd', bytes([LITERAL_C, 0, STR_T, 0, END, 0x03]) + b'tail\x00'))
    # 4: many references to one long string: more bytes would be copied than
    # the budget of the document allows
    longstr = b'A' * 300 + b'\x00'
    docs.append(doc(longstr, bytes([LITERAL, 0]) * 150))
    # 5: valid again, to see that the budget is per document
    docs.append(doc(b'hello\x00world\x00', bytes([LITERAL_C, 0, STR_T, 6, END])))
    frames = [capgen.exported_pdu(d, proto='wbxml') for d in docs]
    capgen.write_pcap(os.path.join(out, 'wbxml-strtbl.pcap'), frames,
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    print(f'wbxml-strtbl.pcap: {len(frames)} frames')


if __name__ == '__main__':
    main()
