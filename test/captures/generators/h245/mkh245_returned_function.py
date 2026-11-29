#!/usr/bin/env python3
# Generates test/captures/h245_returned_function.pcap
# (gzip it with "gzip -n" to commit)
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reproducer for the recursion limit of H.245 FunctionNotSupported.
returnedFunction, which carries a whole MultimediaSystemControlMessage:
one Exported PDU record for the h245dg dissector with 10 nested levels.
Usage: mkh245_returned_function.py <outdir>"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


class Bits:
    def __init__(self):
        self.b = []

    def put(self, val, n):
        for i in range(n - 1, -1, -1):
            self.b.append((val >> i) & 1)

    def align(self):
        while len(self.b) % 8:
            self.b.append(0)

    def raw(self, data):
        self.align()
        for c in data:
            self.put(c, 8)

    def length(self, n):
        self.align()
        if n < 128:
            self.put(n, 8)
        else:
            self.put(0x8000 | n, 16)

    def bytes(self):
        self.align()
        return bytes(int(''.join(map(str, self.b[i:i + 8])), 2) for i in range(0, len(self.b), 8))


def fns(inner):
    b = Bits()
    b.put(0, 1)                               # extension bit
    b.put(1 if inner is not None else 0, 1)   # returnedFunction present
    b.put(0, 1); b.put(0, 2)                  # cause: syntaxError
    if inner is not None:
        b.length(len(inner))
        b.raw(inner)
    return b.bytes()


def mscm(inner):
    b = Bits()
    b.put(0, 1); b.put(3, 2)                  # MSCM: indication
    b.put(1, 1)                               # IndicationMessage: extension alternative
    b.put(0, 1); b.put(4, 6)                  # functionNotSupported
    f = fns(inner)
    b.length(len(f))
    b.raw(f)
    return b.bytes()


def main(outdir):
    pdu = None
    for _ in range(10):
        pdu = mscm(pdu)
    rec = cg.exported_pdu(pdu, proto='h245dg')
    cg.write_pcap(os.path.join(outdir, 'h245_returned_function.pcap'), [rec],
                  linktype=cg.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
