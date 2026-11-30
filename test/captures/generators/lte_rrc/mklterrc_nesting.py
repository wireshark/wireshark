#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for lterrc_nr_mrdc_nesting.pcap (committed as
test/captures/lterrc_nr_mrdc_nesting.pcap.gz).

Usage: mklterrc_nesting.py <outdir>

LTE UL-DCCH ULInformationTransferMRDC-r15 carries an NR UL-DCCH message, and
NR ULInformationTransferMRDC carries an LTE UL-DCCH message, so the two can be
nested into each other. Each frame is an Exported PDU naming "lte_rrc.ul_dcch".
Frame 1 nests 3 cycles (3 LTE to NR levels, within the limit), frame 2 nests 10 cycles
(10 LTE to NR levels, beyond the limit of 8).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


class Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def octets(self, data):
        n = len(data)
        if n < 128:
            self.put(n, 8)
        else:
            assert n < 16384
            self.put(0x8000 | n, 16)
        for b in data:
            self.put(b, 8)

    def tobytes(self):
        b = self.bits + [0] * ((-len(self.bits)) % 8)
        return bytes(int(''.join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8))


def lte_ul_dcch(nr_payload):
    w = Bits()
    w.put(1, 1)      # messageClassExtension
    w.put(0, 1)      # c2
    w.put(7, 4)      # ulInformationTransferMRDC-r15
    w.put(0, 1)      # criticalExtensions: c1
    w.put(0, 2)      # ulInformationTransferMRDC-r15
    if nr_payload is None:
        w.put(0, 3)
    else:
        w.put(0b100, 3)  # ul-DCCH-MessageNR-r15 present
        w.octets(nr_payload)
    return w.tobytes()


def nr_ul_dcch(lte_payload):
    w = Bits()
    w.put(0, 1)      # c1
    w.put(13, 4)     # ulInformationTransferMRDC
    w.put(0, 1)      # criticalExtensions: c1
    w.put(0, 2)      # ulInformationTransferMRDC
    w.put(0b0100, 4)  # ul-DCCH-MessageEUTRA present
    w.octets(lte_payload)
    return w.tobytes()


def build(cycles):
    pdu = lte_ul_dcch(None)
    for _ in range(cycles):
        pdu = lte_ul_dcch(nr_ul_dcch(pdu))
    return pdu


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [capgen.exported_pdu(build(c), proto='lte_rrc.ul_dcch') for c in (3, 10)]
    capgen.write_pcap(os.path.join(outdir, 'lterrc_nr_mrdc_nesting.pcap'), frames, linktype=252)


if __name__ == '__main__':
    main()
