#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the synthetic RANAP capture ranap-nesting.pcap (committed as
# test/captures/ranap_nesting.pcap.gz).
#
# Exported PDU frames for the "ranap" dissector. A RAB-Assignment Request
# carries an IE of type RAB-IE-ContainerList (id-RAB-DataVolumeReportList,
# 31) whose container holds an IE with the same id, and so on. Frame 1 nests
# 4 levels (decoded completely), frame 2 nests 20 levels, more than the
# 8 the dissector follows (the reproducer of "RANAP: Bound IE nesting and
# restore state after exceptions"); frame 3 has 4 levels again and shows
# that the state of frame 2 does not leak.
# Usage: mkranap_nesting.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg

IE_ID = 31      # id-RAB-DataVolumeReportList -> RAB-IE-ContainerList


def per_len(n):
    """Aligned PER length determinant (n < 16384)."""
    assert n < 16384
    if n < 128:
        return bytes([n])
    return bytes([0x80 | (n >> 8), n & 0xff])


def ranap_pdu(levels):
    # innermost: RAB-IE-ContainerList with 1 container holding 0 IEs
    inner = b'\x00' + b'\x00\x00'
    for _ in range(levels):
        field = struct.pack('>H', IE_ID) + b'\x00' + per_len(len(inner)) + inner
        container = b'\x00\x01' + field                      # ProtocolIE-Container: 1 IE
        inner = b'\x00' + container                          # RAB-IE-ContainerList: count 1
    field = struct.pack('>H', IE_ID) + b'\x00' + per_len(len(inner)) + inner
    value = b'\x00' + b'\x00\x01' + field
    # RANAP-PDU: initiatingMessage, procedureCode 0 (RAB-Assignment), reject
    return b'\x00' + b'\x00' + b'\x00' + per_len(len(value)) + value


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [cg.exported_pdu(ranap_pdu(n), proto='ranap') for n in (4, 20, 4)]
    cg.write_pcap(os.path.join(outdir, 'ranap-nesting.pcap'), frames,
                  linktype=cg.LINKTYPE_WIRESHARK_UPPER_PDU)


main()
