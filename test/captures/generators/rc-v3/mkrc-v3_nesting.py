#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the synthetic E2SM-RC v3 capture rc-v3-nesting.pcapng (committed as
# test/captures/rc-v3_nesting.pcapng.gz).
#
# Frame 1: Exported PDU for "e2ap" with an E2setupRequest whose RANfunction
# definition (ORAN-E2SM-RC) nests RANParameter-Definition 4 levels deep
# (decoded completely). Frame 2: the same with 20 levels, more than the 8
# the dissector follows.
# Frame 3 (second interface): Ethernet/IPv4/SCTP with 16 DATA chunks
# (PPID 70, E2AP), each nesting 7 levels and ending where the innermost item
# announces one more level, so that the dissection of each chunk throws. The
# exception must not leave the nesting depth raised for the next chunk: with
# a leak the 16 chunks together would pass the depth limit (the reproducer
# of "E2SM-RC v3: Bound the nesting of RANParameter types").
# aperbits.py is a small bit writer for aligned PER.
# Usage: mkrc-v3_nesting.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg
from aperbits import W


def per_len(n):
    assert n < 16384
    if n < 128:
        return bytes([n])
    return bytes([0x80 | (n >> 8), n & 0xff])


def param_def(w, depth, truncated):
    # RANParameter-Definition: ext 0; Choice: ext 0, index 1 (choiceSTRUCTURE)
    w.b(0, 1).b(0, 1).b(1, 1)
    # Choice-STRUCTURE: ext 0; ranParameter-STRUCTURE SIZE(1..65535): 1 item
    w.b(0, 1).cint(1, 1, 65535)
    # STRUCTURE-Item: ext 0, optional ranParameter-Definition present?
    w.b(0, 1).b(1 if (depth > 0 or truncated) else 0, 1)
    w.b(0, 1).cint(1, 1, 4294967295)     # ranParameter-ID = 1
    w.pstr('p', 1, 150)                   # ranParameter-name
    if depth > 0:
        param_def(w, depth - 1, truncated)


def ran_function_item(levels, truncated=False):
    w = W()
    w.b(0, 1).b(0b01000, 5)               # ext 0; only Report present
    w.b(0, 1).b(0, 1)                     # RANfunction-Name: ext 0, Instance absent
    w.pstr('ORAN-E2SM-RC', 1, 150)
    w.pstr('1.3.6.1.4.1.53148.1.1.2.3', 1, 1000)
    w.pstr('RC', 1, 150)
    w.b(0, 1).cint(1, 1, 63)              # Report: ext 0; ric-ReportStyle-List: 1
    w.b(0, 1).b(1, 1)                     # Report-Item: ext 0; ran-ReportParameters-List present
    w.integer(1).pstr('s', 1, 150).integer(1).integer(1).integer(1).integer(1)
    w.cint(1, 1, 65535)                   # ran-ReportParameters-List: 1 item
    w.b(1, 1)                             # Report-RANParameter-Item: ext 1
    w.b(0, 1).cint(1, 1, 4294967295)      # ranParameter-ID
    w.pstr('p', 1, 150)                   # ranParameter-name
    w.b(0, 1).b(0, 6).b(1, 1)             # 1 extension, present
    d = W()
    param_def(d, levels, truncated)
    dbytes = d.bytes()
    w.length(len(dbytes)).raw(dbytes)
    fundef = w.bytes()
    # E2AP RANfunction-Item: ext 0; ranFunctionID; definition; revision; OID
    it = W()
    it.b(0, 1).cint(1, 0, 4095).length(len(fundef)).raw(fundef).cint(1, 0, 4095)
    it.pstr('1.3.6.1.4.1.53148.1.1.2.3', 1, 1000)
    return it.bytes()


def e2setup_request(item):
    # E2setup(1) -> E2setupRequest -> RANfunctionsAdded(10) -> RANfunctions-List
    # (1) -> ProtocolIE-SingleContainer id-RANfunction-Item(8)
    single = struct.pack('>H', 8) + b'\x00' + per_len(len(item)) + item
    lst = b'\x00' + single
    ie = struct.pack('>H', 10) + b'\x00' + per_len(len(lst)) + lst
    req = b'\x00' + b'\x00\x01' + ie
    return b'\x00' + b'\x01' + b'\x00' + per_len(len(req)) + req


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    sys.setrecursionlimit(10000)
    w = cg.Pcapng()
    upper = w.interface(cg.LINKTYPE_WIRESHARK_UPPER_PDU)
    ether = w.interface(cg.LINKTYPE_ETHERNET)
    for i, n in enumerate((4, 20)):
        w.packet(upper, cg.exported_pdu(e2setup_request(ran_function_item(n)), proto='e2ap'),
                 ts=cg.ts_seconds(i))
    pdu = e2setup_request(ran_function_item(7, truncated=True))
    chunks = b''.join(cg.sctp_data(pdu, n + 1, 70, ssn=n) for n in range(16))
    sctp = cg.sctp(chunks, 37464, 37464, 1)
    w.packet(ether, cg.eth(cg.ipv4(sctp, 132, '192.0.2.1', '192.0.2.2'), 0x0800),
             ts=cg.ts_seconds(2))
    w.write(os.path.join(outdir, 'rc-v3-nesting.pcapng'))


main()
