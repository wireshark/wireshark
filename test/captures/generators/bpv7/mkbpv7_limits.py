#!/usr/bin/env python3
# BPv7 bundles that used to cost quadratic time, and EID dissector table calls
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""BPv7 (RFC 9171) frames, all Exported PDUs, for the limits in
epan/dissectors/packet-bpv7.c:

  1-2      the "bpv7.eid" dissector table (dtn and ipn schemes) called without
           the EID context the BPv7 dissector passes: an assertion on packet
           data before the fix
  3-5      blocks of a type that has a limit (payload, hop count) beyond the
           limit, and many blocks of a type without one
  6-125    the same bundle 120 times (retransmissions)
  126-230  105 status reports about that bundle

The duplicate block check and the retransmission and status report
references used to walk lists that grow with the number of blocks, frames
and reports; the references are now limited to 100 per bundle.

Usage: mkbpv7_limits.py [<output directory>]

Writes bpv7-limits.pcap (LINKTYPE_WIRESHARK_UPPER_PDU). Every packet is
built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

from capgen import write_pcap  # noqa: E402
from mkbpv7 import (arr, bundle, canonical, eid_ipn, primary, status_info,  # noqa: E402
                    status_report, u, ADMIN)

LT_EXP_PDU = 252

SUBJECT_SRC = eid_ipn(1, 1)
SUBJECT_TS = (1000, 1)


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def to_dissector(name, payload):
    return tag(12, name.encode()) + tag(0, b'') + payload


def to_table(table, value, payload):
    return tag(14, table.encode()) + tag(32, struct.pack('>I', value)) + tag(0, b'') + payload


def bundle_with_blocks(ts, blocks):
    return bundle(primary(src=eid_ipn(3, 1), ts=ts, crc=0), *blocks)


def frames():
    f = []
    # The EID tables: dtn:none and ipn:1.2
    f.append(to_table('bpv7.eid', 1, bytes([0x00])))
    f.append(to_table('bpv7.eid', 2, bytes([0x82, 0x01, 0x02])))
    # Two payload blocks (limit 1) and three hop count blocks (limit 1)
    f.append(to_dissector('bpv7', bundle_with_blocks((2000, 1), [
        canonical(1, 1, b'one'), canonical(1, 2, b'two')])))
    f.append(to_dissector('bpv7', bundle_with_blocks((2000, 2), [
        canonical(10, 2, arr(u(30), u(3))), canonical(10, 3, arr(u(30), u(4))),
        canonical(10, 4, arr(u(30), u(5))), canonical(1, 1, b'payload')])))
    # 300 blocks of a type without a limit
    f.append(to_dissector('bpv7', bundle_with_blocks((2000, 3), [
        canonical(20, n, b'') for n in range(2, 302)] + [canonical(1, 1, b'payload')])))
    # The same bundle 120 times, then status reports about it
    subject = bundle(primary(src=SUBJECT_SRC, ts=SUBJECT_TS, crc=0), canonical(1, 1, b'subject'))
    f.extend(to_dissector('bpv7', subject) for _ in range(120))
    for n in range(105):
        report = status_report(status_info((True, 100 + n)), 0, SUBJECT_SRC, SUBJECT_TS)
        f.append(to_dissector('bpv7', bundle(
            primary(flags=ADMIN, src=eid_ipn(2, 0), dst=eid_ipn(1, 0), rep=eid_ipn(2, 0),
                    ts=(3000 + n, 0), crc=0),
            canonical(1, 1, report))))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'bpv7-limits.pcap'), frames(), linktype=LT_EXP_PDU)


if __name__ == '__main__':
    main()
