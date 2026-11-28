#!/usr/bin/env python3
# BT SDP: continued responses, a length that wraps and repeated DID attributes
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Three cases of the BT SDP dissector that used to take unbounded time:

  - The search of a record for the ServiceClassIDList added 32 bit element
    lengths to an unsigned offset. An attribute ID element with the length
    0xFFFFFFFB brought the offset back to where it started and the loop
    never ended.
  - A Device ID record that repeats the Vendor ID, Product ID and Vendor ID
    Source attributes made the dissector look the values up by walking the
    record for every attribute (quadratic).
  - Every continued (partial) response rebuilt the whole attribute list
    received so far (quadratic in the number of continued responses).

Usage: mkbtsdp_limits.py [<output directory>]

Writes btsdp-limits.pcap (Bluetooth HCI H4 with pseudo-header, link type
201). After the HCI Connection Complete and the L2CAP connection to SDP:
  a  Service Search Attribute Response with the element length 0xFFFFFFFB
  b  a Service Search Attribute Request answered by a Device ID record of
     91 attributes (the Vendor ID is repeated, the last one wins) sent in
     four continued responses and a final one
  c  a record with a ServiceClassIDList of two UUIDs, in one response
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

import mkbtsdp as m  # noqa: E402


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    cap = m.Capture()
    cap.add(m.hci_conn_complete())
    m.l2cap_connect(cap, 0x0001, m.SDP_OUT, 1)
    s = m.Sdp(cap, m.SDP_OUT)

    # a: an "attribute ID" element with a 32 bit length of 0xFFFFFFFB
    bad = b'\x0f' + struct.pack('>I', 0xFFFFFFFB) + b'\x00\x02'
    s.ssa_req(m.pattern(0x1200), tid=1)
    s.ssa_rsp(bytes([0x35, len(bad)]) + bad, tid=1)

    # b: a Device ID record that repeats the DID attributes, in chunks
    pairs = [m.handle(0x00010020), m.cls(0x1200), (0x0205, m.u16(2))]
    for i in range(29):
        pairs += [(0x0201, m.u16(0x1000 + i)), (0x0202, m.u16(0xc52b)),
                  (0x0203, m.u16(0x0123))]
    pairs += [(0x0201, m.u16(0x046d))]
    lists = m.seq(m.record(*pairs), width=2)
    size = 128
    chunks = [lists[i:i + size] for i in range(0, len(lists), size)]
    state = b'\x01\x02'
    s.ssa_req(m.pattern(0x1200), tid=2)
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        if i:
            s.ssa_req(m.pattern(0x1200), state=state, tid=2)
        s.ssa_rsp(chunk, state=b'' if last else state, tid=2)

    # c: two service classes
    rec = m.record(m.handle(0x00010021), m.cls(0x1105, 0x1106), m.name('Two classes'))
    s.ssa_req(m.pattern(0x1200), tid=3)
    s.ssa_rsp(m.seq(rec, width=2), tid=3)

    m.write_pcap(os.path.join(out, 'btsdp-limits.pcap'), 201, cap.frames)


if __name__ == '__main__':
    main()
