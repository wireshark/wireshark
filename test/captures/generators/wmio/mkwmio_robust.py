#!/usr/bin/env python3
# Generates test/captures/wmio_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "WMIO: Decode each heap string
and method table once" (packet-wmio.c).

Two IWbemServices GetObject responses (DCE/RPC over TCP, found by the
heuristic):

- a class with 20 properties whose PropertyInfo heap references all name
  the same 100 byte heap string: every reference shows the same text;
- an object whose 4 methods point at 4 distinct objects that share one
  parent method table of 4 methods (named by one 100 byte string): the
  table is dissected once and shows "(methods already dissected)" for
  the objects after the first.

Usage: mkwmio_robust.py <output directory>
Writes wmio-robust.pcap. Every packet is built with struct; nothing
comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from dcomgen import (
    NULLREF,
    Heap,
    classpart,
    es,
    methodspart,
    minimal_class,
    objectblock,
    wmio,
)
from iwbem_gen import (
    UUID_IWBEMSERVICES,
    VER,
    getobject_request_plain,
    getobject_response_wmio,
)
from rpcgen import RPC, TCP, pcap

P = struct.pack


def conn(F, port, payload):
    t = TCP(F, port)
    r = RPC(t, UUID_IWBEMSERVICES, VER)
    r.bind()
    r.call(6, getobject_request_plain(), getobject_response_wmio(payload))
    t.fin()


def props(K, L):
    h = Heap()
    s = h.s('A' * L)
    pin = h.add(P('<IHII', 8, 0, 0, 0) + P('<I', 4))   # PropertyInfo, empty qualifier set
    cur = classpart(NULLREF, h, props=[(s, pin)] * K) + methodspart()
    return wmio(objectblock(0x01, minimal_class() + methodspart(), cur))


def rp_classpart(partlength=29):
    return P('<IBII', partlength, 0, 0xffffffff, 0) + P('<IIII', 4, 4, 0, 0)


def meth(CA, CB, L):
    # coordinates: 0 = WMIO signature
    blob = bytearray(P('<II', 0x12345678, 0))
    top = len(blob)                          # 8: flags
    A = top + 1 + 29                         # methodpart A
    heapA = A + 8 + 24 * CA + 4
    endA = heapA
    top_end = endA + 29 + 12
    X0 = top_end
    XS = 34
    TB = X0 + CA * XS
    heapB = TB + 8 + 24 * CB + 4
    strB = es('A' * L)
    lenB = 8 + 24 * CB + 4 + len(strB)
    R = TB + lenB
    D = R + 29 + 12
    # top object
    blob += b'\x01' + rp_classpart()
    blob += P('<IHH', 8 + 24 * CA + 4, CA, 0)
    for j in range(CA):
        blob += P('<IB3xIIii', NULLREF, 0, 0, 0, (X0 + j * XS) - heapA, D - heapA)
    blob += P('<I', 0)
    blob += rp_classpart() + P('<IHHI', 12, 0, 0, 0)
    assert len(blob) == X0
    for j in range(CA):
        x = X0 + j * XS
        blob += P('<IB', 0, 0x01) + rp_classpart(TB - (x + 5))
    assert len(blob) == TB
    blob += P('<IHH', lenB, CB, 0)
    for _ in range(CB):
        blob += P('<IB3xIIii', 0, 0, 0, 0, D - heapB, D - heapB)
    blob += P('<I', len(strB)) + strB
    assert len(blob) == R
    blob += rp_classpart() + P('<IHHI', 12, 0, 0, 0)
    blob += P('<IB', 5, 0)
    return bytes(blob)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    F = []
    conn(F, 50801, props(20, 100))
    conn(F, 50802, meth(4, 4, 100))
    pcap(os.path.join(out, 'wmio-robust.pcap'), F)


if __name__ == '__main__':
    main()
