# Minimal aligned PER writer for the NBAP robustness generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Minimal aligned-PER writer and the NBAP-PDU framing helpers of mknbap_robust.py."""
import struct


class PW:
    def __init__(self):
        self.bits = []

    def put(self, v, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((v >> i) & 1)
        return self

    def align(self):
        while len(self.bits) % 8:
            self.bits.append(0)
        return self

    def raw(self, data):
        for b in data:
            self.put(b, 8)
        return self

    def cint(self, v, lo, hi):
        r = hi - lo + 1
        v -= lo
        assert 0 <= v < r
        if r == 1:
            return self
        if r <= 255:
            return self.put(v, (r - 1).bit_length())
        if r == 256:
            self.align()
            return self.put(v, 8)
        if r <= 65536:
            self.align()
            return self.put(v, 16)
        raise ValueError

    def length(self, n):
        assert n < 16384
        self.align()
        if n < 128:
            return self.put(n, 8)
        return self.put(0x8000 | n, 16)

    def bytes(self):
        self.align()
        return bytes(int(''.join(map(str, self.bits[i:i + 8])), 2)
                     for i in range(0, len(self.bits), 8))


def open_type(w, inner):
    data = inner.bytes() or b'\0'
    w.length(len(data)).raw(data)


def ext_container(w, fields):
    """ProtocolExtensionContainer: SIZE (1..65535) OF {id, criticality, value}"""
    w.cint(len(fields), 1, 65535)
    for ie_id, inner in fields:
        w.cint(ie_id, 0, 65535)
        w.put(1, 2)                    # criticality ignore
        open_type(w, inner)


def ie_container(w, fields):
    """ProtocolIE-Container: SIZE (0..65535) OF {id, criticality, value}"""
    w.cint(len(fields), 0, 65535)
    for ie_id, inner in fields:
        w.cint(ie_id, 0, 65535)
        w.put(1, 2)
        open_type(w, inner)


def nbap_pdu(choice, proc, ddmode, msg, tid=1):
    w = PW()
    w.put(0, 1)                        # NBAP-PDU ext
    w.put(choice, 2)                   # 0 initiating, 1 successful
    w.cint(proc, 0, 255)               # procedureCode
    w.put(0, 1).put(ddmode, 2)         # ddMode (0 tdd, 1 fdd, 2 common)
    w.put(0, 2)                        # criticality reject
    w.put(0, 1)                        # messageDiscriminator common
    w.put(0, 1).cint(tid, 0, 127)      # shortTransActionId
    open_type(w, msg)
    return w.bytes()
