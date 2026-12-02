# Tiny aligned-PER bit writer for the rc-v3 coverage generators.
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Tiny aligned-PER bit writer, mirroring what packet-per.c reads."""


class W:
    def __init__(self):
        self.bits = []

    def b(self, v, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((v >> i) & 1)
        return self

    def align(self):
        while len(self.bits) % 8:
            self.bits.append(0)
        return self

    def raw(self, data):
        self.align()
        for c in data:
            self.b(c, 8)
        return self

    def length(self, n):           # 10.9 aligned length determinant (< 16384)
        self.align()
        if n < 128:
            self.b(n, 8)
        else:
            self.b(0x8000 | n, 16)
        return self

    def bytes(self):
        self.align()
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            v = 0
            for x in self.bits[i:i + 8]:
                v = (v << 1) | x
            out.append(v)
        return bytes(out)

    # helpers
    def cint(self, v, lo, hi):     # constrained whole number, aligned variant, no extension
        rng = hi - lo + 1
        v -= lo
        if rng == 1:
            return self
        if rng <= 255:
            self.b(v, (rng - 1).bit_length())
        elif rng == 256:
            self.align().b(v, 8)
        elif rng <= 65536:
            self.align().b(v, 16)
        else:                      # 10.5.7.4 as packet-per.c reads it: 2 bits nbytes-1, align, bytes
            nb = max(1, (v.bit_length() + 7) // 8)
            self.b(nb - 1, 2).align().b(v, 8 * nb)
        return self

    def integer(self, v):          # unconstrained INTEGER, small non-negative v
        nb = max(1, (v.bit_length() + 8) // 8)
        self.length(nb).b(v, 8 * nb)
        return self

    def pstr(self, s, lo, hi, ext=True):  # PrintableString(SIZE(lo..hi[,...])), 8 bits/char aligned
        if ext:
            self.b(0, 1)
        self.cint(len(s), lo, hi)
        self.align()
        for c in s.encode():
            self.b(c, 8)
        return self
