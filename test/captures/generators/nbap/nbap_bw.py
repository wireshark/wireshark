# NBAP PER builders for the HS-DSCH-RNTI cases of mknbap_robust.py
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bit writer and the NBAP messages with a FACH setup and an HS-DSCH MAC-d
flow addition on a chosen UDP port and address, for mknbap_robust.py."""
import struct


class BW:
    def __init__(self): self.bits = []
    def b(self, v, n):
        for i in range(n - 1, -1, -1): self.bits.append((v >> i) & 1)
        return self
    def align(self):
        while len(self.bits) % 8: self.bits.append(0)
        return self
    def octets(self, data):
        self.align()
        for c in data: self.b(c, 8)
        return self
    def u8(self, v): return self.octets(bytes([v]))
    def u16(self, v): return self.octets(struct.pack('>H', v))
    def open(self, inner):
        d = inner.get(); assert len(d) < 128
        self.align(); self.b(len(d), 8)
        return self.octets(d)
    def get(self):
        bits = self.bits + [0] * ((-len(self.bits)) % 8)
        return bytes(int(''.join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)) or b'\0'


def binding_id(port):
    return BW().b(0, 1).b(1, 2).octets(struct.pack('>H', port))


def tla(addr):
    return BW().b(0, 1).b(31, 8).octets(addr)


def fach_list(port, addr):
    w = BW()
    w.b(0, 3)                                  # 1 x FACH-ParametersItem-CTCH-SetupRqstFDD
    w.b(0, 1).b(1, 1)                          # ext, iE-Extensions present
    w.u8(1)                                    # commonTransportChannelID 1
    w.b(0, 1).b(0, 1)                          # TransportFormatSet: ext, no ext IEs
    w.b(0, 5)                                  # 1 dynamic part
    w.b(0, 1).b(0b10, 2)                       # ext, TB size present, no ext IEs
    w.u16(1).u16(168)                          # 1 TB of 168 bits
    w.b(0, 1).b(1, 1)                          # ModeDP notApplicable
    w.b(0, 1).b(0b00, 2)                       # semi-static: ext, no codingRate, no ext
    w.b(0, 1).b(0, 3)                          # TTI 10 ms
    w.b(0, 1).b(1, 2)                          # convolutional
    w.u8(100 - 1)                              # rate matching 100
    w.b(0, 1).b(4, 3)                          # CRC 24
    w.b(0, 1).b(1, 1)                          # ModeSSP notApplicable
    w.u16(10).u16(20).u16(350)                 # toAWS, toAWE, maxFACH-Power 0 dB
    w.u16(1)                                   # 2 extensions
    w.u16(102).b(1, 2).open(binding_id(port))
    w.u16(104).b(1, 2).open(tla(addr))
    return w


def macdflows_info(port, addr):
    w = BW()
    w.b(0, 1).b(0, 1).b(0, 3)
    w.b(0, 1).b(0b110, 3).b(0, 3)
    w.b(0, 1).b(0, 1).b(1, 4).b(0, 1).b(0, 1)
    w.b(0, 1).b(1, 2).octets(struct.pack(">H", port))
    w.b(0, 1).b(31, 8).octets(addr)
    w.b(0, 3).b(0, 1).b(0, 3).b(0, 3).b(0, 3).b(5, 4)
    w.b(0, 1).b(0, 4).b(0, 1).b(0, 3)
    w.b(0, 3).b(0, 1).b(0, 1).b(0, 3).b(0, 1).u16(335)
    w.b(0, 1).b(0, 1)
    return w


def msg(ies=(), exts=()):
    w = BW()
    w.b(0, 1).b(1 if exts else 0, 1)
    w.u16(len(ies))
    for i, v in ies: w.u16(i).b(0, 2).open(v)
    if exts:
        w.u16(len(exts) - 1)
        for i, v in exts: w.u16(i).b(1, 2).open(v)
    return w

def nbap_pdu(proc, ddmode, value):
    w = BW()
    w.b(0, 1).b(0, 2).u8(proc).b(0, 1).b(ddmode, 2).b(0, 2).b(0, 1).b(0, 1).b(1, 7)
    w.open(value)
    return w.get()

