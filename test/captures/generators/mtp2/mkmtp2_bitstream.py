#!/usr/bin/env python3
# Generates test/captures/mtp2_bitstream.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the MTP2 bit stream capture. Usage: mkmtp2_bitstream.py <outdir>
Exported PDU frames (LINKTYPE_WIRESHARK_UPPER_PDU) hand the payload to the
dissector "mtp2_bitstream":
  frame 1  a flag and 6000 zero octets without a closing flag, which the
           dissector has to de-stuff in one buffer
  frame 2  a flag, an MSU, a flag, a FISU and a closing flag
Everything is synthetic."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.dont_write_bytecode = True
import capgen  # noqa: E402


def sltm(dpc, opc, sls, pattern):
    """MTP3 signalling link test message (SI 1)."""
    rl = dpc | opc << 14 | sls << 28
    return bytes([0x01]) + struct.pack('<I', rl) + bytes([0x11, min(len(pattern), 15) << 4]) + pattern


def su(bsn, fsn, li, payload=b''):
    return bytes([bsn, fsn, li & 0x3f]) + payload


class Bits:
    def __init__(self):
        self.bits = []

    def flag(self):
        self.bits += [0, 1, 1, 1, 1, 1, 1, 0]

    def data(self, bs):
        ones = 0
        for byte in bs:
            for k in range(8):                 # LSB first (HDLC order)
                b = (byte >> k) & 1
                self.bits.append(b)
                ones = ones + 1 if b else 0
                if ones == 5:
                    self.bits.append(0)
                    ones = 0

    def bytes_(self):
        b = list(self.bits)
        while len(b) % 8:
            b.append(0)
        out = bytearray()
        for i in range(0, len(b), 8):
            v = 0
            for k in range(8):
                v = v << 1 | b[i + k]           # MSB first on the wire
            out.append(v)
        return bytes(out)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    pdus = [b'\x7e' + bytes(6000)]
    bits = Bits()
    bits.flag()
    mtp3 = sltm(100, 200, 3, b'BITSTREAM-01')
    bits.data(su(1, 1, len(mtp3), mtp3))      # MSU
    bits.flag()
    bits.data(su(1, 1, 0))                    # FISU
    bits.flag()
    pdus.append(bits.bytes_())
    frames = [capgen.exported_pdu(p, proto='mtp2_bitstream') for p in pdus]
    capgen.write_pcap(os.path.join(out, 'mtp2_bitstream.pcap'), frames,
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
