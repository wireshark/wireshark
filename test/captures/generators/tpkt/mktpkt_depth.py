#!/usr/bin/env python3
# Generates test/captures/tpkt_depth.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the TPKT dissection depth capture (nothing comes from a network).

    python3 mktpkt_depth.py <outdir>

writes tpkt-depth.pcapng with two interfaces:

- Ethernet, frame 1: one TCP segment to port 102 (192.0.2.1 to
  198.51.100.1) with seven TPKT PDUs, each a COTP DT with an MMS
  unconfirmed-PDU. Six of them nest Data arrays 50 levels deep and end in a
  visible-string that claims bytes it does not have (the dissector throws);
  the last one is valid;
- Exported PDU (H.245), frame 2: six TPKT PDUs that nest MultiplexElement
  40 levels deep and end early, then a valid MasterSlaveDetermination.

Every PDU of a segment must start at the depth the TPKT layer had.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

NESTED, THROWING = 50, 6
CLI, SRV = '192.0.2.1', '198.51.100.1'


def blen(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82]) + struct.pack('!H', n)


def tlv(tag, val):
    return bytes([tag]) + blen(len(val)) + val


def mms(depth, inner):
    data = inner
    for _ in range(depth):
        data = tlv(0xa1, data)                           # Data.array
    report = tlv(0xa1, tlv(0x80, b'x')) + tlv(0xa0, data)    # variableListName, listOfAccessResult
    return tlv(0xa3, tlv(0xa0, report))                  # unconfirmed-PDU, informationReport


def tpkt(pdu, cotp=b'\x02\xf0\x80'):
    return struct.pack('!BBH', 3, 0, 4 + len(cotp) + len(pdu)) + cotp + pdu


class Bits:
    def __init__(self):
        self.b = []

    def put(self, value, n):
        for i in range(n - 1, -1, -1):
            self.b.append((value >> i) & 1)

    def align(self):
        while len(self.b) % 8:
            self.b.append(0)

    def bytes(self):
        self.align()
        return bytes(int(''.join(map(str, self.b[i:i + 8])), 2) for i in range(0, len(self.b), 8))


def h245_nested(depth):
    w = Bits()
    w.put(0, 1); w.put(0, 2)        # MultimediaSystemControlMessage: ext 0, request
    w.put(0, 1); w.put(6, 4)        # RequestMessage: ext 0, multiplexEntrySend
    w.put(0, 1)                     # MultiplexEntrySend: extension bit
    w.align(); w.put(1, 8)          # sequenceNumber
    w.put(0, 4)                     # one descriptor
    w.put(1, 1)                     # elementList present
    w.put(0, 4)                     # multiplexTableEntryNumber 1
    w.align(); w.put(0, 8)          # one element
    for _ in range(depth):          # MultiplexElement.type = subElementList of 2
        w.put(1, 1); w.put(0, 8)
    return w.bytes()                # the data ends here


def h245_msd():
    w = Bits()
    w.put(0, 1); w.put(0, 2)        # request
    w.put(0, 1); w.put(1, 4)        # RequestMessage: masterSlaveDetermination
    w.put(0, 1)                     # MasterSlaveDetermination: extension bit
    w.align(); w.put(50, 8)         # terminalType
    w.put(2, 2); w.align(); w.put(0x123456, 24)  # statusDeterminationNumber: 3 octets
    return w.bytes()


def build():
    flow = capgen.TcpFlow(40000, 102, src=CLI, dst=SRV, checksum=True)
    payload = b''.join(tpkt(mms(NESTED, bytes.fromhex('8a05'))) for _ in range(THROWING))
    payload += tpkt(mms(1, bytes.fromhex('8a0568656c6c6f')))
    eth_frame = flow.send(payload)
    pdus = b''.join(tpkt(h245_nested(40), cotp=b'') for _ in range(THROWING)) + tpkt(h245_msd(), cotp=b'')
    epdu = capgen.exported_pdu(pdus, proto='h245')
    return eth_frame, epdu


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    eth_frame, epdu = build()
    w = capgen.Pcapng()
    eth = w.interface(capgen.LINKTYPE_ETHERNET)
    exp = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    w.packet(eth, eth_frame, ts=capgen.ts_seconds(0))
    w.packet(exp, epdu, ts=capgen.ts_seconds(1))
    w.write(os.path.join(out, 'tpkt-depth.pcapng'))


if __name__ == '__main__':
    main()
