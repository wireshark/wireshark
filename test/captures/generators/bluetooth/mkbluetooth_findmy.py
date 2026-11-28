#!/usr/bin/env python3
# Apple Find My advertisements without a usable advertiser address
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Apple Find My continuity entries (length 25) whose advertiser address is
missing or is not a device address. The first six octets of the public key
are the advertiser address; the dissector used to dereference the stored
source address without checking it, which crashed for Exported PDUs (no
address) and read one octet past the string "host" for advertising data
sent by the host in an HCI command.

Usage: mkbluetooth_findmy.py [<output directory>]

Writes bluetooth-findmy.pcapng with four frames:
  1  Exported PDU for the "bluetooth.apple" dissector
  2  Exported PDU for the manufacturer company ID table, company 0x004c
  3  HCI command LE Set Advertising Data (source "host")
  4  LE Link Layer ADV_NONCONN_IND with a device address
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import Pcapng  # noqa: E402

LT_H4_PHDR = 201     # Bluetooth HCI H4 with a 4 octet direction
LT_EXP_PDU = 252     # Wireshark Exported PDU
LT_LE_LL = 251       # Bluetooth LE Link Layer

ADVERTISER = bytes.fromhex('c0ffee000003')

# Apple continuity entry: Find My (0x12), length 25: status, 22 octets of
# public key, the two upper key bits and the hint
APPLE = bytes([0x12, 25, 0x10]) + bytes(range(1, 23)) + bytes([0x01, 0x00])
# AD entry: manufacturer specific data of Apple (company ID 0x004c)
AD = bytes([1 + 2 + len(APPLE), 0xff]) + struct.pack('<H', 0x004c) + APPLE


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def exported_pdu_name(name):
    return tag(12, name.encode()) + tag(0, b'') + APPLE


def exported_pdu_table(table, value):
    return (tag(14, table.encode()) + tag(32, struct.pack('>I', value)) +
            tag(0, b'') + APPLE)


def set_adv_data():
    params = bytes([len(AD)]) + AD + b'\0' * (31 - len(AD))
    return struct.pack('>I', 0) + bytes([0x01]) + struct.pack('<HB', 0x2008, len(params)) + params


def crc24(pdu, state=0x555555):
    """The Link Layer CRC of an advertising channel PDU: x^24 + x^10 + x^9 +
    x^6 + x^4 + x^3 + x + 1, the bits of every octet taken least
    significant first, as in the Bluetooth Core Specification."""
    for byte in pdu:
        for i in range(8):
            feedback = ((state >> 23) & 1) ^ ((byte >> i) & 1)
            state = (state << 1) & 0xffffff
            if feedback:
                state ^= 0x00065b
    # the register is sent most significant bit first
    return int(format(state, '024b')[::-1], 2).to_bytes(3, 'little')


def adv_nonconn_ind():
    pdu = bytes([0x02, 6 + len(AD)]) + ADVERTISER[::-1] + AD
    return bytes.fromhex('d6be898e') + pdu + crc24(pdu)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    exp = w.interface(LT_EXP_PDU)
    h4 = w.interface(LT_H4_PHDR)
    ll = w.interface(LT_LE_LL)
    w.packet(exp, exported_pdu_name('bluetooth.apple'), ts=(1700000000, 0))
    w.packet(exp, exported_pdu_table('btcommon.eir_ad.manufacturer_company_id', 0x004c),
             ts=(1700000001, 0))
    w.packet(h4, set_adv_data(), ts=(1700000002, 0))
    w.packet(ll, adv_nonconn_ind(), ts=(1700000003, 0))
    w.write(os.path.join(out, 'bluetooth-findmy.pcapng'))


if __name__ == '__main__':
    main()
