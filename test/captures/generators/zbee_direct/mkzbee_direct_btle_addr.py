#!/usr/bin/env python3
# Generates test/captures/zbee_direct_btle_addr.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic encrypted ZigBee Direct frames, with and without a BLE address.

usage: mkzbee_direct_btle_addr.py [outdir]

Needs the Python "cryptography" package (AES-CCM).  Writes
zbee_direct_btle_addr.pcapng.gz (gzip of the pcapng, no timestamp in the
gzip header; AES-CCM is deterministic).  The ZigBee Direct frames are
encrypted with a made-up network key that frame 1 (an APS Transport-Key
frame over IEEE 802.15.4) carries in the clear:
  2-6    Bluetooth LE link layer frames (no connection setup seen, so the
         dissector has no source address): ATT handle discovery, Dump
         Info "encryption on", and a Commissioning Status notification
         encrypted for the address 02:11:22:33:44:55
  7-15   the same over HCI/ATT with an HCI Connection Complete event for
         that address: the notification decrypts
Nothing is captured.
"""
import gzip
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from zbeelib import (
    BDADDR,
    CH_DUMP,
    CH_STATUS,
    EUI_A,
    EUI_B,
    HANDLES,
    LT_BLUETOOTH_H4_PHDR,
    LT_IEEE802_15_4_NOFCS,
    H,
    Pcapng,
    att_find_info,
    att_mtu,
    att_notify,
    hci_conn_complete,
    nwk,
    tlv,
    transport_key,
    wpan_data,
)

LT_BTLE_LL = 251
AA = 0x50654a3c          # some data channel access address (not 0x8e89bed6)
KEY = b'ws-test-key-zbd1'
# Commissioning service UUID as it is stored in the dissector (little endian)
SERV_COMM = bytes([0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80,
                   0x00, 0x10, 0x00, 0x00, 0xf7, 0xff, 0x00, 0x00])


def encrypted_status(counter):
    """Commissioning Status value: counter, CCM* of a device type TLV."""
    mac = bytes(BDADDR[::-1])                        # 02:11:22:33:44:55
    ieee_addr = bytes([mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]])
    nonce = ieee_addr + struct.pack('<I', counter) + b'\x05'
    aad = SERV_COMM[::-1] + b'\x00' + CH_STATUS[::-1] + b'\x00'
    return struct.pack('<I', counter) + AESCCM(KEY, tag_length=4).encrypt(nonce, tlv(5, b'\x01'), aad)


def btle_att(att):
    l2 = struct.pack('<HH', len(att), 0x0004) + att
    return struct.pack('<I', AA) + bytes([0x02, len(l2)]) + l2 + b'\x00\x00\x00'   # CRC unchecked


def find_info(pairs):
    return b'\x05\x02' + b''.join(struct.pack('<H', h) + u for h, u in pairs)


def build():
    p = Pcapng()
    BT, WP = LT_BLUETOOTH_H4_PHDR, LT_IEEE802_15_4_NOFCS
    p.add(WP, wpan_data(nwk(transport_key(KEY, dst64=EUI_B, src64=EUI_A, counter=1),
                            src=0x0000, dst=0x1234, ext_src=EUI_A, seq=1),
                        seq=1, src=0x0000, dst=0x1234))
    p.add(LT_BTLE_LL, btle_att(find_info(HANDLES[:5])))
    p.add(LT_BTLE_LL, btle_att(find_info(HANDLES[5:10])))
    p.add(LT_BTLE_LL, btle_att(b'\x1b' + struct.pack('<H', H[CH_DUMP]) + b'\x02\x01'))
    p.add(LT_BTLE_LL, btle_att(b'\x1b' + struct.pack('<H', H[CH_STATUS]) + encrypted_status(1)))
    p.add(LT_BTLE_LL, btle_att(b'\x1b' + struct.pack('<H', H[CH_STATUS]) + encrypted_status(2)))
    p.add(BT, hci_conn_complete())
    p.add(BT, att_mtu(517, 0))
    p.add(BT, att_mtu(517, 1))
    for i in range(0, len(HANDLES), 5):
        p.add(BT, att_find_info(HANDLES[i:i + 5]))
    p.add(BT, att_notify(H[CH_DUMP], b'\x02\x01'))
    p.add(BT, att_notify(H[CH_STATUS], encrypted_status(3)))
    p.add(BT, att_notify(H[CH_STATUS], encrypted_status(4)))
    return p


def main(outdir):
    p = build()
    tmp = os.path.join(outdir, 'zbee_direct_btle_addr.pcapng')
    p.write(tmp)
    with open(tmp, 'rb') as i, gzip.GzipFile(os.path.join(outdir, 'zbee_direct_btle_addr.pcapng.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(tmp)
    print(f'zbee_direct_btle_addr: {len(p)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
