#!/usr/bin/env python3
# Generates test/captures/zbee_security_keyrings.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic ZigBee security frames: key rings of many PANs, relayed frames.

usage: mkzbee_security_keyrings.py [outdir]

Needs the Python "cryptography" package (AES-CCM).  Writes
zbee_security_keyrings.pcapng.gz (gzip of the pcapng, no timestamp in the
gzip header; AES-CCM is deterministic).  IEEE 802.15.4 frames, made-up
keys, synthetic addresses:
  1-17   APS Transport-Key frames, each from another PAN (0x0100 + n) and
         with another network key (the key travels in the clear): the
         key of the 17th PAN does not fit into the key rings
  18     NWK secured frame in the first PAN, encrypted with its key
  19     NWK secured frame in the 16th PAN, encrypted with its key
  20     NWK secured frame in the 17th PAN, encrypted with its key
  21     plain frame of the coordinator (short address 0) of another PAN,
         with its extended address E_ZC1
  22     APS Relay Message Downstream carrying an APS command secured with
         the link key USER_KEY; its nonce holds E_ZC1, the address of the
         coordinator at that point of the capture
  23     plain frame of the coordinator with another extended address
         (E_ZC2): a decryption that looks the address up at the end of
         the capture would use this one
The UAT key USER_KEY has to be given with
  -o 'uat:zigbee_pc_keys:"00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff","Normal","test"'
Nothing is captured.
"""
import gzip
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from zbeelib import (
    EUI_A,
    EUI_B,
    LT_IEEE802_15_4_NOFCS,
    Pcapng,
    aps_cmd,
    aps_data,
    ieee,
    nwk,
    sec_hdr,
    tlv,
    transport_key,
    wpan_data,
)

WP = LT_IEEE802_15_4_NOFCS
USER_KEY = bytes.fromhex('00112233445566778899aabbccddeeff')
E_ZC1 = 0x0200000000000a01
E_ZC2 = 0x0200000000000a02
E_JOINER = 0x0200000000000b01
PANS = 17
ZCL_ON = bytes([0x01, 0x01, 0x01])      # ZCL On/Off cluster: On


def key_of(n):
    return b'ws-test-key-%04d' % n


def ccm(key, nonce, a, m):
    return AESCCM(key, tag_length=4).encrypt(nonce, m, a)


def nonce_of(src64, counter, ctl):
    return struct.pack('<QI', src64, counter) + bytes([ctl])


def nwk_secured(key, payload, counter, src64, seq):
    aux = sec_hdr(key_id=1, counter=counter, src64=src64, keyseq=0, level=5)
    a = nwk(b'', src=0x1234, dst=0x0000, seq=seq, ext_src=src64, sec=aux)
    return a + ccm(key, nonce_of(src64, counter, aux[0]), a, payload)


def build():
    p = Pcapng()
    seq = [0]

    def add(payload, pan, src, dst):
        seq[0] += 1
        p.add(WP, wpan_data(payload, seq=seq[0], pan=pan, src=src, dst=dst))

    for n in range(PANS):
        tk = transport_key(key_of(n), dst64=EUI_B, src64=EUI_A, counter=n)
        add(nwk(tk, src=0x0000, dst=0x1234, ext_src=EUI_A, seq=n), 0x0100 + n, 0x0000, 0x1234)
    for n, counter in ((0, 0x100), (15, 0x101), (16, 0x102)):
        aps = aps_data(ZCL_ON, 0x0006, counter=counter & 0xff)
        add(nwk_secured(key_of(n), aps, counter, EUI_B, seq[0]), 0x0100 + n, 0x1234, 0x0000)
    pan = 0x1a62
    add(nwk(aps_cmd(0x09, b'\x01', counter=1), src=0x0000, dst=0x1234, seq=1, ext_src=E_ZC1),
        pan, 0x0000, 0x1234)
    aux = sec_hdr(key_id=0, counter=0x200, level=5)
    a = bytes([0x21, 0x06]) + aux
    inner = a + ccm(USER_KEY, nonce_of(E_ZC1, 0x200, aux[0]), a, bytes([0x09, 0x01]))
    add(nwk(aps_cmd(0x11, tlv(0, ieee(E_JOINER) + inner), counter=2), src=0x0000, dst=0x1234, seq=2,
            ext_src=E_ZC1), pan, 0x0000, 0x1234)
    add(nwk(aps_cmd(0x09, b'\x01', counter=3), src=0x0000, dst=0x1234, seq=3, ext_src=E_ZC2),
        pan, 0x0000, 0x1234)
    return p


def main(outdir):
    p = build()
    tmp = os.path.join(outdir, 'zbee_security_keyrings.pcapng')
    p.write(tmp)
    with open(tmp, 'rb') as i, gzip.GzipFile(os.path.join(outdir, 'zbee_security_keyrings.pcapng.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(tmp)
    print(f'zbee_security_keyrings: {len(p)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
