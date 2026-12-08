#!/usr/bin/env python3
# Generates test/captures/zbee_nwk_gp_keys.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic ZigBee Green Power frames for the GPD key ring.

usage: mkzbee_nwk_gp_keys.py [outdir]

Needs the Python "cryptography" package (AES-CCM).  Writes
zbee_nwk_gp_keys.pcapng.gz (gzip of the pcapng, no timestamp in the gzip
header; AES-CCM is deterministic, so the file is the same on every run).
The frames, all IEEE 802.15.4 (no FCS), all with the made-up GPD key
bytes 00..0f:
  1  GP data frame, security level 3 (encrypted, 4 octet MIC), frame
     counter 0x55, Move Up command; the key is not known yet
  2  GP Commissioning frame carrying the GPD key in the clear
  3  the same kind of data frame as 1 (frame counter 0x56)
  4  GP data frame with the reserved Application ID 3 and security
     level 3: it has no MIC size and has to stay undecrypted
Nothing is captured.
"""
import gzip
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from zbeelib import LT_IEEE802_15_4_NOFCS, Pcapng

KEY = bytes(range(16))
SRC_ID = 0x11223344
MOVE_UP = bytes([0x30, 0x07])           # command 0x30, rate 7


def wpan_gp(payload, seq):
    return struct.pack('<HBHH', 0x0001 | (2 << 10), seq, 0xffff, 0xffff) + payload


def encrypted_move_up(counter):
    hdr = bytes([0x0c | 0x80, 0x00 | (3 << 3)]) + struct.pack('<II', SRC_ID, counter)
    nonce = struct.pack('<III', SRC_ID, SRC_ID, counter) + b'\x05'
    return hdr + AESCCM(KEY, tag_length=4).encrypt(nonce, MOVE_UP, hdr)


def build():
    p = Pcapng()
    seq = [0]

    def add(payload):
        seq[0] += 1
        p.add(LT_IEEE802_15_4_NOFCS, wpan_gp(payload, seq[0]))

    add(encrypted_move_up(0x55))
    # Commissioning (0xe0), device 0x02, extended options present, GPD key present
    add(bytes([0x0c | 0x80, 0x00]) + struct.pack('<I', SRC_ID) + bytes([0xe0, 0x02, 0x80, 0x20]) + KEY)
    add(encrypted_move_up(0x56))
    add(bytes([0x0c | 0x80, 0x03 | (3 << 3)]) + b'\x5a' * 12)
    return p


def main(outdir):
    p = build()
    tmp = os.path.join(outdir, 'zbee_nwk_gp_keys.pcapng')
    p.write(tmp)
    with open(tmp, 'rb') as i, gzip.GzipFile(os.path.join(outdir, 'zbee_nwk_gp_keys.pcapng.gz'), 'wb', mtime=0) as o:
        o.write(i.read())
    os.unlink(tmp)
    print(f'zbee_nwk_gp_keys: {len(p)} frames')


main(sys.argv[1] if len(sys.argv) > 1 else '.')
