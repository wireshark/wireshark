#!/usr/bin/env python3
# Generates test/captures/esp_dsb_bad_keylen_cbc.pcapng.gz and
# esp_dsb_bad_keylen_gcm.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ESP SAs from a pcapng Decryption Secrets Block with a bad key length.

Usage: esp_dsb_bad_keylen.py <outdir>

The AES-CBC SA has a 4-byte key (AES needs 16, 24 or 32), the AES-GCM SA
a 2-byte key (shorter than the 4-byte salt).  One ESP packet in each
file; placeholder keys only.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_ETHERNET, Pcapng, eth, ipv4  # noqa: E402

SECRETS_ESP = 0x45535053
outdir = sys.argv[1] if len(sys.argv) > 1 else '.'


def write(name, sa):
    esp = struct.pack('>II', 0x00001234, 1) + bytes(range(16)) + b'\xaa' * 32
    w = Pcapng()
    ifc = w.interface(LINKTYPE_ETHERNET)
    w.secrets(SECRETS_ESP, sa.encode())
    w.packet(ifc, eth(ipv4(esp, 50), 0x0800))
    w.write(os.path.join(outdir, name))


write('esp_dsb_bad_keylen_cbc.pcapng',
      '"IPv4","*","*","*","AES-CBC [RFC3602]","0x01020304","NULL","","32-bit","0"')
write('esp_dsb_bad_keylen_gcm.pcapng',
      '"IPv4","*","*","*","AES-GCM with 16 octet ICV [RFC4106]","0x0102","NULL","","32-bit","0"')
