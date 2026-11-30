#!/usr/bin/env python3
# Generates test/captures/esp_esn_aead_aad_overflow.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""ESP with an ESN (64-bit sequence number) SA and an AEAD cipher (synthetic).

Usage: esp_esn_aead_aad_overflow.py <outdir>

The SA (AES-GCM, 16 octet ICV, placeholder key) is in a pcapng Decryption
Secrets Block.  One ESP packet follows, with random-looking placeholder
bytes; it does not decrypt.  Dissect it with
esp.enable_encryption_decode and esp.enable_authentication_check.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_ETHERNET, Pcapng, eth, ipv4  # noqa: E402

SECRETS_ESP = 0x45535053
sa = '"IPv4","*","*","*","AES-GCM with 16 octet ICV [RFC4106]","0x%s","NULL","","64-bit","0"' % ('11' * 20)
esp = struct.pack('>II', 0x00000100, 1) + b'\x41\x42\x43\x44' * 4 + b'\x00' * 32 + b'\x00' * 16
w = Pcapng()
ifc = w.interface(LINKTYPE_ETHERNET)
w.secrets(SECRETS_ESP, sa.encode())
w.packet(ifc, eth(ipv4(esp, 50), 0x0800))
w.write(os.path.join(sys.argv[1] if len(sys.argv) > 1 else '.', 'esp_esn_aead_aad_overflow.pcapng'))
