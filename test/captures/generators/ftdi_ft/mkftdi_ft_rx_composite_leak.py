#!/usr/bin/env python3
# Generates test/captures/ftdi_ft_rx_composite_leak.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic usbmon capture (LINKTYPE 220) of an FT2232H with bulk IN
transfers that are one byte long: too short for the two modem status
bytes, so the dissector throws before it appends to its RX composite
tvbuff. The capture only has to dissect cleanly (a leak check under ASAN
covers the fix).

Usage: mkftdi_ft_rx_composite_leak.py <outdir>
Writes ftdi-ft-rx-composite-leak.pcap.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from ftdi_usbmon import Cap

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    c = Cap()
    c.enumerate()
    for _ in range(4):
        c.bulk_in_raw(b'\x01')
    c.write(os.path.join(out, 'ftdi-ft-rx-composite-leak.pcap'))
