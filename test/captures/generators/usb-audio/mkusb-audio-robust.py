#!/usr/bin/env python3
# Generates test/captures/usb_audio_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB Audio per-frame state and SysEx capture.
# Usage: mkusb-audio-robust.py <outdir>
# Linux usbmon records, built with struct; nothing comes from a real device.
#   devices 10-13  USB-MIDI devices, each with one SysEx event pattern
#   device 4       entity 5 is a Selector Unit in the first configuration
#                  and a Feature Unit in the second one; a GET_CUR request
#                  follows each configuration
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import usbgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

START = bytes([0x04, 0xf0, 1, 2])     # SysEx starts or continues, 3 octets
END1 = bytes([0x05, 0xf7, 0, 0])      # SysEx ends with 1 octet
END2 = bytes([0x06, 3, 0xf7, 0])      # SysEx ends with 2 octets
PATTERNS = (
    (10, 'a message and a lone end', [START + END2 + END1]),
    (11, 'two messages in one transfer', [START + END2 + START + END2]),
    (12, 'a start, then an end and a message', [START, START + END2 + START + END2]),
    (13, 'a message and a start, then the end', [START + END2 + START, END2]),
)

w = usbgen.Pcapng()
bus = usbgen.Bus(w, 'mm', w.idb(usbgen.LT_USB_LINUX_MM))

for dev, _, transfers in PATTERNS:
    ac = usbgen.if_desc(0, 0, 0, 1, 1, 0) + bytes([9, 0x24, 1, 0x00, 0x01, 9, 0, 1, 1])
    ms = usbgen.if_desc(1, 0, 1, 1, 3, 0) + bytes([7, 0x24, 1, 0x00, 0x01, 7, 0])
    ep = usbgen.ep_desc(0x81, 2, 64, 0, extra=bytes([0, 0])) + bytes([5, 0x25, 1, 1, 1])
    bus.enumerate(dev, usbgen.dev_desc(), usbgen.cfg_desc(ac + ms + ep, nif=2))
    for t in transfers * 3:
        bus.xfer(dev, 0x81, usbgen.BULK, t)


def audio_config(unit):
    intf = usbgen.if_desc(0, 0, 0, 1, 1, 0)
    hdr = bytes([9, 0x24, 1]) + struct.pack('<HH', 0x0100, 9 + len(unit)) + bytes([1, 1])
    return usbgen.cfg_desc(intf + hdr + unit)


SELECTOR = bytes([7, 0x24, 5, 5, 1, 1, 0])
FEATURE = bytes([8, 0x24, 6, 5, 1, 1, 0x03, 0])
GET_CUR_VOLUME = usbgen.setup(0xa1, 0x81, 0x0200, 0x0500, 2)
bus.get_desc(4, 1, 0, usbgen.dev_desc(), 18)
for unit in (SELECTOR, FEATURE):
    cfg = audio_config(unit)
    bus.get_desc(4, 2, 0, cfg[:9], 9)
    bus.get_desc(4, 2, 0, cfg, len(cfg))
    bus.control(4, GET_CUR_VOLUME, b'\x34\x12')

w.write(os.path.join(OUT, 'usb_audio_robust.pcapng'))
