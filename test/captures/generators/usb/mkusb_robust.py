#!/usr/bin/env python3
# Generates test/captures/usb_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB interface class per frame capture.
# Usage: mkusb_robust.py <outdir>
# Linux usbmon records, built with struct; nothing comes from a real device.
# Device 3 has interface 0 with alternate setting 0 of the smart card class
# (CCID) and alternate setting 1 of the vendor specific class. A CCID
# command goes out before and after SET_INTERFACE selects alternate setting 1.
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import usbgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

ICC_POWER_ON = bytes([0x62, 0, 0, 0, 0, 0, 1, 1, 0, 0])

w = usbgen.Pcapng()
bus = usbgen.Bus(w, 'mm', w.idb(usbgen.LT_USB_LINUX_MM))

alt0 = usbgen.if_desc(0, 0, 2, 0x0b, 0, 0) + usbgen.ep_desc(0x81, 2, 512) + usbgen.ep_desc(0x02, 2, 512)
alt1 = usbgen.if_desc(0, 1, 2, 0xff, 0, 0) + usbgen.ep_desc(0x81, 2, 512) + usbgen.ep_desc(0x02, 2, 512)
bus.enumerate(3, usbgen.dev_desc(), usbgen.cfg_desc(alt0 + alt1))
bus.xfer(3, 0x02, usbgen.BULK, ICC_POWER_ON)
bus.control(3, usbgen.setup(0x01, 11, 1, 0, 0))
bus.xfer(3, 0x02, usbgen.BULK, ICC_POWER_ON)

w.write(os.path.join(OUT, 'usb_robust.pcapng'))
