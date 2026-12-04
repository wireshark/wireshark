#!/usr/bin/env python3
# Generates test/captures/usb_hid_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB HID report descriptor robustness capture.
# Usage: mkusb_hid_robust.py <outdir>
# Linux usbmon records, built with struct; nothing comes from a real device.
# Every device (usbmon address) holds one report descriptor and one or more
# interrupt reports:
#   2  33 Collections then an item that announces data it does not have (0x27)
#   3  the same with a Global Usage Page item cut short (0x07)
#   4  the same with a Main Input item cut short (0x83)
#   5  Report Count 0 on an array field, then a real field
#   6  Report Count 0 on a padding field, then a real field
#   7  Report IDs 1 and 2 with one and two fields
#   8  a long item (0xFE) and a reserved item (0xFC) in a Collection
#   9  a Collection whose last item is cut short by the descriptor length
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import usbgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

UP_DESKTOP = bytes([0x05, 0x01])
LOGICAL = bytes([0x15, 0x00, 0x25, 0x7f])
SIZE8 = bytes([0x75, 0x08])
COLL = bytes([0xa1, 0x01])


def usage(u):
    return bytes([0x09, u])


def count(n):
    return bytes([0x95, n])


def device(bus, dev, desc, reports, declared=None):
    """enumerate a HID device, send its report descriptor, then reports"""
    hid = struct.pack('<BBHBBBH', 9, 0x21, 0x0111, 0, 1, 0x22, len(desc) if declared is None else declared)
    body = usbgen.if_desc(0, 0, 1, 3, 0, 0) + hid + usbgen.ep_desc(0x81, 3, 64, 10)
    bus.enumerate(dev, usbgen.dev_desc(), usbgen.cfg_desc(body))
    bus.control(dev, usbgen.setup(0x81, 6, 0x2200, 0, len(desc)), desc)
    for r in reports:
        bus.xfer(dev, 0x81, usbgen.INT, r)


w = usbgen.Pcapng()
bus = usbgen.Bus(w, 'mm', w.idb(usbgen.LT_USB_LINUX_MM))

deep = UP_DESKTOP + usage(2) + COLL * 33
device(bus, 2, deep + bytes([0x27]), [bytes([1, 2, 3, 4])])
device(bus, 3, deep + bytes([0x07]), [bytes([1, 2, 3, 4])])
device(bus, 4, deep + bytes([0x83]), [bytes([1, 2, 3, 4])])

field = UP_DESKTOP + usage(0x31) + LOGICAL + SIZE8 + count(1) + bytes([0x81, 0x02])
device(bus, 5, UP_DESKTOP + usage(0x30) + LOGICAL + SIZE8 + count(0) + bytes([0x81, 0x00]) + field,
       [bytes([5, 6])])
device(bus, 6, UP_DESKTOP + LOGICAL + SIZE8 + count(0) + bytes([0x81, 0x01]) + field,
       [bytes([5, 6])])

fx = UP_DESKTOP + usage(0x30) + LOGICAL + SIZE8 + count(1) + bytes([0x81, 0x02])
fy = usage(0x31) + bytes([0x81, 0x02])
fz = usage(0x32) + bytes([0x81, 0x02])
desc = (UP_DESKTOP + usage(2) + COLL + bytes([0x85, 1]) + fx +
        bytes([0x85, 2]) + fy + fz + bytes([0xc0]))
device(bus, 7, desc, [bytes([1, 0x11]), bytes([2, 0x22, 0x33]), bytes([1, 0x44]), bytes([3, 0x55])])

device(bus, 8, UP_DESKTOP + usage(2) + COLL + bytes([0xfe, 2, 0x10, 0xaa, 0xbb, 0xfc]) + fx + bytes([0xc0]),
       [bytes([7])])
device(bus, 9, UP_DESKTOP + usage(2) + COLL + COLL + fx + bytes([0x27, 0, 0]), [bytes([7])])

w.write(os.path.join(OUT, 'usb_hid_robust.pcapng'))
