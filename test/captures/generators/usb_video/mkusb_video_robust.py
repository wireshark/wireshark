#!/usr/bin/env python3
# Generates test/captures/usb_video_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB Video capture of a redefined entity. Usage: mkusb_video_robust.py <outdir>
# Linux usbmon records, built with struct; nothing comes from a real device.
# Device 2 is read in three steps, each followed by GET_CUR of control 2 of
# entity 3 (the selector means something else for each type of entity):
#   1  before any descriptor: the entity is not known
#   2  the configuration makes entity 3 a Processing Unit (Brightness)
#   3  the device is read again and entity 3 is now the Camera Terminal
#      (Auto-Exposure Mode)
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import usbgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'
GET_CUR = 0x81
ENTITY = 3


def cs_if(sub, body):
    return bytes([3 + len(body), 0x24, sub]) + body


def vc_header(total):
    return cs_if(1, struct.pack('<HHIB', 0x0110, total, 48000000, 0))


def camera_terminal(tid):
    return cs_if(2, struct.pack('<BHBB', tid, 0x0201, 0, 0) + struct.pack('<HHH', 0, 0, 0) +
                 bytes([3, 0x0e, 0x0a, 0x0a]))


def processing_unit(uid, src):
    return cs_if(5, bytes([uid, src]) + struct.pack('<H', 0x4000) + bytes([3, 0xff, 0x05, 0x00]) +
                 bytes([0, 0x1f]))


def config(units):
    intf = usbgen.if_desc(0, 0, 0, 14, 1, 0)
    total = 13 + len(units)
    return usbgen.cfg_desc(intf + vc_header(total) + units)


def get_cur(bus, selector):
    bus.control(2, usbgen.setup(0xa1, GET_CUR, selector << 8, (ENTITY << 8) | 0, 2), b'\x34\x12')


w = usbgen.Pcapng()
bus = usbgen.Bus(w, 'mm', w.idb(usbgen.LT_USB_LINUX_MM))

bus.get_desc(2, 1, 0, usbgen.dev_desc(cls=0xef, sub=2, proto=1), 18)
get_cur(bus, 2)

pu = config(camera_terminal(1) + processing_unit(ENTITY, 1))
bus.get_desc(2, 2, 0, pu[:9], 9)
bus.get_desc(2, 2, 0, pu, len(pu))
get_cur(bus, 2)

ct = config(camera_terminal(ENTITY))
bus.get_desc(2, 2, 0, ct[:9], 9)
bus.get_desc(2, 2, 0, ct, len(ct))
get_cur(bus, 2)

w.write(os.path.join(OUT, 'usb_video_robust.pcapng'))
