#!/usr/bin/env python3
# Generates test/captures/usb_ptp_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB PTP flavor capture. Usage: mkusb_ptp_robust.py <outdir>
# Linux usbmon records, built with struct; nothing comes from a real device.
# Two still image devices (class 6, PTP) are used in turn. GetObjectPropsSupported
# (0x9801) is an MTP opcode: it is named only after a GetDeviceInfo that
# announces the MTP vendor extension (6).
#   device 2  command, device info of an MTP device, command, device info of
#             a plain PTP device, command
#   device 3  a plain PTP device between the commands of device 2: its
#             command is never an MTP command
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import usbgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

T_CMD, T_DATA = 1, 2
OC_GETDEVICEINFO, OC_GETOBJECTPROPSSUPPORTED = 0x1001, 0x9801


def container(typ, code, tid, payload=b''):
    return struct.pack('<IHHI', 12 + len(payload), typ, code, tid) + payload


def ucs2(s):
    if not s:
        return b'\x00'
    s += '\0'
    return bytes([len(s)]) + s.encode('utf-16-le')


def arr16(vals):
    return struct.pack('<I', len(vals)) + b''.join(struct.pack('<H', v) for v in vals)


def mtp_devinfo():
    d = struct.pack('<HIH', 100, 6, 100) + ucs2('microsoft.com: 1.0') + struct.pack('<H', 0)
    d += arr16((0x1001, 0x9801)) + arr16(()) + arr16(()) + arr16((0x3801,)) + arr16((0x3801,))
    return d + ucs2('Wireshark Test') + ucs2('Player') + ucs2('1.0') + ucs2('0001')


def bulk_out(bus, dev, data):
    bus.xfer(dev, 0x02, usbgen.BULK, data)


def bulk_in(bus, dev, data):
    bus.xfer(dev, 0x81, usbgen.BULK, data)


def plain_devinfo():
    d = struct.pack('<HIH', 100, 0, 100) + ucs2('') + struct.pack('<H', 0)
    d += arr16((0x1001, 0x9801)) + arr16(()) + arr16(()) + arr16((0x3801,)) + arr16((0x3801,))
    return d + ucs2('Wireshark Test') + ucs2('Camera') + ucs2('1.0') + ucs2('0001')


w = usbgen.Pcapng()
bus = usbgen.Bus(w, 'mm', w.idb(usbgen.LT_USB_LINUX_MM))
cfg = usbgen.cfg_desc(usbgen.if_desc(0, 0, 3, 6, 1, 1) + usbgen.ep_desc(0x81, 2, 512) +
                      usbgen.ep_desc(0x02, 2, 512) + usbgen.ep_desc(0x83, 3, 8, 6))
for dev in (2, 3):
    bus.enumerate(dev, usbgen.dev_desc(), cfg)


def props(tid):
    return container(T_CMD, OC_GETOBJECTPROPSSUPPORTED, tid, struct.pack('<I', 0x3000))


bulk_out(bus, 2, props(1))
bulk_out(bus, 3, props(1))
bulk_out(bus, 2, container(T_CMD, OC_GETDEVICEINFO, 2))
bulk_in(bus, 2, container(T_DATA, OC_GETDEVICEINFO, 2, mtp_devinfo()))
bulk_out(bus, 2, props(3))
bulk_out(bus, 3, props(2))
bulk_out(bus, 2, container(T_CMD, OC_GETDEVICEINFO, 4))
bulk_in(bus, 2, container(T_DATA, OC_GETDEVICEINFO, 4, plain_devinfo()))
bulk_out(bus, 2, props(5))
bulk_out(bus, 3, props(3))

w.write(os.path.join(OUT, 'usb_ptp_robust.pcapng'))
