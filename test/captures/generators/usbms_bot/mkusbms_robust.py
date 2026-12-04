#!/usr/bin/env python3
# Generates test/captures/usbms_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB mass storage capture of per-frame state (Bulk-Only and
# UAS) and of the bulk heuristic. Usage: mkusbms_robust.py <outdir>
# Linux usbmon records, built with struct; nothing comes from a real device.
#   device 2  Bulk-Only disk: SCSI commands whose data and status transfers
#             are separate, so that every command has a last exchange frame
#   device 3  UAS disk (alternate setting 1 with pipe usage descriptors):
#             reads and writes with Read/Write Ready, data and Sense IUs
#   device 4  CDC data interface (class 10) whose bulk transfers start with
#             the Bulk-Only signatures: the heuristic must leave them alone
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import mscgen
from mscgen import BULK

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

CMD, STA, DIN, DOUT = 0x01, 0x82, 0x83, 0x04
IU_CMD, IU_SENSE, IU_RREADY, IU_WREADY = 1, 3, 6, 7

w = mscgen.Pcapng()
bus = mscgen.Bus(w, 'mm', w.idb(mscgen.LT_USB_LINUX_MM), bus=1)

# device 2: Bulk-Only
bus.enumerate(2, mscgen.dev_desc(vid=0x0951, pid=0x1666), mscgen.cfg_desc(mscgen.bot_ifaces()))
tag = 0x100
for cdb, length, direction_in, data in (
        (mscgen.cdb_inquiry(96), 96, True, mscgen.inquiry_data()),
        (mscgen.cdb_read10(0, 1), 512, True, bytes(range(256)) * 2),
        (mscgen.cdb_write10(8, 1), 512, False, b'\xa5' * 512),
        (mscgen.cdb_tur(), 0, True, b'')):
    tag += 1
    bus.xfer(2, 0x02, BULK, mscgen.cbw(tag, length, 0x80 if direction_in else 0, 0, cdb))
    if data and direction_in:
        bus.xfer(2, 0x81, BULK, data)
    elif data:
        bus.xfer(2, 0x02, BULK, data)
    bus.xfer(2, 0x81, BULK, mscgen.csw(tag, 0, 0))

# device 3: UAS
def lun0():
    return bytes([0, 0]) + bytes(6)


def iu_cmd(tag, cdb):
    return struct.pack('>BBHBBBB', IU_CMD, 0, tag, 0, 0, 0, 0) + lun0() + cdb.ljust(16, b'\0')


def iu_sense(tag):
    return struct.pack('>BBHHB', IU_SENSE, 0, tag, 0, 0) + bytes(7) + struct.pack('>H', 0)


def iu_ready(kind, tag):
    return struct.pack('>BBH', kind, 0, tag)


bus.enumerate(3, mscgen.dev_desc(vid=0x174c, pid=0x55aa),
              mscgen.cfg_desc(mscgen.bot_ifaces() + mscgen.uas_ifaces(alt=1), nif=1))
bus.control(3, mscgen.setup(0x01, 11, 1, 0, 0))
for t, cdb, data, ready, ep in (
        (1, mscgen.cdb_read10(0, 1), b'\x01' * 512, IU_RREADY, DIN),
        (2, mscgen.cdb_write10(8, 1), b'\x02' * 512, IU_WREADY, DOUT),
        (3, mscgen.cdb_read10(1, 1), b'\x03' * 512, IU_RREADY, DIN)):
    bus.xfer(3, CMD, BULK, iu_cmd(t, cdb))
    bus.xfer(3, STA, BULK, iu_ready(ready, t))
    bus.xfer(3, ep, BULK, data)
    bus.xfer(3, STA, BULK, iu_sense(t))

# device 4: CDC data
cdc = mscgen.if_desc(0, 0, 2, 0x0a, 0, 0) + mscgen.ep_desc(0x81, 2, 512) + mscgen.ep_desc(0x02, 2, 512)
bus.enumerate(4, mscgen.dev_desc(), mscgen.cfg_desc(cdc))
bus.xfer(4, 0x02, BULK, mscgen.cbw(1, 0, 0, 0, mscgen.cdb_tur()))
bus.xfer(4, 0x81, BULK, mscgen.csw(1, 0, 0))

w.write(os.path.join(OUT, 'usbms_robust.pcapng'))
