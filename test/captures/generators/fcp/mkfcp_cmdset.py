#!/usr/bin/env python3
# Generates test/captures/fcp_cmdset.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""FCP over FCoE. An INQUIRY of LUN 0 reports a tape drive (SSC) and a
REWIND (opcode 0x01) follows, then a REWIND on LUN 1, which was not
inquired. FCP keeps the SCSI nexus of a LUN, so the command to LUN 0 is
decoded as SSC Rewind (it was SBC Rezero Unit) and the one to LUN 1 with
the default command set. Then 20 responses without a command follow,
for the SCSI SRT tap (tshark -z scsi,srt,0), which used to read a nexus on
the stack of the FCP dissector.

usage: mkfcp_cmdset.py <outdir>
"""
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'
INIT = b'\x01\x02\x03'
TGT = b'\x0a\x0b\x0c'
FCTL_CMD, FCTL_RSP, FCTL_DATA = 0x290000, 0x990000, 0x880008
I2T = {'src': capgen.MAC_A, 'dst': capgen.MAC_B}
T2I = {'src': capgen.MAC_B, 'dst': capgen.MAC_A}


def fc(r_ctl, d_id, s_id, fctl, oxid, rxid, payload):
    return (bytes([r_ctl]) + d_id + b'\0' + s_id + bytes([0x08]) + fctl.to_bytes(3, 'big') +
            struct.pack('>BBHHHI', 1, 0, 0, oxid, rxid, 0) + payload)


def fcoe(frame, src, dst):
    crc = struct.pack('<I', zlib.crc32(frame) & 0xffffffff)
    return capgen.eth(b'\0' * 13 + b'\x2e' + frame + crc + b'\x42\0\0\0', 0x8906, dst=dst, src=src)


def cmnd(lun, cdb, dl, rw=0x02):
    return bytes([0, lun]) + bytes(6) + bytes([0, 0, 0, rw]) + cdb.ljust(16, b'\0') + struct.pack('>I', dl)


def rsp():
    return bytes(8) + struct.pack('>HBBIII', 0, 0, 0, 0, 0, 0)


inq = bytes([0x01, 0x80, 5, 2, 31, 0, 0, 0]) + b'WSTEST  ' + b'SYNTHETIC TAPE  ' + b'0001'
REWIND = bytes([0x01, 0, 0, 0, 0, 0])
frames = []


def i2t(oxid, payload):
    frames.append(fcoe(fc(0x06, TGT, INIT, FCTL_CMD, oxid, 0xffff, payload), **I2T))


def t2i(r_ctl, fctl, oxid, payload):
    frames.append(fcoe(fc(r_ctl, INIT, TGT, fctl, oxid, oxid & 0xff | 0x100, payload), **T2I))


i2t(0x1000, cmnd(0, bytes([0x12, 0, 0, 0, 36, 0]), 36))
t2i(0x01, FCTL_DATA, 0x1000, inq)
t2i(0x07, FCTL_RSP, 0x1000, rsp())
i2t(0x1001, cmnd(0, REWIND, 0, rw=0))
t2i(0x07, FCTL_RSP, 0x1001, rsp())
i2t(0x1002, cmnd(1, REWIND, 0, rw=0))
t2i(0x07, FCTL_RSP, 0x1002, rsp())
for i in range(20):
    t2i(0x07, FCTL_RSP, 0x2000 + i, rsp())
capgen.write_pcap(os.path.join(out, 'fcp_cmdset.pcap'), frames)
