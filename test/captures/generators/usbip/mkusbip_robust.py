#!/usr/bin/env python3
# Generates test/captures/usbip_robust.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generate the USB/IP robustness capture. Usage: mkusbip_robust.py <outdir>
# Everything is built with struct; nothing comes from a real network.
#   interface 0 (Ethernet)  a TCP stream to port 3240 (needs Decode As):
#                           frame 1 two CMD_SUBMIT in one segment, frame 2
#                           the two RET_SUBMIT of them, with 4 octets of
#                           data each, in one segment
#   interface 1 (Exported PDU naming usbip)  3 records, each with 24
#                           CMD_SUBMIT URBs of the same device
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen
import usbgen

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'
DEVID = 0x00010002

w = usbgen.Pcapng()
eth = w.idb(usbgen.LT_ETH)
epdu = w.idb(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)

tcp = usbgen.Tcp()
cmds = usbgen.usbip_submit(1, DEVID, 1, 1, length=4) + usbgen.usbip_submit(2, DEVID, 1, 1, length=4)
rets = (usbgen.usbip_ret(1, data=b'\x11\x22\x33\x44') + usbgen.usbip_ret(2, data=b'\x55\x66\x77\x88'))
w.pkt(eth, tcp.seg(True, cmds))
w.pkt(eth, tcp.seg(False, rets))

seq = 1
for _ in range(3):
    pdu = b''.join(usbgen.usbip_submit(seq + i, DEVID, 1, 1, length=4) for i in range(24))
    seq += 24
    w.pkt(epdu, capgen.exported_pdu(pdu, proto='usbip'))

w.write(os.path.join(OUT, 'usbip_robust.pcapng'))
