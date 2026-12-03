#!/usr/bin/env python3
# U3V per frame state capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""USB3 Vision: the state learned while the first pass dissects earlier frames (the SBRM
base address from a READMEM acknowledge, the stream endpoint from a stream leader) was
applied to earlier frames on later passes, so tshark -2 decoded frames 1, 2 and 5
differently from one pass.

Linux usbmon (mmapped, LINKTYPE 220) bulk transfers without descriptors:
  1  READMEM command  address 0x20014 (SBRM + 0x14, Maximum Command Transfer Length)
  2  READMEM ack      4 bytes
  3  READMEM command  address 0x1D8 (ABRM SBRM Address)
  4  READMEM ack      0x0000000000020000, which sets the SBRM address on the first pass
  5  bulk IN endpoint 0x82, plain payload before any stream leader
  6  bulk IN endpoint 0x82, a stream leader, which sets the stream endpoint on the first pass
One pass and two passes must give the same protocol, Info column and register name in
every frame.

Usage: mku3v_state.py [<output directory>]

Writes u3v_state_passes.pcap. Every packet is built here; nothing comes from a real
network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import write_pcap

U3V_CONTROL = 0x43563355
LEADER = 0x4C563355


def urb(i, ev, ep, data):
    hdr = struct.pack('<QBBBBHbbqiiIIQiiII', 0x1000 + i, ord(ev), 3, ep, 5, 1, ord('-'), 0,
                      1700000000 + i, 0, 0, len(data), len(data), 0, 0, 0, 0, 0)
    assert len(hdr) == 64
    return hdr + data


def cmd(req, addr, count):
    return (struct.pack('<IHHHH', U3V_CONTROL, 0x4000, 0x0800, 12, req)
            + struct.pack('<QHH', addr, 0, count))


def ack(req, payload):
    return struct.pack('<IHHHH', U3V_CONTROL, 0, 0x0801, len(payload), req) + payload


def main(out):
    frames = [
        urb(1, 'S', 0x01, cmd(1, 0x20014, 4)),
        urb(2, 'C', 0x81, ack(1, struct.pack('<I', 1024))),
        urb(3, 'S', 0x01, cmd(2, 0x1D8, 8)),
        urb(4, 'C', 0x81, ack(2, struct.pack('<Q', 0x20000))),
        urb(5, 'C', 0x82, b'\x11' * 32),
        urb(6, 'C', 0x82, struct.pack('<IHHQHH', LEADER, 0, 20, 1, 0, 0) + b'\0' * 4),
    ]
    write_pcap(os.path.join(out, 'u3v_state_passes.pcap'), frames, linktype=220)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
