#!/usr/bin/env python3
# ATT requests with many handles and Read Blob chains
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bluetooth ATT frames for the handle lookups and the Read Blob
reassembly in packet-btatt.c.

Finding the service or characteristic of a handle tried every lower handle
value until it found a declaration, up to 65535 tree lookups per handle,
so a Read Multiple Request with thousands of handles took minutes. The Read
Blob reassembly walked back over all earlier fragments of a handle for every
response, which is quadratic over many one octet fragments; an attribute
value is at most 512 octets, so that is now the limit.

Usage: mkbtatt_lookups.py [<output directory>]

Writes btatt-lookups.pcap (Bluetooth HCI H4 with direction):
  1        LE Connection Complete
  2-5      a Read By Group Type exchange with two services (handles 1-5 and
           6-9) and a Read By Type exchange with their characteristics
  6        a Read Multiple Request with 300 handles
  7-8      a Find Information exchange whose first handle is above a service
           declaration that the same response lists later
  9-10     a Read Request and Response of 22 octets for handle 3
  11-1008  499 Read Blob Request and Response pairs, one octet at offsets
           22 to 520
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import write_pcap  # noqa: E402

LT_H4_PHDR = 201     # Bluetooth HCI H4 with a 4 octet direction
SENT, RECV = 0, 1
CHANDLE = 0x0040
PEER = bytes([0x02, 0, 0, 0, 0, 0x01])


def h4(direction, packet):
    return struct.pack('>I', direction) + packet


def att(direction, pdu):
    l2cap = struct.pack('<HH', len(pdu), 4) + pdu
    return h4(direction, struct.pack('<BHH', 0x02, 0x2000 | CHANDLE, len(l2cap)) + l2cap)


def connection_complete():
    event = (bytes([0x01, 0x00]) + struct.pack('<H', CHANDLE) + bytes([0, 0]) + PEER[::-1] +
             struct.pack('<HHHB', 0x18, 0, 0xc8, 0))
    return h4(RECV, bytes([0x04, 0x3e, len(event)]) + event)


def frames():
    f = [connection_complete()]
    # Services: Generic Access (1-5) and Battery (6-9)
    f.append(att(SENT, bytes([0x10]) + struct.pack('<HHH', 1, 0xffff, 0x2800)))
    f.append(att(RECV, bytes([0x11, 6]) + struct.pack('<HHH', 1, 5, 0x1800) +
                 struct.pack('<HHH', 6, 9, 0x180f)))
    # Characteristic declarations: Device Name (2, value 3) and Battery Level (7, value 8)
    f.append(att(SENT, bytes([0x08]) + struct.pack('<HHH', 1, 9, 0x2803)))
    f.append(att(RECV, bytes([0x09, 7]) + struct.pack('<HBHH', 2, 0x02, 3, 0x2a00) +
                 struct.pack('<HBHH', 7, 0x12, 8, 0x2a19)))
    # Read Multiple Request: two known handles, then 298 times the last handle
    f.append(att(SENT, bytes([0x0e]) + struct.pack('<HH', 3, 8) + struct.pack('<H', 0xffff) * 298))
    # Find Information Response (16-bit UUIDs): handle 0x20 is a characteristic
    # value, handle 0x10 a primary service declaration listed after it
    f.append(att(SENT, bytes([0x04]) + struct.pack('<HH', 0x0010, 0x0020)))
    f.append(att(RECV, bytes([0x05, 1]) + struct.pack('<HH', 0x0020, 0x2a00) +
                 struct.pack('<HH', 0x0010, 0x2800)))
    # The value of handle 3 (Device Name) in pieces: 22 octets from a Read
    # Request, then one octet per Read Blob Request at offsets 22 to 520
    f.append(att(SENT, bytes([0x0a]) + struct.pack('<H', 3)))
    f.append(att(RECV, bytes([0x0b]) + bytes(65 + n % 26 for n in range(22))))
    for offset in range(22, 521):
        f.append(att(SENT, struct.pack('<BHH', 0x0c, 0x0003, offset)))
        f.append(att(RECV, bytes([0x0d, 65 + offset % 26])))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'btatt-lookups.pcap'), frames(), linktype=LT_H4_PHDR)


if __name__ == '__main__':
    main()
