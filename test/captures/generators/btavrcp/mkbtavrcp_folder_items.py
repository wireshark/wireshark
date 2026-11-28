#!/usr/bin/env python3
# AVRCP browsing GetFolderItems responses
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""AVRCP browsing GetFolderItems responses (packet-btavrcp.c) as Exported
PDUs of the "btl2cap" dissector: a connectionless L2CAP packet for the AVCTP
browsing PSM (0x001b) with AVCTP and the browsing channel PDU.

The displayable name of a media element, media player or folder item was
fetched with the length from the packet, against the whole message instead of
the item. The loop advances by the item length, so a message with many small
items whose names run to the end of the message copied up to 64 KiB for
each of them.

Usage: mkbtavrcp_folder_items.py [<output directory>]

Writes btavrcp-folder-items.pcap (LINKTYPE_WIRESHARK_UPPER_PDU):
  1  a response with a media element, a folder, a media player and an
     item of an unknown type
  2  a response with 200 media element items of 16 octets, each with a
     name that runs to the end of the message
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import write_pcap  # noqa: E402

LT_EXP_PDU = 252
UID = bytes(range(1, 9))


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def browsing_frame(items, count):
    """GetFolderItems response (PDU 0x71, operation completed) in AVCTP."""
    params = bytes([0x04]) + struct.pack('>HH', 0, count) + items
    browse = bytes([0x71]) + struct.pack('>H', len(params)) + params
    avctp = bytes([0x02]) + struct.pack('>H', 0x110e) + browse   # single packet, response
    l2cap = struct.pack('<HHH', len(avctp) + 2, 0x0002, 0x001b) + avctp
    return tag(12, b'btl2cap') + tag(35, struct.pack('>i', 1)) + tag(0, b'') + l2cap


def item(item_type, body):
    return bytes([item_type]) + struct.pack('>H', len(body)) + body


def media_element(name):
    return item(0x03, UID + bytes([0x00]) + struct.pack('>HH', 0x006a, len(name)) + name + b'\x00')


def folder(name):
    return item(0x02, UID + bytes([0x00, 0x01]) + struct.pack('>HH', 0x006a, len(name)) + name)


def media_player(name):
    # player ID, major type, subtype, play status, 16 octets of features
    return item(0x01, struct.pack('>H', 7) + bytes([0x01]) + bytes(4) + bytes([0x00]) + bytes(16) +
                struct.pack('>HH', 0x006a, len(name)) + name)


def long_name_items(count):
    """count items of 16 octets whose names run to the end of the message."""
    items = bytearray(b'A' * (count * 16)) + b'\x00'
    end = len(items) - 1
    for i in range(count):
        o = i * 16
        items[o] = 0x03
        struct.pack_into('>H', items, o + 1, 13)               # the item header only
        items[o + 3:o + 12] = bytes(9)                         # UID and media type
        struct.pack_into('>H', items, o + 12, 0x006a)
        struct.pack_into('>H', items, o + 14, end - (o + 16))  # the name: up to the end
    return bytes(items)


def frames():
    return [
        browsing_frame(media_element(b'Song') + folder(b'Albums') + media_player(b'Player') +
                       item(0x09, b'abcd'), 4),
        browsing_frame(long_name_items(200), 200),
    ]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'btavrcp-folder-items.pcap'), frames(), linktype=LT_EXP_PDU)


if __name__ == '__main__':
    main()
