#!/usr/bin/env python3
# BT LE Link Layer: a connection parameter update whose instant is not reached
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""A connection parameter update that is sent with an instant in the future
is kept as pending until a frame with an event counter at the instant
arrives. The dissector used to move the pending update into the tree of
the connection on every pass, so on a later pass (tshark -2 or any
redissection) an update whose instant was never reached was applied to an
earlier frame, which then showed the parameters of a frame that came
after it.

Usage: mkbtle_connparam.py [<output directory>]

Writes btle-connparam.pcapng, link type 272 (Nordic BLE sniffer, version 3):
  1  CONNECT_IND (interval 24, timeout 100)
  2  empty data PDU, event counter 100
  3  LL_CONNECTION_UPDATE_IND, event counter 10, instant 50, interval 40
  4  empty data PDU, event counter 11; the instant is never reached
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import Pcapng  # noqa: E402

LT_NORDIC_BLE = 272
ADV_AA = 0x8E89BED6
CONN_AA = 0x50654A0B


def nordic(pkt_id, flags, channel, event_counter, btle):
    """Nordic BLE sniffer packet, protocol version 3; btle is the access
    address, the PDU and the CRC."""
    packet = struct.pack('<BBBBHI', 10, flags, channel, 50, event_counter, 0) + btle
    after_board = struct.pack('<HBHB', len(packet), 3, 0, pkt_id)
    return bytes([0]) + after_board + packet


def connect_ind():
    inita = bytes([0x02, 0, 0, 0, 0, 0x01])
    adva = bytes([0x02, 0, 0, 0, 0, 0x02])
    lldata = (struct.pack('<I', CONN_AA) + b'\x55\x55\x55' +
              struct.pack('<BHHHH', 2, 0, 24, 0, 100) + b'\xff\xff\xff\xff\x1f' + b'\x25')
    pdu = bytes([0x05, len(inita + adva + lldata)]) + inita + adva + lldata
    return struct.pack('<I', ADV_AA) + pdu + b'\x00\x00\x00'


def data(llid, payload):
    return struct.pack('<I', CONN_AA) + bytes([llid, len(payload)]) + payload + b'\x00\x00\x00'


def conn_update_ind(instant):
    return data(0x03, bytes([0x00]) + struct.pack('<BHHHHH', 2, 0, 40, 0, 200, instant))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    nrf = w.interface(LT_NORDIC_BLE, snaplen=65535)
    frames = [
        nordic(0x02, 0x01, 37, 0, connect_ind()),
        nordic(0x06, 0x03, 5, 100, data(0x01, b'')),
        nordic(0x06, 0x03, 6, 10, conn_update_ind(50)),
        nordic(0x06, 0x01, 7, 11, data(0x01, b'')),
    ]
    for i, f in enumerate(frames):
        w.packet(nrf, f, ts=(1700000000 + i, 0))
    w.write(os.path.join(out, 'btle-connparam.pcapng'))


if __name__ == '__main__':
    main()
