#!/usr/bin/env python3
# HCI Command Complete events that answer many earlier commands
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""HCI commands and Command Complete events for the lookup of the command
an event answers (packet-bthci_evt.c). Every event used to walk back
through all earlier commands with the same opcode, so a capture of N
command and response pairs took O(N^2) steps; the walk now looks back
through at most 64 commands.

Usage: mkbthci_evt_lookback.py [<output directory>]

Writes bthci_evt-lookback.pcap (Bluetooth HCI H4 with direction):
  1-200    100 HCI Reset commands, each answered by its Command Complete
  201-270  70 HCI Reset commands in a row
  271      one Command Complete event for the Reset opcode
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import write_pcap  # noqa: E402

LT_H4_PHDR = 201     # Bluetooth HCI H4 with a 4 octet direction
SENT, RECV = 0, 1

# HCI command: Reset (opcode 0x0c03), no parameters
RESET = bytes([0x01, 0x03, 0x0c, 0x00])
# HCI event: Command Complete (0x0e) for Reset, one command allowed, status 0
COMPLETE = bytes([0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00])


def frames():
    f = []
    for _ in range(100):
        f.append(struct.pack('>I', SENT) + RESET)
        f.append(struct.pack('>I', RECV) + COMPLETE)
    f.extend(struct.pack('>I', SENT) + RESET for _ in range(70))
    f.append(struct.pack('>I', RECV) + COMPLETE)
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'bthci_evt-lookback.pcap'), frames(), linktype=LT_H4_PHDR)


if __name__ == '__main__':
    main()
