#!/usr/bin/env python3
# AVDTP reached from ATT and RFCOMM through the bluetooth.uuid table
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""The AVDTP dissector is registered for the UUID 0x0019 in the
"bluetooth.uuid" table, which several dissectors call with their own private
data. It cast any data to the L2CAP data and followed its pointers; the
registration key never matched while it was "19", so this was latent. It now
only uses the data when L2CAP is the previous layer.

Usage: mkbtavdtp_uuid_callers.py [<output directory>]

Writes btavdtp-uuid-callers.pcap (Bluetooth HCI H4 with direction):
  1       connection complete (ACL handle 1)
  2-5     SDP: the remote device has a service with the UUID 0x0019 on
          RFCOMM channel 3
  6-11    L2CAP channel for RFCOMM, RFCOMM session and channel 3 (SABM, UA)
  12      data on the RFCOMM channel of that service
  13-14   an ATT Find By Type Value Request for the attribute type 0x0019 and
          its response
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(here, '..', 'shared'))
sys.path.insert(1, os.path.join(here, '..', 'bthsp'))

from capgen import write_pcap  # noqa: E402
from mkbthsp import (CH3, R_DCID, R_SCID, RECV, SENT, acl, conn_complete,  # noqa: E402
                     l2_connect, rf, sdp_exchange, uih)

LT_H4_PHDR = 201     # Bluetooth HCI H4 with a 4 octet direction


def frames():
    f = [conn_complete()]
    f += sdp_exchange(SENT, [(0x0019, 3)], 0x0040, 0x0041, 1, 1)
    f += l2_connect(SENT, 3, R_SCID, R_DCID, 3)
    f += [rf(SENT, 0, 0x3f), rf(RECV, 0, 0x73)]
    f += [rf(SENT, CH3, 0x3f), rf(RECV, CH3, 0x73)]
    # AVDTP-like octets: transaction 1, single packet, command, Discover
    f.append(uih(SENT, CH3, bytes([0x10, 0x01])))
    # Find By Type Value Request: handles 1 to 0xffff, type 0x0019, value
    att = bytes([0x06]) + struct.pack('<HHH', 0x0001, 0xffff, 0x0019) + bytes([0x00, 0x01, 0x04, 0x00])
    f.append(acl(SENT, 4, att))
    # Its response: one handle range
    f.append(acl(RECV, 4, bytes([0x07]) + struct.pack('<HH', 0x0001, 0x0001)))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'btavdtp-uuid-callers.pcap'), frames(), linktype=LT_H4_PHDR)


if __name__ == '__main__':
    main()
