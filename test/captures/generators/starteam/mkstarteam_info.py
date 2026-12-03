#!/usr/bin/env python3
# StarTeam Info column on later passes capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""StarTeam: the first-PDU-in-frame flag was a static frame number, so a frame
dissected again (tshark -2, the GUI) got a leading " | " in its Info column when it
was the last frame dissected before. The flag is now kept per packet.

Exported PDU for the dissector "starteam": frame 1 is a reply (magic "Alan", packet
size, data size, flags) with four data bytes, the only StarTeam frame; frame 2 holds
two such replies in one PDU. Info must be the same in one pass and in two passes.

Usage: mkstarteam_info.py [<output directory>]

Writes starteam_twopass_info.pcap. Every packet is built here; nothing comes from a
real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap


def main(out):
    reply = struct.pack('>I', 0x416C616E) + struct.pack('<III', 4, 4, 0) + b'data'
    frames = [exported_pdu(reply, proto='starteam'),
              exported_pdu(reply + reply, proto='starteam')]
    write_pcap(os.path.join(out, 'starteam_twopass_info.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main(sys.argv[1] if len(sys.argv) > 1 else '.')
