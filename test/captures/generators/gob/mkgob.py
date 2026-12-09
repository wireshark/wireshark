#!/usr/bin/env python3
# Gob capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Gob streams that the Gob decoder cannot decode completely.

Usage: mkgob.py [<output directory>]

Writes type_name_missing.pcap: one TCP segment that holds a type
definition without a type name, followed by a data item. The tests in
test/suite_dissectors/group_gob.py read it from test/captures/gob/.
Every packet is built here; nothing comes from a real network.
"""

import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

OUT = sys.argv[1] if len(sys.argv) > 1 else '.'

# A type definition fragment: length 4, type id -2 (0x03), then a wireType
# whose fields stop before the type name.
TYPE_DEFINITION = bytes.fromhex('04' '03' '020101')

# A data item fragment: length 16, type id 2, then zeros.
DATA_ITEM = bytes.fromhex('10' '04') + bytes(15)


def main():
    flow = TcpFlow(sport=40000, dport=40001)
    frames = [flow.send(TYPE_DEFINITION + DATA_ITEM)]
    write_pcap(os.path.join(OUT, 'type_name_missing.pcap'), frames)


if __name__ == '__main__':
    main()
