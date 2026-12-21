#!/usr/bin/env python3
# Gob capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Gob streams for edge cases of the Gob decoder.

Usage: mkgob.py [<output directory>]

Writes one capture per stream, each one TCP segment:

- type_name_missing.pcap: a type definition without a type name,
  followed by a data item.
- struct_empty_slice.pcap: a struct whose only field is an empty
  []string, as encoding/gob writes it. The data item holds no field.
- array_undefined_type.pcap: a [3]uint type definition whose element
  type identifier is 32, which has no definition, followed by a data
  item. The decoder must mark it malformed and not crash.

The tests in test/suite_dissectors/group_gob.py read them from
test/captures/gob/. Every packet is built here; nothing comes from a
real network.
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

# gob.NewEncoder(w).Encode(struct{ L []string }{})
STRUCT_EMPTY_SLICE = bytes.fromhex(
    '1eff810301010957697468536c69636501ff8200010101014c01ff8400000016ff83'
    '020101085b5d737472696e6701ff8400010c000003ff8200')

# gob.NewEncoder(w).Encode([3]uint{56789, 10001, 1023}), with the element
# type identifier of the array type definition changed from 3 (0x06) to
# 32 (0x40).
ARRAY_UNDEFINED_TYPE = bytes.fromhex(
    '0d7f010102ff80000140010600000dff800003feddd5fe2711fe03ff')

STREAMS = {
    'type_name_missing.pcap': TYPE_DEFINITION + DATA_ITEM,
    'struct_empty_slice.pcap': STRUCT_EMPTY_SLICE,
    'array_undefined_type.pcap': ARRAY_UNDEFINED_TYPE,
}


def main():
    for name, stream in STREAMS.items():
        flow = TcpFlow(sport=40000, dport=40001)
        write_pcap(os.path.join(OUT, name), [flow.send(stream)])


if __name__ == '__main__':
    main()
