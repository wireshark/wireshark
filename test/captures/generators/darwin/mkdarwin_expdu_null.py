#!/usr/bin/env python3
# Generates test/captures/darwin_expdu_null.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the Darwin pcapng option handlers.

The Darwin dissectors are registered in the table
"pcapng_packet_block_option", whose handlers expect the option value of
the pcapng block as their data. An Exported PDU record that names this
table (and a number) reaches them with no data at all; they used to
dereference the null pointer.

The capture is Exported PDU (link-layer type 252). It holds one record
for each of the ten Darwin option codes (32769 .. 32778) with a four
octet payload, then a record with a code no handler uses (32779).

Usage: mkdarwin_expdu_null.py <output directory>

Writes darwin-expdu-null.pcap.
"""

import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap  # noqa: E402

TABLE = 'pcapng_packet_block_option'


def frames():
    return [exported_pdu(b'\x00\x01\x02\x03', table=TABLE, table_value=code)
            for code in range(32769, 32780)]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'darwin-expdu-null.pcap'), frames(),
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
