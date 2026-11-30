#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Generates test/captures/lbtru_epdu_client_confusion.pcap.gz
# Usage: lbtru_epdu_client_confusion.py [outdir]
#
# Two LBT-RU data PDUs in Exported PDUs naming "lbtru" without address or port
# tags: the transport and client conversation keys are both (none, none, 0, 0).
# With lbtru.sequence_analysis the client lookup once used the transport as a
# client.
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else '.'

frames = []
for sqn in (1, 2):
    pdu = struct.pack('!BBH', 0x00, 0x00, 0x0000) + struct.pack('!II', sqn, 0) + b'\0' * 16
    frames.append(capgen.exported_pdu(pdu, proto='lbtru'))
capgen.write_pcap(os.path.join(out, 'lbtru_epdu_client_confusion.pcap'), frames, linktype=252)
