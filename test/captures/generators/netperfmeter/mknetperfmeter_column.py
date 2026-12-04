#!/usr/bin/env python3
# Generates test/captures/netperfmeter_column.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NetPerfMeter Add Flow messages.

netperfmeter.addflow_retranstrials was registered as BASE_CUSTOM without a
format function, so using it as a custom column reached
DISSECTOR_ASSERT(fmtfunc) outside the dissection and aborted the program
("NetPerfMeter: Use BASE_DEC for the retransmission trials field").

Usage: mknetperfmeter_column.py [<output directory>]

Writes netperfmeter-column.pcapng with two Exported PDU records (dissector
"netperfmeter"), each a 144-octet Add Flow message with retransmission
trials 3 and 70000, and an SCTP packet (192.0.2.1 -> 192.0.2.2, payload
protocol identifier 36) with the first message.
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

import capgen


def add_flow(flow_id, trials):
    m = bytearray(144)
    m[0] = 0x02                                    # NETPERFMETER_ADD_FLOW
    struct.pack_into('>H', m, 2, len(m))
    struct.pack_into('>I', m, 4, flow_id)
    struct.pack_into('>Q', m, 8, 0x1122334455667788)
    m[20:29] = b'test-flow'
    struct.pack_into('>I', m, 60, trials)
    return bytes(m)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = capgen.Pcapng()
    upper = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    ether = w.interface(capgen.LINKTYPE_ETHERNET)
    msgs = [add_flow(1, 3), add_flow(2, 70000)]
    for i, m in enumerate(msgs):
        w.packet(upper, capgen.exported_pdu(m, proto='netperfmeter'), ts=capgen.ts_seconds(i))
    chunk = capgen.sctp_data(msgs[0], 1, 36)
    sctp = capgen.sctp(chunk, 9000, 9001, 0x01020304)
    w.packet(ether, capgen.eth(capgen.ipv4(sctp, 132), 0x0800), ts=capgen.ts_seconds(2))
    w.write(os.path.join(outdir, 'netperfmeter-column.pcapng'))


main()
