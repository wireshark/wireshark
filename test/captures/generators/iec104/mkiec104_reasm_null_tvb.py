#!/usr/bin/env python3
# Generates test/captures/iec104_reasm_null_tvb.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# IEC 60870-5-104: secure-authentication segments (S_ER_NA_1) whose
# reassembly id is always 0.  Stream 1 holds two reassemblies completed in
# one TCP segment; stream 2 completes a reassembly in a later segment that
# replaces the entry of the first frame.  On the second pass
# process_reassembled_data() returned NULL and the segment dissector used it.
# Every packet is built here; nothing comes from a real network.
#
# Usage: mkiec104_reasm_null_tvb.py <outdir>
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import struct

from capgen import TcpFlow, write_pcap


def apdu(seg, payload, ns):
    # S_ER_NA_1, VSQ 1, COT 6, common address 1, then the segment byte
    asdu = bytes([87, 1, 6, 0, 1, 0, seg]) + payload
    ctrl = struct.pack('<HH', ns << 1, 0)                        # I-format
    return bytes([0x68, 4 + len(asdu)]) + ctrl + asdu


# Authentication error body: CSQ, USR, AID, ERR, a 7-octet time stamp and an
# empty error text (ELN 0); the reassembled messages are split after 8 octets
HEAD, TAIL = bytes(range(1, 9)), bytes(range(9, 17)) + b'\0\0'

if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    # Stream 1: first and last segments, two reassemblies in one TCP segment
    flow = TcpFlow(40000, 2404)
    frames.append(flow.send(apdu(0x40, HEAD, 0) + apdu(0x80, TAIL, 1) +
                            apdu(0x40, HEAD, 2) + apdu(0x80, TAIL, 3)))
    # Stream 2: a single final segment and a first segment, then a final one
    flow = TcpFlow(40001, 2404)
    frames.append(flow.send(apdu(0xC0, HEAD + TAIL, 0) + apdu(0x40, HEAD, 1)))
    frames.append(flow.send(apdu(0x80, TAIL, 2)))
    write_pcap(os.path.join(out, 'iec104-reasm-null-tvb.pcap'), frames)
