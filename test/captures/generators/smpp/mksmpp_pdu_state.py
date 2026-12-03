#!/usr/bin/env python3
# Generates test/captures/smpp_pdu_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMPP over TCP port 2775: PDUs of one frame and optional parameters.

Frame 1: a submit_sm whose user data header is longer than the message
(malformed, an exception inside the GSM SMS dissector).
Frame 2: a segment with three PDUs: a submit_sm with a concatenation UDH
(fragment 1 of 2), the malformed submit_sm of frame 1, and a plain
submit_sm with no UDH. All three are dissected, the malformed one is
reported, and the addresses are restored after its exception.
Frame 3: a submit_sm with optional parameters whose declared length is
longer than the fixed size of the parameter (sar_msg_ref_num with four
octets, sar_total_segments with two), followed by sar_segment_seqnum.
The TLVs after them are decoded from their declared end.

usage: mksmpp_pdu_state.py <outdir>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def pdu(cmd, seq, body):
    return struct.pack('!IIII', 16 + len(body), cmd, 0, seq) + body


def tlv(tag, val):
    return struct.pack('!HH', tag, len(val)) + val


def submit(udhi, msg, tlvs=b'', seq=1):
    body = b'\x00' + b'\x01\x01' + b'123\x00' + b'\x01\x01' + b'456\x00'
    body += bytes([0x40 if udhi else 0]) + b'\x00\x00' + b'\x00' + b'\x00' + b'\x00\x00'
    body += bytes([0xF0 if udhi else 0x00]) + b'\x00' + bytes([len(msg)]) + msg + tlvs
    return pdu(0x00000004, seq, body)


frag = submit(True, b'\x05\x00\x03\x01\x02\x01' + b'ABCDEFG', seq=1)
bad = submit(True, b'\x20' + b'\x00' * 5, seq=2)
plain = submit(False, b'hello', seq=3)
tlvs = tlv(0x020C, b'\x00\x01\x99\x99') + tlv(0x020E, b'\x02\x77') + tlv(0x020F, b'\x01')
walk = submit(False, b'', tlvs, seq=4)

out = sys.argv[1] if len(sys.argv) > 1 else '.'
flow = capgen.TcpFlow(40500, 2775)
frames = [flow.send(bad), flow.send(frag + bad + plain), flow.send(walk)]
capgen.write_pcap(os.path.join(out, 'smpp_pdu_state.pcap'), frames)
