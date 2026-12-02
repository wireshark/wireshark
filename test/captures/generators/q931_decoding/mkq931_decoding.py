#!/usr/bin/env python3
# Generates test/captures/q931_decoding.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Q.2931, Q.931 and Q.933 messages (Exported PDU, dissector by name) whose
# information elements were decoded wrongly: the rejection reason of the cause
# diagnostic, the default packet size, the second identifier of the Q.2931
# transit delay and the offset of the ATM traffic descriptor.
# usage: mkq931_decoding.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import exported_pdu, write_pcap, LINKTYPE_WIRESHARK_UPPER_PDU

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def q2931(ies):
    body = b''.join(struct.pack('>BBH', ie, 0x80, len(c)) + c for ie, c in ies)
    return bytes([0x09, 0x03, 0x00, 0x00, 0x01, 0x05, 0x80]) + struct.pack('>H', len(body)) + body


def q931(ies):
    return bytes([0x08, 0x01, 0x01, 0x05]) + b''.join(bytes([ie, len(c)]) + c for ie, c in ies)


pkts = [
    # 1: Q.2931 end-to-end transit delay: cumulative 10 ms, maximum 20 ms
    exported_pdu(q2931([(0x42, bytes([0x01, 0x00, 0x0a, 0x03, 0x00, 0x14]))]), proto='q2931'),
    # 2: Q.2931 ATM traffic descriptor, last IE in the frame: forward peak CLP0 = 100
    exported_pdu(q2931([(0x59, bytes([0x82, 0x00, 0x00, 0x64]))]), proto='q2931'),
    # 3: Q.2931 cause call rejected, diagnostic: IE missing + IE id 0x70
    exported_pdu(q2931([(0x08, bytes([0x80, 0x95, 0x84, 0x70]))]), proto='q2931'),
    # 4: Q.931 cause call rejected, diagnostic IE missing + IE id 0x70
    exported_pdu(q931([(0x08, bytes([0x80, 0x95, 0x84, 0x70]))]), proto='q931'),
    # 5: Q.931 bearer capability with layer 3 user specified, packet size 2^7 = 128
    exported_pdu(q931([(0x04, bytes([0x88, 0x90, 0x70, 0x07]))]), proto='q931'),
    # 6: Q.933 cause call rejected
    exported_pdu(q931([(0x08, bytes([0x80, 0x95, 0x84, 0x70]))]), proto='q933'),
]
path = os.path.join(out, 'q931_decoding.pcap')
write_pcap(path, pkts, linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
