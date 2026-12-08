#!/usr/bin/env python3
# Generates test/captures/zvt_tlv_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the ZVT TLV limit capture: mkzvt_tlv.py <outdir>.

One TCP connection to port 20007 (needs -o zvt.tcp.port:20007) with:
  - an APDU whose subsequence TLV holds the header of a longer TLV that
    starts on the next small TLV (child longer than its parent);
  - an APDU whose nested TLVs all claim more than the APDU holds (an
    exception at the deepest nesting level), followed by an ordinary APDU in the same
    segment (the nesting depth must be back to zero);
  - requests and completions, to compare the links between them in one
    and two passes.
Writes zvt_tlv_limits.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import TcpFlow, write_pcap


def status_apdu(container_body, tlv_total):
    '''Status information (0x040F) holding a TLV container (tag 0x06)'''
    container = bytes([0x06, 0x82]) + struct.pack('>H', tlv_total) + container_body
    return bytes([0x04, 0x0F, 0xFF]) + struct.pack('<H', len(container)) + container


def fanout_apdu(top_len, m):
    unit = bytes([0x24, 0x04, 0x24, 0x82]) + struct.pack('>H', m)
    body_len = top_len + 4 * (m + 6) + 64
    body = (unit * (body_len // 6 + 1))[:body_len]
    return status_apdu(body, top_len)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = TcpFlow(40000, 20007)
    frames = flow.handshake()
    # frame 4: the child TLV is longer than its parent
    frames.append(flow.recv(fanout_apdu(60, 30)))
    # frame 5: eight nested subsequences, each claiming the length of the
    # next one, the innermost text TLV claims 200 bytes that are not there
    # (an exception at the deepest level); the second APDU is an ordinary one
    claimed = 3 + 200
    body = bytes([0x07, 0x81, 200]) + b'A'
    for _ in range(8):
        body = bytes([0x24, 0x81, claimed]) + body
        claimed += 3
    apdu1 = status_apdu(body, claimed)
    text = bytes([0x07, 0x02]) + b'OK'
    body2 = bytes([0x24, len(text)]) + text
    apdu2 = status_apdu(body2, len(body2))
    frames.append(flow.recv(apdu1 + apdu2))
    # frames 6-9: registration / completion twice (requests from the ECR)
    registration = bytes([0x06, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00])
    completion = bytes([0x80, 0x00, 0x00])
    frames.append(flow.send(registration))
    frames.append(flow.recv(completion))
    frames.append(flow.send(registration))
    frames.append(flow.recv(completion))
    write_pcap(os.path.join(outdir, 'zvt_tlv_limits.pcap'), frames)


if __name__ == '__main__':
    main()
