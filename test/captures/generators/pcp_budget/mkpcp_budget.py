#!/usr/bin/env python3
# PCP label and value offsets that share data, and the PMID name map
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Performance Co-Pilot (TCP 44321):

- a LABEL PDU whose labels all refer to the same value, longer than the
  label set JSON: pcp.label.budget expert info,
- a RESULT PDU whose instances all point to one value block, larger than
  the PDU can hold for that many instances: pcp.value.budget expert info,
- a FETCH sent before the PMNS_NAMES / PMNS_IDS exchange that names its
  metric, then the same FETCH again: the first shows no metric name, in
  one pass and in two.

Usage: mkpcp_budget.py [<output directory>]

Writes pcp_budget.pcap.

Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap  # noqa: E402

PDU_RESULT, PDU_FETCH = 0x7001, 0x7003
PDU_PMNS_IDS, PDU_PMNS_NAMES, PDU_LABEL = 0x700d, 0x700e, 0x7013
PM_VAL_DPTR, PM_TYPE_STRING = 1, 6
PMID = 0x00400001


def pcp(pdu_type, body, from_id=1):
    return struct.pack('!III', 12 + len(body), pdu_type, from_id) + body


def label_pdu(nlabels, vlen):
    """nlabels labels that all point to the same vlen-byte value, in a
    label set whose JSON is only vlen bytes long."""
    json_start = 12 + 16 + 16 + nlabels * 8
    body = struct.pack('!iiii', 1, 1, 0, 1)
    body += struct.pack('!iiII', 0, nlabels, json_start, vlen)
    body += struct.pack('!HBBHH', 0, 255, 0, 0, vlen) * nlabels
    body += b'\xff' * vlen
    return pcp(PDU_LABEL, body)


def result_pdu(ninst, vlen):
    """ninst instances that all point to one string block of vlen bytes."""
    blk_off = 12 + 8 + 4 + 4 + 4 + 4 + ninst * 8
    body = struct.pack('!III', 0, 0, 1)
    body += struct.pack('!IiI', PMID, ninst, PM_VAL_DPTR)
    body += struct.pack('!II', 0, blk_off // 4) * ninst
    body += struct.pack('!I', (PM_TYPE_STRING << 24) | (vlen + 4)) + b'\xff' * vlen
    return pcp(PDU_RESULT, body)


def build():
    flow = TcpFlow(sport=50000, dport=44321)
    frames = []
    frames.append(flow.send(label_pdu(40, 320)))
    frames.append(flow.send(result_pdu(40, 320)))
    fetch = pcp(PDU_FETCH, struct.pack('!I', 0) + bytes(8) + struct.pack('!II', 1, PMID))
    names = pcp(PDU_PMNS_NAMES, struct.pack('!III', 4, 0, 1) + struct.pack('!I', 3) + b'foo\0')
    ids = pcp(PDU_PMNS_IDS, struct.pack('!II', 0, 1) + struct.pack('!I', PMID))
    frames.append(flow.send(fetch))
    frames.append(flow.send(names))
    frames.append(flow.recv(ids))
    frames.append(flow.send(fetch))
    return frames


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'pcp_budget.pcap'), build())
