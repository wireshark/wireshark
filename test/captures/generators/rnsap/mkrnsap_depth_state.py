#!/usr/bin/env python3
# Generates test/captures/rnsap_depth_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RNSAP over M3UA (SCTP PPID 3, port 2905) and SCCP UDT to SSN 143; every
# SCTP DATA chunk carries one RNSAP PDU (RadioLinkDeletionRequest).
#   frame 1  chunk 1: RL-InformationList IE (id 125) nested 33 levels with the
#            innermost list cut: the dissection throws, SCTP goes on
#            chunk 2: a valid request with one level of IE nesting
#   frame 2  the valid request alone (control)
# The valid request must be dissected the same way in both frames: the
# nesting counter and the dissection depth of the failed chunk used to stay
# raised, so chunk 2 got "Information elements nested too deeply".
# usage: mkrnsap_depth_state.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, sctp, sctp_data, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def per_len(n):
    return bytes([n]) if n < 128 else bytes([0x80 | (n >> 8), n & 0xff])


def ie_field(ie_id, crit, value):
    return struct.pack('!H', ie_id) + bytes([crit]) + per_len(len(value)) + value


def rl_list(items, claimed):
    return bytes([(claimed - 1) << 4]) + items


def nest(levels):
    v = rl_list(ie_field(125, 0x80, b'\x00'), 2)          # innermost list claims 2 items
    for _ in range(levels - 1):
        v = rl_list(ie_field(125, 0x80, v), 1)
    return v


def rnsap_pdu(container):
    msg = b'\x00' + container
    return b'\x00\x0f\x40\x00' + per_len(len(msg)) + msg


def m3ua_sccp(pdu, ssn=143):
    called = bytes([2, 0x42, ssn])
    sccp = bytes([0x09, 0x00, 3, 5, 7]) + called + called + bytes([len(pdu)]) + pdu
    pd = struct.pack('!IIBBBB', 1, 2, 3, 2, 0, 0) + sccp
    param = struct.pack('!HH', 0x0210, 4 + len(pd)) + pd
    param += b'\0' * (-len(param) % 4)
    return struct.pack('!BBBBI', 1, 0, 1, 1, 8 + len(param)) + param


deep = rnsap_pdu(b'\x00\x01' + ie_field(125, 0x80, nest(32)))
# RL-InformationList with one RL-Information-RL-DeletionRqst (id 114), rL-ID 5
good = rnsap_pdu(b'\x00\x01' + ie_field(125, 0x80, rl_list(ie_field(114, 0x80, bytes([5 << 1])), 1)))

tsn = [1]


def packet(pdus):
    chunks = b''
    for p in pdus:
        chunks += sctp_data(m3ua_sccp(p), tsn[0], 3, ssn=tsn[0] - 1)
        tsn[0] += 1
    return eth(ipv4(sctp(chunks, 2905, 2905, 0x01020304), 132), 0x0800)


path = os.path.join(out, 'rnsap_depth_state.pcap')
write_pcap(path, [packet([deep, good]), packet([good])])
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
