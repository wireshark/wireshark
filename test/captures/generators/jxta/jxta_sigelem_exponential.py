#!/usr/bin/env python3
# Generates test/captures/jxta_sigelem_exponential.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""JXTA messages with a chain of nested signature elements (synthetic).

Usage: jxta_sigelem_exponential.py <outdir>

Two JXTA-over-UDP messages: a message whose first element starts a chain of 8 elements where every
element except the last one has the signature flag, and a plain message
with one element.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap  # noqa: E402


def element_chain(n):
    out = b''
    for i in range(n):
        flags = 0x04 if i < n - 1 else 0x00     # JXTAMSG1_ELMFLAG_SIGNATURE
        out += b'jxel' + bytes([0, flags]) + struct.pack('>H', 0) + struct.pack('>I', 0)
    return out


def jxta_udp(n):
    msg = b'jxmg' + bytes([0]) + struct.pack('>H', 0) + struct.pack('>H', 1) + element_chain(n)
    hdr = b''
    for name, val in ((b'content-type', b'application/x-jxta-msg'),
                      (b'content-length', struct.pack('>Q', len(msg)))):
        hdr += bytes([len(name)]) + name + struct.pack('>H', len(val)) + val
    return b'JXTA' + hdr + b'\x00' + msg


def frame(n):
    return eth(ipv4(udp(jxta_udp(n), 34567, 45678), 17), 0x0800)


write_pcap(os.path.join(sys.argv[1] if len(sys.argv) > 1 else '.', 'jxta_sigelem_exponential.pcap'),
           [frame(8), frame(1)])
