#!/usr/bin/env python3
# Generates test/captures/uma_ie_length.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate uma_ie_length.pcap: UMA URR information elements with short lengths.

Usage: mkuma_ie_length.py <outdir>

One TCP connection to port 14001 (UMA over TCP, on by default). Each segment
is one URR PDU (protocol discriminator 1, message type 1):
  frame 4: three AP Service Name IEs (61) of length 0, then a UMA Release
           Indicator; the dissector used to add a string item of length -1,
           a copy of the rest of the PDU, for each of them
  frame 5: Radio Identity (3) and MS Radio Identity (96) of length 1, the
           type octet without a MAC address
  frame 6: GAN/UNC IP address (97) of length 1, and of length 4 (the type
           octet and only three address octets)
  frame 7: IP address (97) of length 5 and AP Service Name (61) of length 5,
           both well formed
All addresses are documentation addresses.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def ie(iei, value=b''):
    return bytes([iei, len(value)]) + value


def pdu(*ies):
    body = bytes([0x01, 0x01]) + b''.join(ies)
    return struct.pack('!H', len(body)) + body


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = capgen.TcpFlow(50000, 14001)
    frames = flow.handshake()
    frames.append(flow.send(pdu(ie(61), ie(61), ie(61), ie(2, b'\x00'))))
    frames.append(flow.send(pdu(ie(3, b'\x00'), ie(96, b'\x00'))))
    frames.append(flow.send(pdu(ie(97, b'\x21'), ie(97, b'\x21\x01\x02\x03'))))
    frames.append(flow.send(pdu(ie(97, b'\x21\xc0\x00\x02\x09'), ie(61, b'\x00ssid'))))
    capgen.write_pcap(os.path.join(out, 'uma_ie_length.pcap'), frames)


if __name__ == '__main__':
    main()
