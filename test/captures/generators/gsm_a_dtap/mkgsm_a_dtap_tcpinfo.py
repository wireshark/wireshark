#!/usr/bin/env python3
# Generates test/captures/gsm_a_dtap_tcpinfo.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic NAS-5GS over TCP capture. Usage: mkgsm_a_dtap_tcpinfo.py <outdir>

Writes gsm_a_dtap_tcpinfo.pcap, one TCP connection to port 5000 (the test
sets "Decode As" TCP port 5000 -> NAS-5GS). Each TCP segment is a two octet
length and a NAS-5GS message with the extended protocol discriminator 0x0f
(GSM A test procedure), which NAS-5GS hands to the GSM A DTAP dissector.
The TCP dissector's data argument (struct tcpinfo) used to be forwarded to
DTAP, which read it as an SCCP message info.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def main(outdir):
    flow = capgen.TcpFlow(sport=40000, dport=5000)
    frames = flow.handshake()
    # Test procedure message: EPD 0x0f, message type 0x00 (CLOSE TCH LOOP CMD)
    # and its sub-channel octet; sent three times.
    for nas in (bytes([0x0f, 0x00, 0x00]),) * 3:
        frames.append(flow.send(struct.pack('!H', len(nas)) + nas))
    capgen.write_pcap(os.path.join(outdir, 'gsm_a_dtap_tcpinfo.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
