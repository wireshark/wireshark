#!/usr/bin/env python3
# Generates test/captures/gsm_a_rp_json.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic GSM A RP capture, many SMS parts after a JSON part.
Usage: mkgsm_a_rp_json.py <outdir>

Writes gsm_a_rp_json.pcap: one HTTP request (TCP port 80, two segments)
with a multipart/related body of a JSON part (1 KB) and 20
application/vnd.3gpp.sms parts that refer to it, each an RP-SMMA message.
The Content-ID of the SMS parts does not match the contentId of the JSON part,
so every part is dissected as an RP message. Every part used to copy and parse
the whole JSON part again.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

PARTS = 20


def main(outdir):
    js = ('{"smsPayload":{"contentId":"match"},"pad":"%s"}' % ('a' * 1024)).encode()
    body = b'--b\r\nContent-Type: application/json\r\n\r\n' + js + b'\r\n'
    part = (b'--b\r\nContent-Type: application/vnd.3gpp.sms\r\n'
            b'Content-ID: other\r\n\r\n\x06\x01\r\n')
    body += part * PARTS + b'--b--\r\n'
    hdr = (b'POST /x HTTP/1.1\r\nHost: example.com\r\n'
           b'Content-Type: multipart/related; boundary=b\r\n'
           b'Content-Length: %d\r\n\r\n' % len(body))
    data = hdr + body
    flow = capgen.TcpFlow(sport=40000, dport=80)
    frames = flow.handshake()
    for i in range(0, len(data), 1400):
        frames.append(flow.send(data[i:i + 1400]))
    capgen.write_pcap(os.path.join(outdir, 'gsm_a_rp_json.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
