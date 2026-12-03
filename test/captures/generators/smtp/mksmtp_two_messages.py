#!/usr/bin/env python3
# Generates test/captures/smtp_two_messages.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMTP (TCP port 25): two DATA transactions that end in one client segment.
Both messages are reassembled and dissected as IMF (subjects "one" and
"two"), the DATA command of the second is not taken as the end of the
first message, and one pass and -2 agree.

usage: mksmtp_two_messages.py <outdir>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'
flow = capgen.TcpFlow(40001, 25)
frames = [
    flow.recv(b'220 mx.example.com ESMTP\r\n'),
    flow.send(b'EHLO client.example.com\r\n'),
    flow.recv(b'250 mx.example.com\r\n'),
    flow.send(b'MAIL FROM:<a@example.com>\r\n'),
    flow.recv(b'250 OK\r\n'),
    flow.send(b'DATA\r\nSubject: one\r\n\r\nbody one\r\n.\r\n'
              b'DATA\r\nSubject: two\r\n\r\nbody two\r\n.\r\nQUIT\r\n'),
    flow.recv(b'250 OK\r\n'),
]
capgen.write_pcap(os.path.join(out, 'smtp_two_messages.pcap'), frames)
