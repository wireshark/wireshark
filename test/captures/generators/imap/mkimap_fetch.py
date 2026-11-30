#!/usr/bin/env python3
# Generates test/captures/imap_fetch_lines.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the capture that tests the FETCH parsing of packet-imap.c
(synthetic traffic only, documentation addresses).

One IMAP connection (server port 143) with three server PDUs:

  frames 4-7    "* 1 FETCH ({0}" followed by 336 "* 1 FETCH (" lines in three
                segments and a closing ")": a PDU of 336 lines without a
                literal that is reassembled and then scanned line by line.
  frame 8       "* 2 FETCH (BODY[] {N}" with a mail as the literal.
  frame 9       "* 3 FETCH" with the "(" on the next line, then the literal.

The literals of the last two PDUs are dissected as IMF.

Usage: mkimap_fetch.py [outdir]
"""
import gzip
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

LINE = b'* 1 FETCH (\r\n'
PER = 112


def mail(subject):
    return (b'From: a@example.com\r\nTo: b@example.com\r\nSubject: ' + subject +
            b'\r\nDate: Mon, 02 Nov 2026 10:00:00 +0000\r\n\r\nHello.\r\n')


def build():
    flow = capgen.TcpFlow(40000, 143)
    frames = flow.handshake()
    frames.append(flow.recv(b'* 1 FETCH ({0}\r\n' + LINE * PER))
    frames.append(flow.recv(LINE * PER))
    frames.append(flow.recv(LINE * PER))
    frames.append(flow.recv(b')\r\n'))
    m1 = mail(b'literal after the parenthesis')
    frames.append(flow.recv(b'* 2 FETCH (BODY[] {%d}\r\n' % len(m1) + m1 + b')\r\n'))
    m2 = mail(b'parenthesis on the next line')
    frames.append(flow.recv(b'* 3 FETCH\r\n(BODY[] {%d}\r\n' % len(m2) + m2 + b')\r\n'))
    return frames


if __name__ == '__main__':
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    tmp = os.path.join(outdir, 'imap_fetch_lines.pcap.tmp')
    capgen.write_pcap(tmp, build())
    with open(tmp, 'rb') as f:
        data = f.read()
    os.unlink(tmp)
    with open(os.path.join(outdir, 'imap_fetch_lines.pcap.gz'), 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))
