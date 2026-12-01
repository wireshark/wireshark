#!/usr/bin/env python3
# MQ PCF robustness capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MQ PCF (packet-mq-pcf.c): MQPUT messages with a PCF payload that used to
make the dissector loop for a very long time.

 frame 4: MQADMIN, one group whose count is 0xffffffff and whose nested
          parameter has length 0 (the group skip loop ran the count);
 frame 5: the same with three nested groups;
 frame 6: format LPOO with a parameter length of 0xfffffff0 that wrapped the
          offset of the pre-count loop;
 frame 7: MQADMIN with 6 string lists whose string length is 0.

Usage: mkmq_pcf_robust.py [<output directory>]
writes mq_pcf-robust.pcap (rename to mq_pcf_robust.pcap.gz after gzip -9n)
Every packet is built with struct; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def tsh(opcode, body):
    """28-byte TSH, big-endian integers, CCSID 819, first and last segment"""
    h = b'TSH ' + struct.pack('>I', 28 + len(body)) + bytes([1, opcode, 0x30, 0]) + b'\0' * 8
    h += struct.pack('>IHH', 0x111, 819, 0)
    return h + body


def md(fmt):
    m = bytearray(324)
    m[0:4] = b'MD  '
    m[4:8] = struct.pack('>I', 1)
    m[24:28] = struct.pack('>I', 0x111)
    m[28:32] = struct.pack('>I', 819)
    m[32:40] = fmt.ljust(8)[:8]
    return bytes(m)


def pmo():
    p = bytearray(128)
    p[0:4] = b'PMO '
    p[4:8] = struct.pack('>I', 1)
    return bytes(p)


def mqput(fmt, payload):
    """MQPUT: TSH + API header + MD + PMO + put length + payload"""
    body = struct.pack('>IIII', 0, 0, 0, 1) + md(fmt) + pmo() + struct.pack('>I', len(payload)) + payload
    return tsh(0x86, body)


def group_chain(count, depth):
    pcf = struct.pack('>9I', 1, 36, 1, 0, 1, 1, 0, 0, 1)              # MQCFH, one parameter
    pcf += struct.pack('>4I', 20, 16, 8000, count) * depth              # MQCFT_GROUP
    return pcf + struct.pack('>3I', 3, 0, 0)                           # nested parameter of length 0


def lpoo():
    pl = struct.pack('>4I', 3, 16, 0, 0)
    pl += struct.pack('>4I', 3, 0xFFFFFFF0, 0, 0)                      # the length wraps the offset
    return pl + b'\0' * 8


def strlist_empty(n):
    pcf = struct.pack('>9I', 1, 36, 1, 1, 1, 1, 0, 0, n)
    for _ in range(n):
        # MQCFSL: type 6, length 24, parameter 2001, CCSID 819, count 0xffffffff, string length 0
        pcf += struct.pack('>6I', 6, 24, 2001, 819, 0xFFFFFFFF, 0)
    return pcf


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = capgen.TcpFlow(sport=40001, dport=1414, src=capgen.IP4_A, dst=capgen.IP4_B)
    frames = flow.handshake()
    for fmt, payload in ((b'MQADMIN', group_chain(0xffffffff, 1)),
                         (b'MQADMIN', group_chain(0xffffffff, 3)),
                         (b'LPOO', lpoo()),
                         (b'MQADMIN', strlist_empty(6))):
        frames.append(flow.send(mqput(fmt, payload)))
    capgen.write_pcap(os.path.join(outdir, 'mq_pcf-robust.pcap'), frames)


if __name__ == '__main__':
    main()
