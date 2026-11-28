#!/usr/bin/env python3
# Generates test/captures/ctdb_reply.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the request/reply matching of the CTDB
dissector (packet-ctdb.c).

A control reply is decoded according to the control of the request with
the same request id. Two requests that use the same id (here 5) replace
each other in the per-conversation tree, so the reply has to be tied to
the request it followed when the frame is dissected for the first time,
and be decoded the same way on every later pass.

Usage: mkctdb_reply.py <output directory>

Writes ctdb-reply.pcap (TCP port 4379, found by the CTDB heuristic):
  1  REQ_CONTROL GET_RECMODE, id 5, node 0 to 1
  2  REPLY_CONTROL id 5, status 1 (RECOVERY ACTIVE), node 1 to 0
  3  REQ_CONTROL PROCESS_EXISTS (pid 1234), id 5, node 0 to 1
  4  REPLY_CONTROL id 5, status 0, node 1 to 0
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap  # noqa: E402


def hdr(op, dst, src, reqid, bodylen):
    return struct.pack('<IIIIIIII', 32 + bodylen, 0x43544442, 1, 2, op, dst, src, reqid)


def req_control(ctrl, data):
    body = struct.pack('<I', ctrl) + b'\0' * 4 + struct.pack('<QIII', 0, 1, 0, len(data)) + data
    return hdr(7, 1, 0, 5, len(body)) + body


def reply_control(status):
    body = struct.pack('<III', status, 0, 0)
    return hdr(8, 0, 1, 5, len(body)) + body


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = TcpFlow(40002, 4379)
    frames = [flow.send(req_control(15, b'')),
              flow.recv(reply_control(1)),
              flow.send(req_control(0, struct.pack('<I', 1234))),
              flow.recv(reply_control(0))]
    write_pcap(os.path.join(out, 'ctdb-reply.pcap'), frames)


if __name__ == '__main__':
    main()
