#!/usr/bin/env python3
# Generates test/captures/negoex_offset_wrap.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NEGOEX messages whose length is beyond the payload.

Two ALERT messages: the first is 72 octets, the second claims a message
length of 2^32 - 72, so that the next offset would wrap to 0.
  frame 1  Exported PDU naming the "negoex" dissector
  frame 2  HTTP GET with Authorization: Negotiate (TCP 80), the messages in
           a GSS-API token behind the NegoEx OID
Synthetic addresses only.

Usage: mknegoex_offset_wrap.py [outdir]
"""
import base64
import gzip
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402


def negoex_msg(mtype, seq, msg_len, body):
    return b'NEGOEXTS' + struct.pack('<IIII', mtype, seq, 40, msg_len) + b'\x11' * 16 + body


def main(out):
    alert_body = (b'\x22' * 16 + struct.pack('<I', 0xC000006D) +
                  struct.pack('<IHH', 0, 0, 0) + b'\0' * 4)
    negoex = (negoex_msg(7, 0, 72, alert_body) +
              negoex_msg(7, 1, (1 << 32) - 72, alert_body))
    # [APPLICATION 0] { OID 1.3.6.1.4.1.311.2.2.30, NEGOEX messages }
    inner = bytes.fromhex('060a2b06010401823702021e') + negoex
    assert len(inner) < 256
    gss = bytes([0x60, 0x81, len(inner)]) + inner
    req = (b'GET / HTTP/1.1\r\nHost: example.invalid\r\nAuthorization: Negotiate ' +
           base64.b64encode(gss) + b'\r\n\r\n')
    pdu = capgen.exported_pdu(negoex, proto='negoex')
    http = capgen.TcpFlow(40000, 80).send(req)
    w = capgen.Pcapng()
    w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    w.interface(capgen.LINKTYPE_ETHERNET)
    w.packet(0, pdu, ts=capgen.ts_seconds(0))
    w.packet(1, http, ts=capgen.ts_seconds(1))
    path = os.path.join(out, 'negoex_offset_wrap.pcapng')
    w.write(path)
    with open(path, 'rb') as f:
        data = f.read()
    with open(path + '.gz', 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))
    os.unlink(path)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
