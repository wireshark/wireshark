#!/usr/bin/env python3
# Generates test/captures/mq_headers.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""WebSphere MQ structures whose fields were decoded at the wrong place or
with the wrong type ("MQ: Fix IIH, OD record offsets and two field types"):

  IIH: the offset past an IMS header was only advanced when a tree was
      built, so the payload handed to the next dissector started at another
      place on the first pass of "tshark -2" than on the second.
  OD:  the object records and response records of a distribution list were
      decoded at the start of the OD instead of at the offsets in it.
  LPOO: the queue protection values were read with the string encoding
      (any string encoding but the default counts as little endian)
      instead of the integer encoding of the message.
  XA:  the format ID of an XA transaction ID is a number, not a string.

Usage: mkmq_headers.py [<output directory>]

Writes mq-headers.pcap, one TCP connection to port 1414 (192.0.2.1 ->
192.0.2.2), a handshake (frames 1-3) and then:
  4  MQOPEN with an OD version 2 for a distribution list of two records:
     object records QUEUE.ONE/QM.ONE and QUEUE.TWO/QM.TWO at offset 200
     and response records (completion 1, reason 2 and 3, 4) at offset 392
  5  MQPUT of format MQIMS with an IIH (format MQADMIN), an IMS message
     (LL ZZ, transaction CODE0001, 4 octets of data) and a PCF header
  6  LPOO (big endian) with the queue protection values 0x01020304 and 0
  7  XA_START with the XID format ID 4660, global ID ABCD, branch XY
Every packet is built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def tsh(opcode, body):
    """28-byte TSH, big endian, CCSID 819, first and last segment."""
    h = b'TSH ' + struct.pack('>I', 28 + len(body)) + bytes([1, opcode, 0x30, 0]) + b'\0' * 8
    h += struct.pack('>IHH', 0x111, 819, 0)
    return h + body


def api():
    return struct.pack('>IIII', 0, 0, 0, 1)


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


def mqopen_od():
    od = bytearray(200)
    od[0:4] = b'OD  '
    struct.pack_into('>I', od, 4, 2)                    # version 2
    struct.pack_into('>I', od, 8, 1)                    # queue
    od[12:60] = b'DISTRIBUTION.LIST'.ljust(48)
    struct.pack_into('>I', od, 168, 2)                  # records present
    struct.pack_into('>I', od, 184, 200)                # offset of the object records
    struct.pack_into('>I', od, 188, 200 + 2 * 96)       # offset of the response records
    recs = b''
    for q, qm in ((b'QUEUE.ONE', b'QM.ONE'), (b'QUEUE.TWO', b'QM.TWO')):
        recs += q.ljust(48) + qm.ljust(48)
    resp = struct.pack('>IIII', 1, 2, 1, 3)
    return tsh(0x83, api() + bytes(od) + recs + resp + struct.pack('>I', 0x20))


def mqput_iih():
    iih = bytearray(84)
    iih[0:4] = b'IIH '
    struct.pack_into('>III', iih, 4, 1, 84, 0x111)      # version, length, encoding
    struct.pack_into('>I', iih, 16, 819)
    iih[20:28] = b'MQADMIN '
    ims = struct.pack('>HH', 16, 0) + b'CODE0001' + b'\xde\xad\xbe\xef'
    pcf = struct.pack('>9I', 1, 36, 1, 0, 1, 1, 0, 0, 0)
    payload = bytes(iih) + ims + pcf
    body = api() + md(b'MQIMS') + pmo() + struct.pack('>I', len(payload)) + payload
    return tsh(0x86, body)


def lpoo():
    m = bytearray(488)
    m[0:4] = b'LPOO'
    struct.pack_into('>II', m, 4, 0, 0x10)              # version 0, options
    m[32:80] = b'QPROTECT'.ljust(48)
    struct.pack_into('>I', m, 80, 0x01020304)
    return tsh(0x06, bytes(m))


def xa_start():
    xa = struct.pack('>IIII', 16, 0, 0x00000000, 1)
    xid = struct.pack('>IBB', 4660, 4, 2) + b'ABCD' + b'XY' + b'\0\0'
    return tsh(0xA1, xa + xid)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = capgen.TcpFlow(sport=40001, dport=1414)
    frames = flow.handshake()
    for m in (mqopen_od(), mqput_iih(), lpoo(), xa_start()):
        frames.append(flow.send(m))
    capgen.write_pcap(os.path.join(outdir, 'mq-headers.pcap'), frames)


main()
