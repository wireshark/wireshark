#!/usr/bin/env python3
# NetFlow/IPFIX: subTemplateList fan-out, template hash, TCP length 0
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NetFlow/IPFIX (cflow) captures for three resource limits:

  subTemplateList: the items of a list were parsed from 3 bytes into the
      field, but the record advanced by the fixed field length, so the
      items of one field overlapped the following fields and each overlap
      was parsed again as a list: the number of items grew exponentially
      with the length of the data ("NetFlow: Confine a subTemplateList to
      its field").
  template hash: the hash of the template table key was linear in values
      the exporter chooses, so templates with chosen observation domain
      IDs all fell into one bucket ("NetFlow: Use a seeded hash for the
      template table").
  TCP length 0: an IPFIX message over TCP with Length 0 made TCP ask for
      one more segment for ever, so the rest of the stream became one
      growing reassembly ("NetFlow: Fix the PDU length over TCP").

Usage: mknetflow_limits.py [<output directory>]

Writes netflow-limits.pcap (192.0.2.1 -> 192.0.2.2):
  1       UDP 4739: a template of 4 subTemplateList fields of length 6 and a
          leaf template, and a data set of 40 cells that name the first
          template
  2-9     UDP 4739: 8 messages, each a template (ID 256 + n, one octet
          field) and a data set of one record, with observation domain IDs
          chosen so that all the template hashes of the old function were
          equal
  10-15   TCP 4739: an IPFIX message with Length 0 in a segment of 100
          bytes, then 5 segments of 100 bytes
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shared"))

from capgen import TcpFlow, eth, ipv4, udp, write_pcap  # noqa: E402

SRC = '192.0.2.1'
DST = '192.0.2.2'


def ipfix_msg(sets, odid=1, seq=0):
    body = b''.join(sets)
    return struct.pack('!HHIII', 10, 16 + len(body), 1700000000, seq, odid) + body


def set_(sid, content):
    return struct.pack('!HH', sid, 4 + len(content)) + content


def tmpl_rec(tid, fields):
    out = struct.pack('!HH', tid, len(fields))
    for t, ln in fields:
        out += struct.pack('!HH', t, ln)
    return out


def udp_frame(payload, sport):
    return eth(ipv4(udp(payload, sport, 4739, SRC, DST), 17, src=SRC, dst=DST), 0x0800)


def subtemplate_frame(m=32, k=4):
    t, leaf = 256, 257
    tmpl = set_(2, tmpl_rec(t, [(292, 6)] * k) + tmpl_rec(leaf, [(5, 1)]))
    cells = b''
    for c in range(m + 2 * k + 8):
        cells += struct.pack('!BH', 0xff, t if c < m else leaf)
    return udp_frame(ipfix_msg([tmpl, set_(t, cells)]), 40000)


def hash_frames(n=8):
    base = 0x12345678
    frames = []
    for i in range(n):
        tid = 256 + i
        sport = 1024
        odid = (base - (tid << 9) - sport) & 0xffffffff
        msg = ipfix_msg([set_(2, tmpl_rec(tid, [(5, 1)])), set_(tid, b'\x01')], odid=odid)
        frames.append(udp_frame(msg, sport))
    return frames


def tcp_frames(nsegs=6, seglen=100):
    flow = TcpFlow(sport=40100, dport=4739, isn_c=1000)
    first = struct.pack('!HHIII', 10, 0, 1700000000, 0, 1) + bytes(seglen - 16)
    frames = [flow.send(first)]
    for _ in range(nsegs - 1):
        frames.append(flow.send(b'\x00\x0a\x00\x10' + bytes(seglen - 4)))
    return frames


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [subtemplate_frame()] + hash_frames() + tcp_frames()
    write_pcap(os.path.join(outdir, 'netflow-limits.pcap'), frames)


main()
