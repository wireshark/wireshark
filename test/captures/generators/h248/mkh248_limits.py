#!/usr/bin/env python3
# Generates test/captures/h248_info_terminations.pcap and
# test/captures/h248_ctx_history.pcap (gzip them with "gzip -n" to commit)
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reproducers of two H.248 (binary BER over UDP) limits in packet-h248.c.

h248_info_terminations.pcap: one AddReq with 200 TerminationIDs; the Info
column lists the first 64 terminations and then " ...".
h248_ctx_history.pcap: 150 messages, each an AddReq of one termination on
context 7, for use with -o h248.ctx_info:TRUE; the context history is
bounded (100 entries then a truncated item) and the terminations of the
messages are not merged.  Usage: mkh248_limits.py <outdir>"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


def blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + blen(len(content)) + content


def term(idbytes):
    return tlv(0x30, tlv(0xa0, b'') + tlv(0x81, idbytes))


def add_req(terms):
    amm = tlv(0xa0, b''.join(terms)) + tlv(0xa1, b'')
    return tlv(0x30, tlv(0xa0, tlv(0xa0, amm)))


def action_request(cid, cmds):
    return tlv(0x30, tlv(0x80, struct.pack('!I', cid)) + tlv(0xa3, b''.join(cmds)))


def trx_request(tid, actions):
    return tlv(0xa0, tlv(0x80, struct.pack('!I', tid)) + tlv(0xa1, b''.join(actions)))


def megaco(transactions, version=3):
    mid = tlv(0xa1, tlv(0xa0, tlv(0x80, bytes([192, 0, 2, 1]))))
    body = tlv(0xa2, tlv(0xa1, b''.join(transactions)))
    return tlv(0x30, tlv(0xa1, tlv(0x80, bytes([version])) + mid + body))


def frame(payload):
    return cg.eth(cg.ipv4(cg.udp(payload, 2945, 2945, cg.IP4_A, cg.IP4_B), 17), 0x0800)


def main(outdir):
    pdu = megaco([trx_request(1, [action_request(1, [add_req(
        [term(struct.pack('!H', i)) for i in range(200)])])])])
    cg.write_pcap(os.path.join(outdir, 'h248_info_terminations.pcap'), [frame(pdu)])
    frames = [frame(megaco([trx_request(k + 1, [action_request(7, [add_req(
        [term(struct.pack('!I', k))])])])])) for k in range(150)]
    cg.write_pcap(os.path.join(outdir, 'h248_ctx_history.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
