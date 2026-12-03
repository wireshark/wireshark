#!/usr/bin/env python3
# Generates test/captures/tcap_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic Exported PDU capture for the TCAP dissector: the reproducers of
two robustness fixes.  Usage: mktcap_robust.py <output directory>

Writes tcap-robustness.pcap (LINKTYPE_WIRESHARK_UPPER_PDU, dissector "tcap",
the IPv4 addresses are given in the exported PDU tags):

  frame 1       a Begin whose component portion holds 490 plain Invokes and
                then 20 Invokes with a 16 level deep parameter that runs past
                its constructor.  TCAP dissects the parameter itself (GSM MAP
                does not know the operation) and the exception is caught per
                component; the dissection depth used to leak until
                increment_dissection_depth() asserted.
  frames 2-5    two Begins with the same originating transaction id from
                two source addresses, and the two Ends for them: the SRT
                matching must keep the two sessions apart.
  frames 6-21   four Begins with transaction id a, the four Continues from
                the responder (otid S-a, dtid a: the ids all add up to S),
                the four Continues from the initiator (otid a, dtid S-a) and
                the four Ends: one SRT session per transaction.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def blen(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + blen(len(content)) + content


def epdu(src, dst, pdu):
    tags = (capgen.exp_pdu_tag(20, bytes(map(int, src.split('.'))))
            + capgen.exp_pdu_tag(21, bytes(map(int, dst.split('.')))))
    return capgen.exported_pdu(pdu, proto='tcap', extra=tags)


def tid(n):
    return struct.pack('>I', n)


def begin(otid):
    return tlv(0x62, tlv(0x48, tid(otid)))


def cont(otid, dtid):
    return tlv(0x65, tlv(0x48, tid(otid)) + tlv(0x49, tid(dtid)))


def end(dtid):
    return tlv(0x64, tlv(0x49, tid(dtid)))


def depth_leak():
    plain = tlv(0xa1, tlv(0x02, b'\x01') + tlv(0x02, b'\x01'))
    # 16 nested constructors; the innermost holds a primitive whose length
    # runs past its constructor.
    param = b'\x04\x05'
    for _ in range(16):
        param = tlv(0x30, param)
    leak = tlv(0xa1, tlv(0x02, b'\x01') + tlv(0x02, b'\x01') + param)
    comps = plain * 490 + leak * 20
    return tlv(0x62, tlv(0x48, tid(0x0f000001)) + tlv(0x6c, comps))


def main(out):
    A, B, C = '192.0.2.1', '192.0.2.2', '192.0.2.3'
    frames = [epdu(A, B, depth_leak())]
    # same otid from two sources
    frames += [epdu(A, B, begin(0x11223344)),
               epdu(C, B, begin(0x11223344)),
               epdu(B, A, end(0x11223344)),
               epdu(B, C, end(0x11223344))]
    # ids with the same sum
    S = 0x40000000
    ids = (1, 2, 3, 4)
    frames += [epdu(A, B, begin(a)) for a in ids]
    frames += [epdu(B, A, cont(S - a, a)) for a in ids]
    frames += [epdu(A, B, cont(a, S - a)) for a in ids]
    frames += [epdu(A, B, end(S - a)) for a in ids]
    capgen.write_pcap(os.path.join(out, 'tcap-robustness.pcap'), frames,
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
