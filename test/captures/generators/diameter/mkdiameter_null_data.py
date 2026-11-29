#!/usr/bin/env python3
# Generates test/captures/diameter_null_data.pcap.gz and
# diameter_dup_ids.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Diameter reproducers.  Every packet is built here; nothing comes from a
# real network.
#
# diameter_null_data.pcap: Exported PDU records that name a Diameter AVP
# dissector table (diameter.base or diameter.3gpp) and an AVP code call the
# AVP dissector with data == NULL, where it expects a diam_sub_dis_t.
# One record per entry that used to dereference it, and a control record
# that carries a complete Diameter message.
#
# diameter_dup_ids.pcap: two requests with the same Hop-by-Hop and
# End-to-End identifiers (a retransmission) and answers; the request/answer
# matching has to give the same result in one and two passes.
#
# Usage: mkdiameter_null_data.py <outdir>
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import (LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap, eth, ipv4, tcp,
                    IP4_A, IP4_B)

V3GPP = 10415


def avp(code, data, vendor=None, flags=0x40):
    if vendor is not None:
        flags |= 0x80
        hdr = struct.pack('>II', code, (flags << 24) | (12 + len(data))) + struct.pack('>I', vendor)
    else:
        hdr = struct.pack('>II', code, (flags << 24) | (8 + len(data)))
    return hdr + data + b'\0' * (-len(data) % 4)


def diam(cmd, app, avps, request=True, hbh=1, e2e=1):
    body = b''.join(avps)
    flags = 0x80 if request else 0x00
    return (struct.pack('>I', (1 << 24) | (20 + len(body))) + struct.pack('>I', (flags << 24) | cmd)
            + struct.pack('>III', app, hbh, e2e) + body)


# (table, AVP code, payload)
CASES = [
    ('diameter.base', 268, struct.pack('>I', 2001)),
    ('diameter.base', 124, struct.pack('>Q', 1)),
    ('diameter.base', 97, struct.pack('>I', 1)),
    ('diameter.base', 265, struct.pack('>I', V3GPP)),
    ('diameter.3gpp', 1004, b'rule-1'),
    ('diameter.3gpp', 551, struct.pack('>I', 1)),
    ('diameter.3gpp', 23, b'\x40\x00'),
    ('diameter.3gpp', 1407, b'\x21\xf3\x54'),
    ('diameter.3gpp', 2510, b'\x01\x02\x03\x04'),
    ('diameter.3gpp', 3144, bytes(8)),
    ('diameter.3gpp', 909, b'\x01\x02\x03\x04'),
]


def null_data_frames():
    frames = [exported_pdu(pl, table=t, table_value=c) for t, c, pl in CASES]
    ccr = diam(272, 4, [avp(263, b'sess;1'), avp(268, struct.pack('>I', 2001)),
                        avp(264, b'host.example.com')], hbh=11, e2e=11)
    frames.append(exported_pdu(ccr, proto='diameter'))
    return frames


def dup_ids_frames():
    req = diam(272, 4, [avp(263, b'sess;1'), avp(264, b'host.example.com')], hbh=7, e2e=7)
    ans = diam(272, 4, [avp(263, b'sess;1'), avp(268, struct.pack('>I', 2001))],
               request=False, hbh=7, e2e=7)
    ans2 = diam(272, 4, [avp(263, b'sess;2'), avp(268, struct.pack('>I', 2001))],
                request=False, hbh=9, e2e=9)
    req2 = diam(272, 4, [avp(263, b'sess;2'), avp(264, b'host.example.com')], hbh=9, e2e=9)

    def pkt(payload, c2s, seq):
        sport, dport = (40000, 3868) if c2s else (3868, 40000)
        src, dst = (IP4_A, IP4_B) if c2s else (IP4_B, IP4_A)
        seg = tcp(payload, sport, dport, seq=seq, ack=1, src=src, dst=dst)
        return eth(ipv4(seg, 6, src, dst), 0x0800)

    # Request twice, one answer, a second answer before its request.
    return [pkt(req, True, 1), pkt(req, True, 1 + len(req)),
            pkt(ans, False, 1), pkt(ans2, False, 1 + len(ans)),
            pkt(req2, True, 1 + 2 * len(req))]


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'diameter-null-data.pcap'), null_data_frames(),
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
    write_pcap(os.path.join(out, 'diameter-dup-ids.pcap'), dup_ids_frames())
