#!/usr/bin/env python3
# Generates test/captures/wsp_bounds.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Small WSP captures for the bounds of header values and capabilities, the
nesting of multipart bodies and an oversized uintvar.

Usage: mkwsp_bounds.py <outdir>
Writes wsp-bounds.pcap into the output directory. Everything is synthetic:
Ethernet/IPv4/UDP frames between 192.0.2.1 and 192.0.2.2.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

import capgen


def uv(v):
    out = [v & 0x7f]
    v >>= 7
    while v:
        out.append(0x80 | (v & 0x7f))
        v >>= 7
    return bytes(reversed(out))


def udp_frame(payload, dport):
    return capgen.eth(capgen.ipv4(capgen.udp(payload, 49152, dport), 17), 0x0800)


def wtp_frames(wsp, seglen):
    """A WTP Invoke (class 2) with the WSP PDU in segments of seglen octets."""
    chunks = [wsp[i:i + seglen] for i in range(0, len(wsp), seglen)]
    tid = 0x0102
    frames = []
    for psn, c in enumerate(chunks):
        ttr = 0x02 if psn == len(chunks) - 1 else 0x00
        if psn == 0:
            hdr = bytes([0x08 | ttr]) + tid.to_bytes(2, 'big') + b'\x02'
        else:
            hdr = bytes([0x28 | ttr]) + tid.to_bytes(2, 'big') + bytes([psn])
        frames.append(udp_frame(hdr + c, 9201))
    return frames


def get_headers(headers):
    # connectionless WSP: TID, PDU type GET (0x40), URI length 0, headers
    return b'\x01\x40\x00' + headers


def connect(caps):
    # TID, Connect (0x01), version 1.0, capability length, headers length 0
    return b'\x01\x01\x10' + uv(len(caps)) + b'\x00' + caps


def cap(ident, value):
    return uv(len(ident) + len(value)) + ident + value


def mms_nest(levels):
    inner = b'\x8c\x80\x98x\x00'        # m-send-req, Transaction-Id "x"
    for _ in range(levels):
        # one multipart entry: headers length 1 (content type only), data
        # length, content type application/vnd.wap.mms-message, data
        part = b'\x01' + uv(len(inner)) + b'\xbe' + inner
        # MMS m-send-req, Transaction-Id "x", Content-Type multipart.mixed
        inner = b'\x8c\x80\x98x\x00' + b'\x84\xa3' + b'\x01' + part
    # WSP Push: TID, PDU 0x06, headers length 1, content type mms-message
    return b'\x01\x06\x01\xbe' + inner


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    fr = []
    # 1: Accept with a length of 1 and an unterminated extension media
    # ("A"), then Accept "text/x" and Accept-Charset utf-8: the string must
    # not run on into the next header, so it ends at the end of its value
    fr.append(udp_frame(get_headers(b'\x80\x01A' + b'\x80\x07text/x\x00' + b'\x81\xea'), 9200))
    # 2: the same inside a segmented WTP Invoke
    fr += wtp_frames(b'\x40\x00' + b'\x80\x01A' * 6 + b'\x80\x07text/x\x00' + b'\x81\xea', 12)
    # 3: the same headers with the extension media terminated in its value
    fr.append(udp_frame(get_headers(b'\x80\x02A\x00' + b'\x80\x07text/x\x00' + b'\x81\xea'), 9200))
    # 4: textual capability names: two known ones, an unknown one and a
    # known one after it
    fr.append(udp_frame(connect(cap(b'Client-SDU-Size\x00', uv(1400)) +
                                cap(b'Method-MOR\x00', b'\x03') +
                                cap(b'extra-capability\x00', b'\x02\x03') +
                                cap(b'Push-MOR\x00', b'\x04')), 9200))
    # 5: textual capability names without a NUL in the capability (the old
    # code read the rest of the capabilities for each of them)
    fr.append(udp_frame(connect(b'\x01A' * 20 + b'\x00'), 9200))
    # 6: MMS messages nested in multipart bodies: 12 levels, 8 are decoded
    fr.append(udp_frame(mms_nest(12), 2948))
    # 7: a URI length that is a six octet uintvar
    fr.append(udp_frame(b'\x01\x40' + b'\xff\xff\xff\xff\xff\x7f' + b'abc', 9200))
    capgen.write_pcap(os.path.join(out, 'wsp-bounds.pcap'), fr)
    print(f'wsp-bounds.pcap: {len(fr)} frames')


if __name__ == '__main__':
    main()
