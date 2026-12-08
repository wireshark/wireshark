#!/usr/bin/env python3
# Generates test/captures/xtp_aseg_lengths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XTP address segment capture: mkxtp_aseg.py <outdir>.

XTP (IP protocol 36) packets for the length checks of the address segment
and the checksum:
  - FIRST packets with a NULL address segment (8 octets), an IP address
    segment, a format of 200 with 24 octets, each followed by a traffic
    specifier that must be read after the whole segment;
  - FIRST packets with a bogus address segment length (NULL format with 2
    and 40 octets, format 200 with 2 octets);
  - a JCNTL packet with a NULL address segment;
  - a packet with a data length larger than the packet (no checksum is
    computed, the sort, sync and sequence fields are still shown);
  - an ECNTL packet that claims 5 spans and holds 2.
Writes xtp_aseg_lengths.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, inet_checksum, ipv4, write_pcap

DATA, CNTL, FIRST, ECNTL, TCNTL, JOIN, JCNTL, DIAG = 0, 1, 2, 3, 5, 6, 7, 8


def xtp(pformat, seg=b'', seq=1, sort=0, dlen=None, key=0x8123456789abcdef):
    cmd = (1 << 5) | pformat
    dl = len(seg) if dlen is None else dlen
    h = struct.pack('>QIIHHIQ', key, cmd, dl, 0, sort, 0, seq)
    c = inet_checksum((h + seg)[:32 + len(seg)])
    return h[:16] + struct.pack('>H', c) + h[18:] + seg


def aseg_null(alen=8, addr=0x01020304):
    return struct.pack('>HBBI', alen, 0, 0, addr)


def aseg_ip():
    return struct.pack('>HBBIIHH', 16, 0, 1, 0x0a000001, 0x0a000002, 1000, 2000)


def tspec(none=0x1234, service=1):
    return struct.pack('>HBBI', 8, service, 0, none)


def traffic_cntl():
    return struct.pack('>QQIIQ', 100, 2000, 0x11223344, 7, 0x8000000000000042)


def ip(x):
    return eth(ipv4(x, 36, src='192.0.2.1', dst='192.0.2.2'), 0x0800)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        # 1-3: the traffic specifier follows the address segment of each length
        ip(xtp(FIRST, aseg_null() + tspec(0x1111), seq=1)),
        ip(xtp(FIRST, aseg_ip() + tspec(0x2222), seq=2)),
        ip(xtp(FIRST, struct.pack('>HBB', 24, 0, 200) + bytes(20) + tspec(0x3333), seq=3)),
        # 4-5: a bogus length stops the dissection of the packet
        ip(xtp(FIRST, aseg_null(alen=2) + tspec(0x4444), seq=4)),
        ip(xtp(FIRST, aseg_null(alen=40) + tspec(0x5555), seq=5)),
        ip(xtp(FIRST, struct.pack('>HBB', 2, 0, 200) + bytes(4) + tspec(0x6666), seq=6)),
        # 7: JCNTL with a NULL address segment
        ip(xtp(JCNTL, traffic_cntl() + aseg_null() + tspec(0x7777), seq=7)),
        # 8: data length beyond the packet
        ip(xtp(CNTL, struct.pack('>QQI', 100, 2000, 5), seq=0x77, sort=0x77, dlen=1000)),
        # 9: 5 spans claimed, 2 present
        ip(xtp(ECNTL, struct.pack('>QQII', 100, 2000, 5, 5) + struct.pack('>QQQQ', 10, 20, 30, 40),
               seq=9)),
    ]
    write_pcap(os.path.join(outdir, 'xtp_aseg_lengths.pcap'), frames)


if __name__ == '__main__':
    main()
