#!/usr/bin/env python3
# Generates test/captures/sgp22_version.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SGP.22: a VersionType shorter than three bytes.

Usage: mksgp22_version.py <outdir>   (writes sgp22-version.pcap)

Exported PDU records for the table sgp22.response (the tag BF22,
EUICCInfo2): frame 1 has profileVersion of three bytes (control), frame 2 of
one byte, frame 3 of two bytes and frame 4 of none.  A short version used to
make the dissector throw, so the rest of the message was malformed.  Frame 5
is a BoundProfilePackage with a truncated nested BoundProfilePackage (the
nested dissection throws, the nesting counter must be restored); frame 6 has
a valid nested BoundProfilePackage.
Everything is synthetic.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen as cg


def blen(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return b'\x81' + bytes([n])
    return b'\x82' + struct.pack('>H', n)


def T(tag, val):
    return tag + blen(len(val)) + val


MAC = b'\xcc' * 8


def bpp(inner88=None, bad=False):
    isc = T(b'\xbf\x23', T(b'\x82', b'\x01') + T(b'\x80', b'\x01\x02'))
    f87 = T(b'\xa0', T(b'\x87', b'\x11' * 16 + MAC))
    payload = inner88 if inner88 is not None else b'\x22' * 20
    s88 = T(b'\xa1', T(b'\x88', payload + MAC))
    s86 = T(b'\xa3', T(b'\x86', b'\x33' * 16 + MAC))
    if bad:
        return b'\xbf\x36\x28' + isc[:3]       # the length says 40 bytes, 3 follow
    return T(b'\xbf\x36', isc + f87 + s88 + s86)


def euicc_info2(version):
    return T(b'\xbf\x22', T(b'\x81', version))


def build(out):
    frames = []
    for version in (b'\x02\x01\x00', b'\x02', b'\x02\x01', b''):
        frames.append(cg.exported_pdu(euicc_info2(version), table='sgp22.response', table_value=0xBF22))
    for nested in (bpp(bpp(bad=True)), bpp(bpp())):
        frames.append(cg.exported_pdu(nested, table='sgp22.request', table_value=0xBF36))
    cg.write_pcap(os.path.join(out, 'sgp22-version.pcap'), frames, linktype=cg.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else '.')
