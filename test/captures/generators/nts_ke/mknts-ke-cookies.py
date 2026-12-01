#!/usr/bin/env python3
# Generates test/captures/nts_ke_cookie_frames.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NTS-KE cookies used by many NTP client packets (packet-nts-ke.c,
packet-ntp.c).

Usage: mknts-ke-cookies.py [<output directory>]
writes nts-ke-cookie-frames.pcapng

The cookie of frame 1 (an NTS-KE record in an Exported PDU frame naming the
"nts-ke" dissector; no TLS, so no keys) is used by CLIENTS NTP client
packets over UDP, each with a Unique Identifier and a Cookie extension
(frames 2 to CLIENTS + 1), and by one packet with PAIRS Unique
Identifier/Cookie extension pairs. A last NTS-KE frame repeats the cookie
record RECORDS times: the frames that used the cookie are listed under every
record, but at most 100 items per packet. Cookies are made-up bytes; every
packet is built with struct, nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

CLIENTS = 120
PAIRS = 20
RECORDS = 3
COOKIE = b'COOKIE-0001!'        # 12 bytes


def ke_record(rtype, body, critical=False):
    return struct.pack('>HH', (0x8000 if critical else 0) | rtype, len(body)) + body


def ke_message(ncookies):
    return (ke_record(1, b'\x00\x00', True) +         # Next Protocol: NTPv4
            ke_record(4, b'\x00\x0f') +               # AEAD_AES_SIV_CMAC_256
            ke_record(5, COOKIE) * ncookies +         # New Cookie for NTPv4
            ke_record(0, b'', True))                  # End of Message


def ext(etype, body):
    return struct.pack('>HH', etype, 4 + len(body)) + body


def client_packet(uids):
    """NTPv4 client packet with one UID and Cookie extension per uid."""
    p = bytes([0x23]) + bytes(47)
    for uid in uids:
        p += ext(0x0104, struct.pack('>IQI', 0x5549440a, uid, 0))
        p += ext(0x0204, COOKIE)
    return p


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = capgen.Pcapng()
    ifeth = w.interface(capgen.LINKTYPE_ETHERNET)
    ifpdu = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    n = [0]

    def add(iface, data):
        w.packet(iface, data, ts=(capgen.TS_BASE + n[0], 0))
        n[0] += 1

    add(ifpdu, capgen.exported_pdu(ke_message(1), proto='nts-ke'))
    for i in range(CLIENTS):
        u = capgen.udp(client_packet([i]), 40000, 123, src='192.0.2.1', dst='192.0.2.2')
        add(ifeth, capgen.eth(capgen.ipv4(u, 17, ident=i + 1), 0x0800))
    u = capgen.udp(client_packet(range(1000, 1000 + PAIRS)), 40000, 123,
                   src='192.0.2.1', dst='192.0.2.2')
    add(ifeth, capgen.eth(capgen.ipv4(u, 17, ident=CLIENTS + 1), 0x0800))
    add(ifpdu, capgen.exported_pdu(ke_message(RECORDS), proto='nts-ke'))
    w.write(os.path.join(outdir, 'nts-ke-cookie-frames.pcapng'))


if __name__ == '__main__':
    main()
