#!/usr/bin/env python3
# Generates test/captures/ltp_client_service_null_data.pcap.gz and
# test/captures/ltp_dupe_refs.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic LTP reproducer captures for epan/dissectors/packet-ltp.c.
Every packet is built here; nothing comes from a real network.

Usage: mkltp_reproducers.py <outdir>
Writes:
- ltp_client_service_null_data.pcap: Exported PDU records for the
  ltp.client_service table, values 1, 2 and 4, which the table calls
  with no data.
- ltp_dupe_refs.pcap: 100 UDP frames, each holding 3 cancel segments of
  the same session, so every segment refers to all the others.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

FRAMES = 100
SEGMENTS = 3


def client_service_frames():
    payloads = ((2, b'\x01' + bytes(16)), (4, b'\x41\x00'), (1, bytes(32)))
    return [capgen.exported_pdu(p, table='ltp.client_service', table_value=v)
            for v, p in payloads]


def dupe_ref_frames():
    # version 0, type 12 (cancel from sender), originator 1, session 1,
    # no extensions, reason code 0
    seg = bytes([0x0c, 0x01, 0x01, 0x00, 0x00])
    frames = []
    for i in range(FRAMES):
        udp = capgen.udp(seg * SEGMENTS, 1113, 1113, capgen.IP4_A, capgen.IP4_B)
        ip = capgen.ipv4(udp, 17, ident=i + 1)
        frames.append(capgen.eth(ip, 0x0800))
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    capgen.write_pcap(os.path.join(out, 'ltp_client_service_null_data.pcap'),
                      client_service_frames(),
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    capgen.write_pcap(os.path.join(out, 'ltp_dupe_refs.pcap'), dupe_ref_frames())


if __name__ == '__main__':
    main()
