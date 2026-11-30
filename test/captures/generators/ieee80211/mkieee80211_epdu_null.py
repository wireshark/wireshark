#!/usr/bin/env python3
# Generates test/captures/ieee80211_epdu_null.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IEEE 802.11: Exported PDU records that call the dissector tables of the
802.11 elements without any element data.

Usage: mkieee80211_epdu_null.py <outdir>

Writes ieee80211-epdu-null.pcap (LINKTYPE_WIRESHARK_UPPER_PDU): one record per
table entry, wlan.tag.number (SSID, HT capabilities, extension),
wlan.tag.vendor.oui (RSN, WFA, Aironet) and
wlan.anqp.wifi_alliance.subtype 17 (Hotspot 2.0 ANQP).  The payload is a
placeholder of 64 bytes.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import exported_pdu, write_pcap, LINKTYPE_WIRESHARK_UPPER_PDU  # noqa: E402

RECORDS = [
    ('wlan.tag.number', 0),
    ('wlan.tag.number', 45),
    ('wlan.tag.number', 255),
    ('wlan.tag.vendor.oui', 0x000fac),
    ('wlan.tag.vendor.oui', 0x506f9a),
    ('wlan.tag.vendor.oui', 0x004096),
    ('wlan.anqp.wifi_alliance.subtype', 0x11),
]


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [exported_pdu(bytes([1]) * 64, table=t, table_value=v) for t, v in RECORDS]
    write_pcap(os.path.join(outdir, 'ieee80211-epdu-null.pcap'), frames,
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


main()
