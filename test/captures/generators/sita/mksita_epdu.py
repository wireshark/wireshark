#!/usr/bin/env python3
# Generates test/captures/sita_epdu_pseudoheader.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SITA through Exported PDU. Frame 1 is a real SITA record (link-layer
type 196, pseudo header and a LAPB SABM). Frame 2 is an Exported PDU
record that names the "sita" dissector: it has no SITA pseudo header, so
it is handed to the data dissector and has no SITA fields, as the
pseudo header of the record is not a SITA one.

usage: mksita_epdu.py <outdir>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

# LINKTYPE_SITA (196) pseudo header: flags, signals, errors1, errors2, protocol
sita_hdr = bytes([0x01, 0x1f, 0xff, 0xff, 0x01])
lapb_sabm = bytes([0x01, 0x3f])

out = sys.argv[1] if len(sys.argv) > 1 else '.'
w = capgen.Pcapng()
sita = w.interface(196)
epdu = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
w.packet(sita, sita_hdr + lapb_sabm, ts=(capgen.TS_BASE, 0))
w.packet(epdu, capgen.exported_pdu(bytes([0x03, 0x00, 0x41, 0x42]), proto='sita'),
         ts=(capgen.TS_BASE + 1, 0))
w.write(os.path.join(out, 'sita_epdu_pseudoheader.pcapng'))
