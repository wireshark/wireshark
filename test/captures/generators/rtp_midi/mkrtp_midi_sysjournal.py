#!/usr/bin/env python3
# Generates test/captures/rtp_midi_sysjournal.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RTP-MIDI payload with a recovery journal whose system journal length (0)
# is shorter than its first chapter (chapter X, 1 octet header), handed to
# the RTP-MIDI dissector by name in an Exported PDU. The payload is
# rejected with an expert info and the channel journal is not decoded from
# the octets of the journal header (the parse offset used to move back).
# usage: mkrtp_midi_sysjournal.py <outdir>
import gzip
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_WIRESHARK_UPPER_PDU, exported_pdu, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
pdu = bytes([0x40,              # J flag, no command section
             0x60, 0x12, 0x34,  # journal: Y + A, 1 channel, checkpoint 0x1234
             0x04, 0x00,        # system journal: X chapter, length 0
             0x00])             # chapter X header without D flag
path = os.path.join(out, 'rtp_midi_sysjournal.pcap')
write_pcap(path, [exported_pdu(pdu + bytes(8), proto='rtpmidi')], linktype=LINKTYPE_WIRESHARK_UPPER_PDU)
with open(path, "rb") as f:
    data = f.read()
with open(path + ".gz", "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
