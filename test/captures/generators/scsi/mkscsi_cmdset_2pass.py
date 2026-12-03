#!/usr/bin/env python3
# Generates test/captures/scsi_cmdset_2pass.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""iSCSI LUN 0: a command (opcode 0x01) before any INQUIRY, then an INQUIRY
reporting a tape drive (SSC), then the same command again.  The first
command is decoded with the default command set (SBC, Rezero Unit) and the
last one as SSC (Rewind), in one pass and in two passes: the command set is
recorded per task, so the INQUIRY response no longer changes frame 1 on
the second pass.

usage: mkscsi_cmdset_2pass.py <outdir>
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from scsilib import Pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
REWIND = bytes([0x01, 0, 0, 0, 0, 0])
p = Pcap(os.path.join(out, 'scsi_cmdset_2pass.pcap'))
p.xchg(REWIND, lun=0)
p.inquiry(0, 0x01, removable=True)
p.xchg(REWIND, lun=0)
p.close()
