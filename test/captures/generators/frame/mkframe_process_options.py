#!/usr/bin/env python3
# Generates test/captures/frame_process_options.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""pcapng packets with epb_processid_threadid options, and the process
information blocks they refer to. Every option used to look its process up
(the lookup walks all the blocks of a process ID) and add a tree item, so a
packet with many options was expensive; at most 64 are shown now
(frame.process.too_many).

Usage: mkframe_process_options.py <output directory>
  frame-process-options.pcapng
    PIB 0..99  process 1 "late<N>", started after every packet
    PIB 100    process 2 "old", started before the packets
    PIB 101    process 2 "new", started after the packets
    frame 1: process 2 ("old": the block that had started)
    frame 2: process 1 (every block started later: the last one, "late99")
    frame 3: 70 options for process 1
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

PEN_WIRESHARK = 32622
T0 = capgen.TS_BASE
BEFORE = (T0 - 1000) * 1000000000      # PIB start times are in ns
AFTER = (T0 + 1000) * 1000000000


def pib(pid, name, start):
    opts = capgen.pcapng_option(2, name.encode()) + capgen.pcapng_option(9, struct.pack('<Q', start))
    opts += struct.pack('<HH', 0, 0)
    entry = struct.pack('<I', pid) + opts
    data = struct.pack('<II', 3, len(entry)) + entry + b'\0' * (-len(entry) % 4)
    return struct.pack('<I', PEN_WIRESHARK) + data


def proc_opts(pids):
    o = b''.join(capgen.pcapng_option(8, struct.pack('<II', p, 100 + i))
                 for i, p in enumerate(pids))
    return o + struct.pack('<HH', 0, 0)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = capgen.Pcapng()
    ifid = w.interface(capgen.LINKTYPE_ETHERNET)
    for i in range(100):
        w.raw_block(0x00000BAD, pib(1, 'late%d' % i, AFTER))
    w.raw_block(0x00000BAD, pib(2, 'old', BEFORE))
    w.raw_block(0x00000BAD, pib(2, 'new', AFTER))
    frame = capgen.eth(b'\0' * 46, 0x88b5)
    for i, pids in enumerate(([2], [1], [1] * 70)):
        w.packet(ifid, frame, ts=(T0 + i, 0), options=proc_opts(pids))
    w.write(os.path.join(out, 'frame-process-options.pcapng'))


main()
