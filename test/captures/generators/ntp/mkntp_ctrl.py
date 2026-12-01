#!/usr/bin/env python3
# Generates test/captures/ntp_ctrl_items.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NTP control messages (mode 6) whose data is parsed with the tvbparse
grammar of packet-ntp.c (READVAR, READSTAT, WRITEVAR).

Usage: mkntp_ctrl.py [<output directory>]
writes ntp-ctrl-items.pcap

Frame 1 is a READVAR response with "a=1, b=2, c=\"x y\"" (three items).
Frames 2 and 3 are READVAR responses whose data is "a " repeated: a list
of identifiers without a comma, which the parser used to rescan to the end
of the data for every identifier. The data is short here (400 and 1600
bytes); the identifiers are still decoded one by one. Frame 4 is a plain
READSTAT request. Every packet is built with struct; nothing comes from a
real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

READSTAT, READVAR = 1, 2


def ctrl(opcode, data, response=True, seq=1):
    """Control message: LI 0, VN 4, mode 6; status 0, associd 0, offset 0."""
    flags2 = (0x80 if response else 0) | opcode
    return struct.pack('>BBHHHHH', 0x26, flags2, seq, 0, 0, 0, len(data)) + data


def frame(ntp, to_server):
    a, b = ('192.0.2.1', '192.0.2.2') if to_server else ('192.0.2.2', '192.0.2.1')
    ports = (40123, 123) if to_server else (123, 40123)
    ma, mb = (capgen.MAC_A, capgen.MAC_B) if to_server else (capgen.MAC_B, capgen.MAC_A)
    u = capgen.udp(ntp, ports[0], ports[1], src=a, dst=b)
    return capgen.eth(capgen.ipv4(u, 17, src=a, dst=b), 0x0800, dst=mb, src=ma)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        frame(ctrl(READVAR, b'a=1, b=2, c="x y"'), False),
        frame(ctrl(READVAR, (b'a ' * 200), seq=2), False),
        frame(ctrl(READVAR, (b'a ' * 800), seq=3), False),
        frame(ctrl(READSTAT, b'', response=False, seq=4), True),
    ]
    capgen.write_pcap(os.path.join(outdir, 'ntp-ctrl-items.pcap'), frames)


if __name__ == '__main__':
    main()
