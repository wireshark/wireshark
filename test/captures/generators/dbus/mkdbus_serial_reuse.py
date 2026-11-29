#!/usr/bin/env python3
# Generates test/captures/dbus_serial_reuse.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the D-Bus request/reply tracking when
a serial is reused.

The capture is link-layer type 231 (one D-Bus message per frame). The
sender :1.1 sends two calls with the same serial 5 (different members) to
org.example.Dst, each followed by its reply:

  1  call serial 5, member MemberOne
  2  reply to 5
  3  call serial 5, member MemberTwo
  4  reply to 5
  5  call serial 6 that never gets a reply

The request map was keyed by serial only and overwritten by the second
call, so a second pass (tshark -2) matched reply 2 with request 3.

Usage: mkdbus_serial_reuse.py <output directory>

Writes dbus-serial-reuse.pcap.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', 'shared'))

from capgen import write_pcap                                    # noqa: E402
from mkdbus import (CALL, DESTINATION, MEMBER, PATH, REPLY_SERIAL,   # noqa: E402
                    RETURN, SENDER, message)

LINKTYPE_DBUS = 231
DST = 'org.example.Dst'


def call(serial, path, member):
    return message(CALL, serial, [(PATH, path), (MEMBER, member),
                                  (DESTINATION, DST), (SENDER, ':1.1')])


def reply(serial, reply_serial):
    return message(RETURN, serial, [(REPLY_SERIAL, reply_serial),
                                    (DESTINATION, ':1.1'), (SENDER, DST)])


def frames():
    return [
        call(5, '/p/one', 'MemberOne'),
        reply(9, 5),
        call(5, '/p/two', 'MemberTwo'),
        reply(10, 5),
        call(6, '/p/three', 'MemberThree'),
    ]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'dbus-serial-reuse.pcap'), frames(),
               linktype=LINKTYPE_DBUS)


if __name__ == '__main__':
    main()
