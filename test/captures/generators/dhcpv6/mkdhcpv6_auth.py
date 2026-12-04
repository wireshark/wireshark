#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for dhcpv6_auth.pcap (committed as test/captures/dhcpv6_auth.pcap.gz).

Usage: mkdhcpv6_auth.py <outdir>

DHCPv6 messages (UDP 546/547, 2001:db8::/32) each with an OPTION_AUTH whose
layout depends on the authentication protocol field:
  1  protocol 2 (delayed authentication) with an empty realm: key ID and
     HMAC-MD5 follow the replay detection field directly
  2  protocol 2 with a realm of 256 bytes (no length limit on the realm)
  3  protocol 2 with a realm of 12 bytes
  4  protocol 3 (reconfigure key), type 1 with a 16 byte key
  5  protocol 3, type 2 with a 16 byte HMAC-MD5 value
  6  protocol 1 (configuration token): raw authentication information
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

CLI = capgen.ip6('2001:db8::1')
SRV = capgen.ip6('2001:db8::2')


def opt(code, data=b''):
    return struct.pack('!HH', code, len(data)) + data


def auth(protocol, algorithm, rdm, tail):
    return opt(11, bytes([protocol, algorithm, rdm]) + bytes.fromhex('0102030405060708') + tail)


def frame(mtype, xid, *opts):
    payload = struct.pack('!I', (mtype << 24) | xid) + b''.join(opts)
    to_server = mtype in (1, 3, 5)
    src, dst = (CLI, SRV) if to_server else (SRV, CLI)
    sport, dport = (546, 547) if to_server else (547, 546)
    udp = capgen.udp(payload, sport, dport, src=src, dst=dst)
    return capgen.eth(capgen.ipv6(udp, 17, src=src, dst=dst), 0x86dd,
                      dst=capgen.mac('02:00:00:00:00:02' if to_server else '02:00:00:00:00:01'),
                      src=capgen.mac('02:00:00:00:00:01' if to_server else '02:00:00:00:00:02'))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    cid = opt(1, bytes.fromhex('00030001020000000001'))
    keyid = struct.pack('!I', 77)
    md5 = bytes(range(0x10, 0x20))
    frames = [
        frame(1, 0x000001, cid, auth(2, 1, 1, keyid + md5)),
        frame(7, 0x000002, cid, auth(2, 1, 1, b'R' * 256 + keyid + md5)),
        frame(7, 0x000003, cid, auth(2, 1, 1, b'example.test' + keyid + md5)),
        frame(7, 0x000004, cid, auth(3, 1, 1, bytes([1]) + bytes(range(0x30, 0x40)))),
        frame(7, 0x000005, cid, auth(3, 1, 1, bytes([2]) + bytes(range(0x40, 0x50)))),
        frame(7, 0x000006, cid, auth(1, 0, 0, b'token')),
    ]
    capgen.write_pcap(os.path.join(outdir, 'dhcpv6_auth.pcap'), frames)


if __name__ == '__main__':
    main()
