#!/usr/bin/env python3
# Generates test/captures/vsomeip_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "vSomeIP: Skip whole routing info
sub-commands and check sizes" (packet-vsomeip.c).

vSomeIP messages are Exported PDU records naming the "vsomeip"
dissector (it has no port or heuristic by default); each message is
the start magic, command, protocol version, client, size, payload and
the end magic.

  1  ROUTING_INFO of one unknown sub-command (0x10) whose size covers
     the 200 octet rest of the message; the body is tiled with 5 octet
     headers that look like sub-commands (they were dissected as
     200/5 of them, each with an Unparsed item up to the end)
  2  ROUTING_INFO: an unknown sub-command whose 7 octet body looks like
     an ADD_CLIENT sub-command, followed by a real ADD_CLIENT of
     client 0x0101: two sub-commands, the second one starts after the
     first one's end
  3  OFFERED_SERVICES_RESPONSE with one entry of 8 octets, then one whose
     instances size 0xffffffff is larger than the rest (the expert info)
  4  OFFERED_SERVICES_RESPONSE with only the oversized instances size

Usage: mkvsomeip_robust.py <output directory>
Writes vsomeip-robust.pcap. Every packet is built with struct; nothing
comes from a real network.
"""
import os
import struct
import sys

MAGIC_S = bytes.fromhex('67376d07')
MAGIC_E = bytes.fromhex('076d3767')
ROUTING_INFO = 0x05
OFFERED_SERVICES_RESPONSE = 0x20


def msg(cmd, payload):
    return (MAGIC_S + struct.pack('<BHHI', cmd, 3, 0x1234, len(payload)) + payload + MAGIC_E)


def tlv(tag, val):
    return struct.pack('>HH', tag, len(val)) + val


def exported_pdu(pdu):
    return tlv(12, b'vsomeip') + tlv(0, b'') + pdu


def write_pcap(path, frames):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 252))
        for i, p in enumerate(frames):
            f.write(struct.pack('<IIII', 1700000000 + i, 0, len(p), len(p)))
            f.write(p)


def main(out):
    tiled = b''.join(struct.pack('<BI', 0x10, 200 - p - 5) for p in range(0, 200, 5))
    inner = struct.pack('<BIH', 0x00, 2, 0x0101)                 # looks like ADD_CLIENT
    unknown = struct.pack('<BI', 0x10, len(inner)) + inner
    add_client = struct.pack('<BIH', 0x00, 2, 0x0101)
    entry = struct.pack('<BI', 0x01, 8) + bytes(range(8))
    oversized = struct.pack('<BI', 0x01, 0xffffffff) + bytes(8)
    frames = [
        msg(ROUTING_INFO, tiled),
        msg(ROUTING_INFO, unknown + add_client),
        msg(OFFERED_SERVICES_RESPONSE, entry + oversized),
        msg(OFFERED_SERVICES_RESPONSE, oversized),
    ]
    write_pcap(os.path.join(out, 'vsomeip-robust.pcap'), [exported_pdu(f) for f in frames])


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
