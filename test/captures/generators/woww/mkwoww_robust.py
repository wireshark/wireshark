#!/usr/bin/env python3
# Generates test/captures/woww_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "WOWW: Limit the inflated size of
compressed messages" and "WOWW: Add the decrypted header data source only
for the first messages" (packet-woww.c).

The frames are Exported PDU records naming "woww" with TCP port tags
(client 50000 to server 8085). The dissector deduces the session key
from client headers; the 22 deduction frames leave its key bytes at 0,
so a client header x is sent as E[i] = x[i] + E[i-1] (the dissector
computes x = E - previous E).

  1..23  the first (unencrypted) header and the deduction frames
  24     100 small messages with an unknown opcode in one frame (more than
         the 32 that get a decrypted header data source) and a
         CMSG_UPDATE_ACCOUNT_DATA with a valid compressed body at the
         end, which is dissected
  25     one CMSG_UPDATE_ACCOUNT_DATA that announces 3000 octets and
         inflates to 3000 octets (decompression works)
  26     one that announces 3 MiB: the announced size is over the limit
         of 1 MiB (the expert info), nothing is inflated
  27     six that announce 1 MiB each: the first four use up the budget
         of 4 MiB of the frame, the last two get the expert info

Usage: mkwoww_robust.py <output directory>
Writes woww-robust.pcap. Every packet is built with struct and zlib;
nothing comes from a real network.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
from woww_common_exppdu import exppdu, write_pcap

CMSG_UPDATE_ACCOUNT_DATA = 0x20B


class Scrambler:
    def __init__(self):
        self.last = 0

    def __call__(self, x):
        e = bytearray()
        for b in x:
            self.last = (b + self.last) & 0xff
            e.append(self.last)
        return bytes(e)


def account_data(scramble, announced, inflated):
    z = zlib.compress(b'\0' * inflated, 9)
    body = struct.pack('<II', 0, announced) + z
    hdr = struct.pack('>H', 4 + len(body)) + struct.pack('<I', CMSG_UPDATE_ACCOUNT_DATA)
    return scramble(hdr) + body


def main(out):
    scramble = Scrambler()
    frames = [bytes.fromhex('00047e7e0000')]            # first, unencrypted header
    frames += [bytes.fromhex('000482000000')] * 22      # deduction frames, leave last = 0
    # 100 small messages: the header 00 04 82 00 00 00 reads back as size 4,
    # opcode 0x7e7e (unknown, no body) while the key bytes are 0; then
    # a valid compressed message
    frames.append(bytes.fromhex('000482000000') * 100 + account_data(scramble, 3000, 3000))
    frames.append(account_data(scramble, 3000, 3000))
    frames.append(account_data(scramble, 3 << 20, 3 << 20))
    frames.append(b''.join(account_data(scramble, 1 << 20, 1 << 20) for _ in range(6)))
    records = [exppdu(f, 50000, 8085) for f in frames]
    write_pcap(os.path.join(out, 'woww-robust.pcap'), records)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
