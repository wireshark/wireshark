#!/usr/bin/env python3
# Generates test/captures/smb_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMB1 captures for the limits of packet-smb.c: the AndX chain bound, the
dissection depth restored after an exception, the hash of matched requests
and the DFS referral string budget.

Usage: mksmb_limits.py [<output directory>]

Writes smb-limits.pcap, SMB1 over TCP 445 (192.0.2.1 -> 192.0.2.2):
  1       a chain of 5 Logoff AndX commands
  2       a chain of 70 Logoff AndX commands (the bound is 64)
  3       30 NBSS PDUs, each a chain of 20 Logoff AndX commands whose last
          command is truncated (the depth is not leaked across PDUs)
  4-19    8 Echo requests and responses whose PID and MID are chosen as a
          constant minus the frame number (same hash with the old code)
  20-21   Trans2 GET_DFS_REFERRAL request and response with 10 referrals
          that all point at the same 100 expanded names (name budget)
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap

LOGOFF = 0x74
ECHO = 0x2b
TRANS2 = 0x32


def smb_header(cmd, reply=False, pid=0x1234, mid=1, tid=1, uid=0x0800, flags2=0xc801):
    flags = 0x98 if reply else 0x18
    return (b'\xffSMB' + struct.pack('<BIBH', cmd, 0, flags, flags2) +
            b'\0' * 12 + struct.pack('<HHHH', tid, pid, uid, mid))


def nbss(smb):
    return struct.pack('>BBH', 0, 0, len(smb)) + smb


def logoff_chain(n, mid=1, truncated=False):
    smb = bytearray(smb_header(LOGOFF, mid=mid))
    for i in range(n):
        last = i == n - 1
        if last and truncated:
            smb += b'\x02'      # word count 2 but no parameter words
            break
        nxt = 0xff if last else LOGOFF
        smb += struct.pack('<BBBHH', 2, nxt, 0, 0 if last else 32 + 7 * (i + 1), 0)
    return bytes(smb)


def dfs_capture(flow, frames, entries, names):
    req = smb_header(TRANS2, flags2=0x4801, mid=7) + bytes([15]) + struct.pack(
        '<HHHHBBHIHHHHHBB', 0, 0, 1024, 65535, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0) + \
        struct.pack('<H', 0x0010) + struct.pack('<H', 0)
    hdr = struct.pack('<HHHH', 0, entries, 0, 0)
    region = len(hdr) + 18 * entries
    ents = b''
    for i in range(entries):
        ents += struct.pack('<HHHHIHHH', 3, 18, 0, 0x0002, 0, 0, 0xffff, region - (len(hdr) + 18 * i))
    data = hdr + ents + b'\0' * names
    od = 32 + 1 + 20 + 2
    rsp = smb_header(TRANS2, True, flags2=0x4801, mid=7) + bytes([10]) + struct.pack(
        '<HHHHHHHHHBB', 0, len(data), 0, 0, od, 0, len(data), od, 0, 0, 0) + \
        struct.pack('<H', len(data)) + data
    frames.append(flow.send(nbss(req)))
    frames.append(flow.recv(nbss(rsp)))


def main(outdir):
    flow = TcpFlow(sport=40000, dport=445)
    frames = []
    frames.append(flow.send(nbss(logoff_chain(5))))
    frames.append(flow.send(nbss(logoff_chain(70, mid=2))))
    frames.append(flow.send(b''.join(nbss(logoff_chain(20, mid=i + 1, truncated=True))
                                     for i in range(30))))
    const = 0x7fff0000
    for i in range(8):
        # PID and MID of both frames of a pair: constant minus the request's frame number
        pm = const - (len(frames) + 1)
        for reply in (False, True):
            smb = smb_header(ECHO, reply, pid=pm >> 16, mid=pm & 0xffff) + struct.pack('<BHH', 1, 1, 0)
            frames.append((flow.recv if reply else flow.send)(nbss(smb)))
    dfs_capture(flow, frames, 10, 100)
    write_pcap(os.path.join(outdir, 'smb-limits.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
