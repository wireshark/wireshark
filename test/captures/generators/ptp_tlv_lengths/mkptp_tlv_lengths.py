#!/usr/bin/env python3
# Generates test/captures/ptp_tlv_lengths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# PTPv2 Signaling messages over UDP port 319. Frame 1: Request Unicast
# Transmission TLV with logInterMessagePeriod -3 (0.125 s). Frames 2 and 3:
# organization extension TLVs of IANA/NTP whose tlvLength (6 and 2) is shorter
# than the TLV header. usage: mkptp_tlv_lengths.py <outdir>
import gzip
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'


def ptp_hdr(msgtype, total_len, seq):
    return struct.pack('>BBHBBH8sI8sHHBb', msgtype, 0x02, total_len, 0, 0, 0,
                       b'\0' * 8, 0, bytes.fromhex('020000fffe000001'), 1, seq, 5, 0x7f)


def signaling(tlvs, seq):
    body = bytes.fromhex('ffffffffffffffff') + b'\xff\xff' + tlvs
    return ptp_hdr(0x0C, 34 + len(body), seq) + body


payloads = []
payloads.append(signaling(struct.pack('>HHBbI', 0x0004, 6, 0xB0, -3, 300), 1))
ntp = bytes([0x23, 2, 6, 0xec]) + b'\0' * 44
for seq, tlv_len in ((2, 6), (3, 2)):
    t = struct.pack('>HH', 0x0003, tlv_len) + bytes.fromhex('00005e') + bytes.fromhex('000001') + ntp
    payloads.append(signaling(t, seq))
frames = [eth(ipv4(udp(p, 319, 319), 17), 0x0800) for p in payloads]
path = os.path.join(out, 'ptp_tlv_lengths.pcap')
write_pcap(path, frames)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
