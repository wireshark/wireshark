#!/usr/bin/env python3
# Generates test/captures/tcp_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the small TCP robustness capture (nothing comes from a network).

    python3 mktcp_robust.py <outdir>

writes tcp-robustness.pcap (Ethernet, 192.0.2.0/24 and 10.0.0.0/8):

- BGP (port 179): one segment with six BGP UPDATEs that nest ATTR_SETs 100
  levels deep and end early (the dissector throws), then two valid UPDATEs;
- MPTCP (port 443): an MP_CAPABLE handshake and 40 TCP connections that
  join it with MP_JOIN, so that the list of subflows exceeds 32;
- a SACK option without blocks on a segment with an HTTP request (port 80);
- the SCPS capabilities of a SYN and an extended capabilities option on a
  later segment (port 9);
- a segment cut short by the snap length (an NBSS message claiming more
  than was captured), followed by an in-order segment (port 139).

The MPTCP keys are made up; the token is the one of mptcp_consts.py.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'shared'))
sys.path.insert(0, HERE)
import capgen
from mptcp_consts import TOK

SYN, ACK, PSH = capgen.TCP_SYN, capgen.TCP_ACK, capgen.TCP_PSH
KEY_A = 0x0102030405060708
KEY_B = 0x1112131415161718
NOP = b'\x01'


def frame(src, dst, sport, dport, seq, ack, flags, payload=b'', options=b''):
    """Ethernet frame (client to server) carrying TCP; options padded with NOPs."""
    options += NOP * (-len(options) % 4)
    seg = capgen.tcp(payload, sport, dport, seq, ack, flags, options=options, src=src, dst=dst)
    return capgen.eth(capgen.ipv4(seg, 6, src, dst), 0x0800)


def mp(subtype_flags, body):
    return bytes([30, 2 + 1 + len(body), subtype_flags]) + body


def bgp_update(depth):
    # innermost: MP_REACH_NLRI (type 14) of 3 bytes, the next hop length is past the PDU end
    inner = struct.pack('!BBB', 0x80, 14, 3) + struct.pack('!HB', 1, 1)
    for _ in range(depth):
        body = struct.pack('!I', 64512) + inner
        inner = struct.pack('!BBH', 0xd0, 128, len(body)) + body    # ATTR_SET, extended length
    upd = struct.pack('!H', 0) + struct.pack('!H', len(inner)) + inner
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(upd), 2) + upd


def bgp_valid(prefix_len, prefix):
    attrs = (struct.pack('!BBBB', 0x40, 1, 1, 0) +                   # ORIGIN IGP
             struct.pack('!BBB', 0x40, 2, 0) +                       # AS_PATH, empty
             struct.pack('!BBB4s', 0x40, 3, 4, bytes([192, 0, 2, 1])))   # NEXT_HOP
    upd = struct.pack('!H', 0) + struct.pack('!H', len(attrs)) + attrs + bytes([prefix_len]) + prefix
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(upd), 2) + upd


def build():
    fr = []
    c, s = '192.0.2.1', '192.0.2.2'

    def handshake(sport, dport, opts_syn=b'', opts_synack=b''):
        fr.append(frame(c, s, sport, dport, 1000, 0, SYN, options=opts_syn))
        fr.append(frame(s, c, dport, sport, 5000, 1001, SYN | ACK, options=opts_synack))
        fr.append(frame(c, s, sport, dport, 1001, 5001, ACK))

    # 1. BGP: six throwing UPDATEs, then two valid ones, in one segment
    handshake(40000, 179)
    pdus = bgp_update(100) * 6 + bgp_valid(16, bytes([10, 1])) + bgp_valid(24, bytes([10, 2, 3]))
    fr.append(frame(c, s, 40000, 179, 1001, 5001, PSH | ACK, pdus))

    # 2. MPTCP: handshake with the keys, then 40 joins
    flags = bytes([0x81])
    handshake(41000, 443,
              mp(0x00, flags + struct.pack('!Q', KEY_A)),
              mp(0x00, flags + struct.pack('!Q', KEY_B)))
    fr[-1] = frame(c, s, 41000, 443, 1001, 5001, ACK, options=mp(0x00, flags + struct.pack('!QQ', KEY_A, KEY_B)))
    for i in range(40):
        jc = f'10.0.{i // 250}.{i % 250 + 1}'
        join = mp(0x11, bytes([1]) + struct.pack('!II', TOK[0]['B'], 0x01020304 + i))
        fr.append(frame(jc, s, 42000 + i, 443, 7000 + i, 0, SYN, options=join))

    # 3. a SACK option without blocks on a segment with an HTTP request
    handshake(43000, 80)
    fr.append(frame(c, s, 43000, 80, 1001, 5001, PSH | ACK, b'GET / HTTP/1.0\r\n\r\n',
                    options=b'\x05\x02' + NOP * 2))

    # 4. SCPS: the SYN is capable, the SYN/ACK is not, then an extended capabilities option
    scps = struct.pack('!BBBB', 20, 4, 0x80, 1)
    ext = struct.pack('!BBBBBB', 20, 6, 1, 0x10, 0xaa, 0xbb)
    handshake(44000, 9, opts_syn=scps)
    fr.append(frame(c, s, 44000, 9, 1001, 5001, PSH | ACK, b'x', options=ext))

    # 5. a segment cut by the snap length, then the next in-order segment
    pl1 = b'\x00\x00\x04\x00' + b'\xffSMB' + b'\x72' + b'\x00' * 91
    full = frame(c, s, 45000, 139, 1000, 0, PSH | ACK, pl1)
    fr.append((full[:54 + 16], len(full)))
    fr.append(frame(c, s, 45000, 139, 1100, 0, PSH | ACK, b'\x00' * 100))
    return fr


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    fr = build()
    capgen.write_pcap(os.path.join(out, 'tcp-robustness.pcap'), fr)
    if '-v' in sys.argv:
        print(len(fr), 'frames')


if __name__ == '__main__':
    main()
