#!/usr/bin/env python3
# Generates test/captures/netrom_coverage.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic capture for the NET/ROM dissector (packet-netrom.c).
Usage: mknetrom.py <output directory>
NET/ROM is AX.25 PID 0xCF (link type 3, AX25, no FCS). Writes
netrom-coverage.pcap:

  1-10   routing broadcasts (NODES), valid and malformed, and frames
         that look like one but are not;
  11-17  layer 3 frames on one AX.25 link, around the keepalive
         (an information frame to KEEPLI with an empty information field).
"""
import os
import struct
import sys

LINKTYPE_AX25 = 3
PID_NETROM = 0xCF
UI = 0x03

# NET/ROM layer 3 opcodes and flags
INFO = 0x05
INFOACK = 0x06
MORE = 0x20


def pcap(path, frames, linktype=LINKTYPE_AX25):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
        for i, fr in enumerate(frames):
            f.write(struct.pack('<IIII', 1700000000 + i, 0, len(fr), len(fr)))
            f.write(fr)


def call(cs, ssid=0, last=False, c=False):
    '''An AX.25 address: six shifted characters (space padded) and the
    SSID octet with the C bit and the end-of-address bit.'''
    cs = cs.ljust(6)[:6]
    s = 0x60 | ((ssid & 0xf) << 1) | (0x80 if c else 0) | (1 if last else 0)
    return bytes(ord(ch) << 1 for ch in cs) + bytes([s])


def ax25(dst, src, info, ctl=UI, dst_ssid=0):
    '''An AX.25 command frame carrying NET/ROM.'''
    return call(dst, dst_ssid, c=True) + call(src, last=True) + bytes([ctl, PID_NETROM]) + info


def i_ctl(ns, nr=0):
    '''Control octet of a modulo 8 I frame.'''
    return (nr << 5) | (ns << 1)


def mnemonic(name):
    return name.ljust(6)[:6].encode('ascii')


def announce(dst, name, neighbor, quality):
    '''A routing announce: 21 octets.'''
    return call(dst) + mnemonic(name) + call(neighbor) + bytes([quality])


def nodes(name, announces):
    '''A routing broadcast: signature, sending node mnemonic, announces.'''
    return b'\xff' + mnemonic(name) + b''.join(announces)


def l3(src, dst, opcode, info=b'', ttl=7, idx=1, cid=2, ns=0, nr=0, dst_ssid=0):
    '''A NET/ROM layer 3 frame: 20 octet header and information field.'''
    return (call(src) + call(dst, dst_ssid) +
            bytes([ttl, idx, cid, ns, nr, opcode]) + info)


def frames():
    two = [announce('F4ABC', 'PARIS', 'F4XYZ', 200),
           announce('F5DEF', '', 'F4XYZ', 0)]
    many = [announce(f'F{i % 10}AA', f'N{i}', 'F4XYZ', 100 + i) for i in range(12)]

    P = []
    # 1: two announces; the second has quality 0 (note) and no mnemonic
    P.append(ax25('NODES', 'F1NOD', nodes('MYNODE', two)))
    # 2: eleven announces, the most a frame may carry
    P.append(ax25('NODES', 'F1NOD', nodes('MAX', many[:11])))
    # 3: twelve announces (warning)
    P.append(ax25('NODES', 'F1NOD', nodes('BIG', many)))
    # 4: 3 octets after the announces (malformed, announces shown as data)
    P.append(ax25('NODES', 'F1NOD', nodes('BAD', two) + b'\x01\x02\x03'))
    # 5: no announce (malformed)
    P.append(ax25('NODES', 'F1NOD', nodes('EMPTY', [])))
    # 6: shorter than the signature and mnemonic (malformed)
    P.append(ax25('NODES', 'F1NOD', b'\xffAB'))
    # 7: UI with the P bit set, to NODES-1, sender without mnemonic
    P.append(ax25('NODES', 'F1NOD', nodes('', two[:1]), ctl=UI | 0x10, dst_ssid=1))
    # 8: a broadcast in an I frame is not a routing broadcast
    P.append(ax25('NODES', 'F2NOD', nodes('IFRAME', two), ctl=i_ctl(0)))
    # 9: nor is one sent to another destination than NODES
    P.append(ax25('OTHER', 'F1NOD', nodes('OTHER', two)))
    # 10: nor is a UI frame to NODES without the 0xFF signature
    P.append(ax25('NODES', 'F1NOD', l3('F1NOD', 'F4ABC', INFO, b'hi')))

    # Layer 3 frames on the AX.25 link F1NOD -> F3NOD
    link = [
        # 11: keepalive
        l3('F1NOD', 'KEEPLI', INFO),
        # 12: keepalive with the More flag set
        l3('F1NOD', 'KEEPLI', INFO | MORE),
        # 13: not a keepalive: the information field is not empty
        l3('F1NOD', 'KEEPLI', INFO, b'x'),
        # 14: not a keepalive: information acknowledge
        l3('F1NOD', 'KEEPLI', INFOACK),
        # 15: not a keepalive: KEEPLI-1
        l3('F1NOD', 'KEEPLI', INFO, dst_ssid=1),
        # 16: not a keepalive: another destination
        l3('F1NOD', 'F4ABC', INFO),
        # 17: an information frame with data
        l3('F1NOD', 'F4ABC', INFO, b'Hello NET/ROM'),
    ]
    for ns, f in enumerate(link):
        P.append(ax25('F3NOD', 'F1NOD', f, ctl=i_ctl(ns % 8)))
    return P


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    pcap(os.path.join(out, 'netrom-coverage.pcap'), frames())


if __name__ == '__main__':
    main()
