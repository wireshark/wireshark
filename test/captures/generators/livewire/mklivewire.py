#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for livewire_gpio.pcap (committed as
test/captures/livewire_gpio.pcap.gz).

Usage: mklivewire.py <outdir>

Frame 1 is a Livewire source advertisement in a NEST container (UDP 4001 to the advertisement
group 239.192.255.3) with one terminal and two backfeed sources (FSID equal
to BSID). The dissector stores a backfeed source under the negated source
id: 0xffffffff becomes 1, 0x80000000 stays 0x80000000 (negating that one as
a signed value overflows).

Frame 2 is a GPIO message (UDP 2055 to 239.192.255.4) with four entries:
logic port 1 with circuit ids 9 (GPI pin 5) and 15 (not a valid pin, shown
as is), "same as previous" (0xff) with circuit id 3 (GPO pin 6), and the
logic port 0xffff with circuit id 14 (GPI pin 0).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

MAGIC = 0x03000207


def header(seq):
    return struct.pack('>II', MAGIC, seq) + bytes(8)


def u8(name, v):
    return name + b'\x00' + bytes([v])


def u16(name, v):
    return name + b'\x06' + struct.pack('>H', v)


def u32(name, v):
    return name + b'\x01' + struct.pack('>I', v)


def ip(name, addr):
    return name + b'\x01' + capgen.ip4(addr)


def string(name, s):
    return name + b'\x03' + struct.pack('>H', len(s)) + s.encode()


def nest(*fields):
    return b'NEST\x00' + bytes([len(fields)]) + b''.join(fields)


def block(name, body):
    return name + b'\x03' + struct.pack('>H', len(body)) + body


def advertisement():
    term = nest(ip(b'INIP', '192.0.2.20'), u16(b'HWID', 7), string(b'ATRN', 'node1'),
                u16(b'NUMS', 2), u16(b'UDPC', 4001))
    src1 = nest(u32(b'PSID', 0xffffffff), string(b'PSNM', 'BackA'),
                ip(b'FSID', '192.0.2.10'), ip(b'BSID', '192.0.2.10'))
    src2 = nest(u32(b'PSID', 0x80000000), string(b'PSNM', 'BackB'),
                ip(b'FSID', '192.0.2.11'), ip(b'BSID', '192.0.2.11'))
    return (header(1) + b'NEST\x00\x05' + u8(b'PVER', 2) + u8(b'ADVT', 1)
            + block(b'TERM', term) + block(b'S001', src1) + block(b'S002', src2))


def gpio_entry(lpid, lcid, flags=0):
    return bytes([0, lpid >> 8, lpid & 0xff, lcid, 0, flags])


def gpio():
    entries = (gpio_entry(1, 9) + gpio_entry(1, 15) + gpio_entry(0xff, 3)
               + gpio_entry(0xffff, 14, 0x40))
    return header(2) + b'INDI' + b'\x00\x04' + entries


def frame(payload, dst_ip, dst_mac, dport):
    src = capgen.ip4('192.0.2.20')
    dst = capgen.ip4(dst_ip)
    udp = capgen.udp(payload, 40000, dport, src=src, dst=dst)
    return capgen.eth(capgen.ipv4(udp, 17, src=src, dst=dst), 0x0800,
                      dst=dst_mac, src=capgen.mac('02:00:00:00:00:20'))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        frame(advertisement(), '239.192.255.3', capgen.mac('01:00:5e:40:ff:03'), 4001),
        frame(gpio(), '239.192.255.4', capgen.mac('01:00:5e:40:ff:04'), 2055),
    ]
    capgen.write_pcap(os.path.join(outdir, 'livewire_gpio.pcap'), frames)


if __name__ == '__main__':
    main()
