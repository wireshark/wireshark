#!/usr/bin/env python3
# Generates test/captures/tnc2_coverage.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# Build a synthetic AX.25 capture (LINKTYPE_AX25) of APRS third-party
# traffic ("}"), whose payload is a frame in TNC-2 monitor format, for
# packet-tnc2.c: paths with and without "*", the end of line forms, an
# SSID of letters, lower case, 8 and 9 repeaters, nested third-party
# traffic, headers that aren't TNC-2, and a frame heard directly that
# matches a third-party one (link tracking must not mix them).
# Every packet is built with struct; nothing comes from a real network.
# Usage: mktnc2.py <outdir>
import os
import struct
import sys

LINKTYPE_AX25 = 3


def write_pcap(fn, linktype, pkts):
    with open(fn, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype))
        for i, p in enumerate(pkts):
            f.write(struct.pack('<IIII', 1700000000 + i, 0, len(p), len(p)))
            f.write(p)


def call(cs, ssid=0, last=False, c=False):
    cs = cs.ljust(6)[:6]
    s = 0x60 | ((ssid & 0xf) << 1) | (0x80 if c else 0) | (1 if last else 0)
    return bytes(ord(ch) << 1 for ch in cs) + bytes([s])


def ui(info, src='N0IGAT', dst='APRS', vias=(), src_ssid=0):
    '''A UI command frame, PID 0xF0; vias are (callsign, ssid, repeated)'''
    out = call(dst, c=True) + call(src, src_ssid, last=not vias)
    for i, (cs, ssid, rep) in enumerate(vias):
        out += call(cs, ssid, last=i == len(vias) - 1, c=rep)
    return out + bytes([0x03, 0xF0]) + info


def third_party(tnc2):
    return ui(b'}' + tnc2)


def main(outdir):
    P = []
    # 1: a plain frame, the last repeater marked "*": both have repeated
    P.append(third_party(b'N0CALL>APRS,TCPIP,N0IGAT*:>Third-party status'))
    # 2: "*" in the middle of the path, SSIDs, CR LF at the end
    P.append(third_party(b'N0CALL-9>APDR15,WIDE1-1*,WIDE2-1:!4903.50N/07201.75W-Test\r\n'))
    # 3: heard directly a second later, frame 2's third-party frame
    # repeated once more: it must not be taken for a digipeated copy of it
    P.append(ui(b'!4903.50N/07201.75W-Test', src='N0CALL', src_ssid=9, dst='APDR15',
                vias=(('WIDE1', 1, True), ('WIDE2', 1, True))))
    # 4: several "*", CR at the end
    P.append(third_party(b'N0CALL-15>APRS-10,WIDE1*,WIDE2*,N0DIG:>Stars\r'))
    # 5: an SSID of letters, aliased to the low 4 bits of the first one
    P.append(third_party(b'N0CALL-AB>APRS:>Letter SSID'))
    # 6: lower case callsigns, converted to upper case
    P.append(third_party(b'n0call>aprs:>Lower case'))
    # 7: 8 repeaters, LF at the end
    P.append(third_party(b'N0CALL>APRS,D1,D2,D3,D4,D5,D6,D7,D8*:>Eight\n'))
    # 8: 9 repeaters
    P.append(third_party(b'N0CALL>APRS,D1,D2,D3,D4,D5,D6,D7,D8,D9:>Nine'))
    # 9: third-party traffic inside third-party traffic
    P.append(third_party(b'N0CALL>APRS:}N0OTHR>APRS:>Nested'))
    # 10-13: not TNC-2: a callsign of 7 characters, no ":", a CR inside
    # the payload, and an SSID out of range
    P.append(third_party(b'N0CALLX>APRS:>Long'))
    P.append(third_party(b'N0CALL>APRS'))
    P.append(third_party(b'N0CALL>APRS:>Line\rbreak'))
    P.append(third_party(b'N0CALL-16>APRS:>SSID'))
    # 14: the payload octets at both ends of the range (Mic-E like)
    P.append(third_party(b'N0CALL>T2SP0W:`(_f\x1cOj/\x7f'))
    # 15-16: an empty payload, and an empty third-party header
    P.append(third_party(b'N0CALL>APRS:'))
    P.append(third_party(b''))

    os.makedirs(outdir, exist_ok=True)
    fn = os.path.join(outdir, 'tnc2-coverage.pcap')
    write_pcap(fn, LINKTYPE_AX25, P)
    print(f'{os.path.basename(fn)}: {len(P)} frames')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(f'Usage: {sys.argv[0]} <outdir>')
    main(sys.argv[1])
