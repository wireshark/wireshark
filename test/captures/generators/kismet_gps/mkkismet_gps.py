#!/usr/bin/env python3
# Generates test/captures/kismet_gps_coverage.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate synthetic captures that exercise Kismet GPS entries in pcapng
(wiretap/pcapng-kismet-custom.c and packet-kismet-gps.c).

Kismet tags packets with a GPS entry in a custom binary option (code 2989)
with its PEN, 55922, and writes locations without a packet as Custom Blocks
(type 0x00000BAD) with that PEN. Kismet writes everything in its host's byte
order, so the main capture has a little-endian and a big-endian section with
the same contents. Every block is built from scratch with struct; the
locations are made-up points in the open ocean, not captured positions.

Usage: mkkismet_gps.py <output directory>

Writes:
  kismet_gps-coverage.pcapng            the main capture (frames below)
  kismet_gps-coverage-malformed.pcapng  entries with a bad version, length
                                        or fields, and Kismet custom blocks
                                        that aren't GPS entries
  kismet_gps.pcapng                     Wi-Fi beacons with a location in each
                                        packet, and GPS custom blocks
"""

import os
import struct
import sys

PEN_KISMET = 55922
BT_SHB = 0x0A0D0D0A
BT_IDB = 0x00000001
BT_EPB = 0x00000006
BT_CB_COPY = 0x00000BAD

LINKTYPE_IEEE802_11_RADIOTAP = 127

OPT_COMMENT = 1
OPT_CUSTOM_BIN_COPY = 2989

GPS_MAGIC = 0x47
GPS_VERSION = 1
JSON_MAGIC = 0x48

LON = 0x2
LAT = 0x4
ALT = 0x8
ALT_G = 0x10
GPSTIME = 0x20
FRACTIME = 0x40
EPH = 0x80
EPV = 0x100
EPT = 0x200
TS_HIGH = 0x400
TS_LOW = 0x800

T0 = 1700000000 * 1000000


def fixed3_7(v):
    return int(v * 10000000) + 180 * 10000000


def fixed6_4(v):
    return int(v * 10000) + 180000 * 10000


def fixed3_6(v):
    return int(v * 1000000)


class Section:
    def __init__(self, bo):
        self.bo = bo

    def pack(self, fmt, *args):
        return struct.pack(self.bo + fmt, *args)

    def option(self, code, value):
        return self.pack('HH', code, len(value)) + pad4(value)

    def block(self, btype, body):
        body = pad4(body)
        total = 12 + len(body)
        return self.pack('II', btype, total) + body + self.pack('I', total)

    def shb(self):
        return self.block(BT_SHB, self.pack('IHHq', 0x1A2B3C4D, 1, 0, -1))

    def idb(self, linktype=1):
        return self.block(BT_IDB, self.pack('HHI', linktype, 0, 65535))

    def epb(self, data, ts_usec, options=b''):
        body = self.pack('IIIII', 0, ts_usec >> 32, ts_usec & 0xffffffff,
                         len(data), len(data)) + pad4(data)
        if options:
            body += options + self.pack('HH', 0, 0)
        return self.block(BT_EPB, body)

    def gps(self, fields, length=None, magic=GPS_MAGIC, version=GPS_VERSION):
        """A GPS entry from (bit, value) pairs, in bit order."""
        present = 0
        data = b''
        for bit, value in sorted(fields):
            present |= bit
            data += self.pack('I', value)
        if length is None:
            length = len(data)
        return struct.pack('BB', magic, version) + self.pack('HI', length, present) + data

    def gps_option(self, entry):
        return self.option(OPT_CUSTOM_BIN_COPY, self.pack('I', PEN_KISMET) + entry)

    def custom_block(self, data, options=b''):
        # Kismet ends the block with an end-of-options option.
        return self.block(BT_CB_COPY, self.pack('I', PEN_KISMET) + pad4(data)
                          + options + self.pack('HH', 0, 0))


def pad4(b):
    return b + b'\0' * (-len(b) % 4)


def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('>%dH' % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return ~s & 0xffff


SRC = bytes([192, 0, 2, 1])
DST = bytes([192, 0, 2, 2])
MAC_SRC = bytes.fromhex('020000000001')
MAC_DST = bytes.fromhex('020000000002')


def udp_frame(n):
    data = b'kismet-gps-%02d' % n
    hdr = struct.pack('>HHHH', 50000 + n, 9, 8 + len(data), 0)
    pseudo = struct.pack('>4s4sBBH', SRC, DST, 0, 17, 8 + len(data))
    c = csum(pseudo + hdr + data) or 0xffff
    seg = hdr[:6] + struct.pack('>H', c) + data
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(seg), n, 0x4000, 64, 17,
                     0, SRC, DST)
    ip = ip[:10] + struct.pack('>H', csum(ip)) + ip[12:]
    return MAC_DST + MAC_SRC + b'\x08\x00' + ip + seg


def location(lat, lon, alt=None):
    fields = [(LON, fixed3_7(lon)), (LAT, fixed3_7(lat))]
    if alt is not None:
        fields.append((ALT, fixed6_4(alt)))
    return fields


def timestamp(usec):
    return [(TS_HIGH, usec >> 32), (TS_LOW, usec & 0xffffffff)]


ALL_FIELDS = location(-40.0, -120.0, -12.5) + [
    (ALT_G, fixed6_4(2.5)),
    (GPSTIME, 1700000100),
    (FRACTIME, 250000000),
    (EPH, fixed3_6(3.5)),
    (EPV, fixed3_6(7.25)),
    (EPT, 1500),
]


def section_frames(s, base):
    """The frames of one section; base numbers the packets."""
    t = T0 + base * 1000000
    return [
        # packet with a location, as Kismet's pcapng log writes it
        s.epb(udp_frame(base + 1), t + 1000,
              s.gps_option(s.gps(location(0.5, -25.25)))),
        # packet with a location and altitude, and a comment
        s.epb(udp_frame(base + 2), t + 2000,
              s.option(OPT_COMMENT, b'located packet')
              + s.gps_option(s.gps(location(0.5, -25.25, 100.5)))),
        # location without a packet, as kismetdb_to_pcap writes it
        s.custom_block(s.gps(location(10.0, 160.0) + timestamp(t + 3000))),
        # the same with an altitude
        s.custom_block(s.gps(location(10.0, 160.0, 25.0) + timestamp(t + 4000))),
        # packet with every field Kismet defines but the time stamp
        s.epb(udp_frame(base + 5), t + 5000, s.gps_option(s.gps(ALL_FIELDS))),
        # location without a packet, with every field and a comment
        s.custom_block(s.gps(ALL_FIELDS + timestamp(t + 6000)),
                       s.option(OPT_COMMENT, b'located block')),
        # packet without a location
        s.epb(udp_frame(base + 7), t + 7000),
    ]


def main_capture():
    out = []
    n = 0
    for bo, base in (('<', 0), ('>', 10)):
        s = Section(bo)
        frames = section_frames(s, base)
        out += [s.shb(), s.idb()] + frames
        n += len(frames)
    return b''.join(out), n


def malformed_capture():
    out = []
    n = 0
    for bo in ('<', '>'):
        s = Section(bo)
        loc = location(0.5, -25.25)
        frames = [
            # unknown version
            s.epb(udp_frame(1), T0, s.gps_option(s.gps(loc, version=2))),
            # length larger than the entry
            s.epb(udp_frame(2), T0, s.gps_option(s.gps(loc, length=16))),
            # length not a multiple of 4: kept as it is by wiretap
            s.epb(udp_frame(3), T0, s.gps_option(s.gps(loc, length=6))),
            # fields present that don't fit in the length
            s.epb(udp_frame(4), T0, s.gps_option(s.gps(loc, length=4))),
            # an unknown field
            s.epb(udp_frame(5), T0, s.gps_option(s.gps(loc + [(0x1000, 1)]))),
            # a Kismet option that isn't a GPS entry
            s.epb(udp_frame(6), T0, s.gps_option(bytes([JSON_MAGIC, 1, 2, 0]) + b'{}')),
            # a Kismet option too short for a GPS entry
            s.epb(udp_frame(7), T0, s.gps_option(bytes([GPS_MAGIC, 1]))),
            # a Kismet custom block that isn't a GPS entry
            s.custom_block(bytes([JSON_MAGIC, 1, 2, 0]) + b'{}'),
            # a Kismet custom block too short for a GPS entry
            s.custom_block(bytes([GPS_MAGIC, 1])),
            # a GPS custom block whose length isn't a multiple of 4
            s.custom_block(s.gps(loc, length=6)),
            # a GPS custom block whose length is larger than the block
            s.custom_block(s.gps(loc, length=64)),
            # GPS custom blocks whose length is too short or too long for
            # the fields present
            s.custom_block(s.gps(loc, length=4)),
            s.custom_block(s.gps(loc, length=12)),
            # a GPS custom block with only half of the time stamp
            s.custom_block(s.gps(loc + [(TS_LOW, 5)])),
        ]
        out += [s.shb(), s.idb()] + frames
        n += len(frames)
    return b''.join(out), n


def radiotap(freq, chan_flags, rate, signal):
    # flags, rate, channel, antenna signal, antenna
    present = 0x2 | 0x4 | 0x8 | 0x20 | 0x800
    return struct.pack('<BBHIBBHHbB', 0, 0, 16, present, 0, rate, freq,
                       chan_flags, signal, 0)


def element(eid, data):
    return struct.pack('BB', eid, len(data)) + data


# WPA2-PSK with CCMP
RSN = bytes.fromhex('0100' '000fac04' '0100' '000fac04' '0100' '000fac02' '0000')

# BSSID, SSID, channel, frequency, RSN, signal; made-up, locally administered
# addresses.
APS = [
    (bytes.fromhex('020000000101'), b'synthetic-open', 1, 2412, None, -45),
    (bytes.fromhex('020000000102'), b'synthetic-wpa2', 11, 2462, RSN, -60),
    (bytes.fromhex('020000000103'), b'synthetic-5ghz', 36, 5180, RSN, -70),
]


def beacon(ap, seq, tsf, signal):
    bssid, ssid, channel, freq, rsn, _ = ap
    if freq < 3000:
        chan_flags, rate = 0x00a0, 2        # 2.4 GHz CCK, 1 Mb/s
        rates = bytes.fromhex('82848b960c121824')
    else:
        chan_flags, rate = 0x0140, 12       # 5 GHz OFDM, 6 Mb/s
        rates = bytes.fromhex('8c129824b048606c')
    hdr = struct.pack('<HH6s6s6sH', 0x0080, 0, b'\xff' * 6, bssid, bssid, seq << 4)
    capab = 0x0001 | (0x0010 if rsn else 0)
    body = struct.pack('<QHH', tsf, 100, capab)
    body += element(0, ssid) + element(1, rates) + element(3, bytes([channel]))
    body += element(5, bytes([0, 1, 0, 0]))
    if rsn:
        body += element(48, rsn)
    return radiotap(freq, chan_flags, rate, signal) + hdr + body


def wifi_capture():
    """A receiver moving past three access points: a second of beacons
    before there is a location, then ten seconds with a GPS custom block
    each second and a location in each beacon."""
    s = Section('<')
    out = [s.shb(), s.idb(LINKTYPE_IEEE802_11_RADIOTAP)]
    n = 0
    for sec in range(11):
        t = T0 + sec * 1000000
        # 2D fix for the first half of the track, 3D for the rest
        fix = location(0.5 + sec * 0.0001, -25.25 + sec * 0.0002,
                       10.0 + sec * 0.5 if sec > 5 else None)
        if sec:
            out.append(s.custom_block(s.gps(fix + timestamp(t))))
            n += 1
        for i, ap in enumerate(APS):
            offset = 100000 * (i + 1)
            frame = beacon(ap, sec * 10, sec * 1024000 + offset, ap[5] - sec)
            out.append(s.epb(frame, t + offset,
                             s.gps_option(s.gps(fix)) if sec else b''))
            n += 1
    return b''.join(out), n


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    data, n = main_capture()
    with open(os.path.join(outdir, 'kismet_gps-coverage.pcapng'), 'wb') as f:
        f.write(data)
    print('kismet_gps-coverage.pcapng: %d frames' % n)
    data, n = malformed_capture()
    with open(os.path.join(outdir, 'kismet_gps-coverage-malformed.pcapng'), 'wb') as f:
        f.write(data)
    print('kismet_gps-coverage-malformed.pcapng: %d frames' % n)
    data, n = wifi_capture()
    with open(os.path.join(outdir, 'kismet_gps.pcapng'), 'wb') as f:
        f.write(data)
    print('kismet_gps.pcapng: %d frames' % n)


if __name__ == '__main__':
    main()
