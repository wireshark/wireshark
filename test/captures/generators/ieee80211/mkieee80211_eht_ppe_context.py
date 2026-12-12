#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate synthetic EHT capabilities with and without MCS/NSS context.

Usage: mkieee80211_eht_ppe_context.py [output-directory]

All addresses and capabilities are invented. No network capture is used.
Frames 1/3 lack frequency/HE context; frame 2 is the decoded control.
Frame 4 omits frequency and PPE. Frames 5/6 contain genuinely short PPE
fields with full context. Frame 7 omits HE context and PPE.
"""

import gzip
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(1, str(Path(__file__).resolve().parent.parent / 'shared'))
from wlanlib import Pcap, beacon, tag


def capabilities(ppe=True, thresholds=b'\x10\x00'):
    """An AP supporting eight EHT streams and one PPE RU allocation."""
    phy = bytearray(9)
    if ppe:
        phy[5] = 0x08
    return tag(255, b'\x6c\x00\x00' + phy + b'\x88' * 3
               + (thresholds if ppe else b''))


def frame(*, frequency=True, he=True, ppe=True, thresholds=b'\x10\x00'):
    he_capabilities = tag(255, b'\x23' + bytes(17) + b'\xaa\xaa' * 2)
    # Keep EHT away from the packet end to isolate PPE from IE-length checks.
    tags = (tag(0, b'example.invalid') + (he_capabilities if he else b'')
            + capabilities(ppe, thresholds) + tag(3, b'\x01'))
    packet = beacon(tags)
    if frequency:
        radio = struct.pack('<BBHIHH', 0, 0, 12, 1 << 3, 2412, 0x00a0)
        packet = radio + packet[8:]
    return packet


def main():
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('.')
    capture = Pcap()
    for packet in (
            frame(frequency=False), frame(), frame(he=False),
            frame(frequency=False, ppe=False),
            frame(thresholds=b'\x18\x00'), frame(thresholds=b'\x10'),
            frame(he=False, ppe=False)):
        capture.add(packet)
    with tempfile.TemporaryDirectory() as directory:
        raw = Path(directory) / 'capture.pcap'
        capture.write(raw)
        compressed = gzip.compress(raw.read_bytes(), mtime=0)
    (output / 'ieee80211_eht_ppe_context.pcap.gz').write_bytes(compressed)


if __name__ == '__main__':
    main()
