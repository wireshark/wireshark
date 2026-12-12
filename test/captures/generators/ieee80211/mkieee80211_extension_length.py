#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate synthetic terminal extension IEs and genuinely short controls.

Usage: mkieee80211_extension_length.py [output-directory]

Frames 1/2 end in complete known/unknown extension elements. Frame 3 ends
in an ordinary zero-length SSID; frame 4 has data following the extension.
Frames 5/6 really are short extension/ordinary elements. Frame 7 contains
two adjacent complete extension elements. No network capture is used.
"""

import gzip
import sys
import tempfile
from pathlib import Path

sys.path.insert(1, str(Path(__file__).resolve().parent.parent / 'shared'))
from wlanlib import Pcap, probe_req, tag


def main():
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('.')
    he_6ghz = tag(255, b'\x3b\x00\x00')
    capture = Pcap()
    for tags in (
            he_6ghz, tag(255, b'\xfe'), tag(0, b''),
            he_6ghz + tag(3, b'\x01'),
            b'\xff\x04\x3b\x00\x00', b'\x00\x08abc',
            he_6ghz + he_6ghz):
        capture.add(probe_req(tags))
    with tempfile.TemporaryDirectory() as directory:
        raw = Path(directory) / 'capture.pcap'
        capture.write(raw)
        compressed = gzip.compress(raw.read_bytes(), mtime=0)
    (output / 'ieee80211_extension_length.pcap.gz').write_bytes(compressed)


if __name__ == '__main__':
    main()
