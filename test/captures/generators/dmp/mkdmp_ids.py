#!/usr/bin/env python3
# Generates test/captures/dmp_ids.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""DMP messages with the same message identifier from different addresses,
the small form of the reproducer of "DMP: Include the addresses in the
message ID hash".

Twelve originators (192.0.2.21 to 192.0.2.32) send a STANAG message with
the message identifier 5000 to 192.0.2.11, then the receiver answers with
an acknowledgement of identifier 5000 to each of them, in the reverse
order, and the first originator sends its message again. The messages
are told apart by the source and destination addresses, so every
acknowledgement belongs to the message of its own recipient.

Usage: mkdmp_ids.py <output directory>

Writes:
  dmp-ids.pcap

Uses the helpers of mkdmp.py.
"""

import os
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

from mkdmp import simple_stanag, with_cksum, ack, udp_frame, write_pcap, T0  # noqa: E402

RECEIVER = '192.0.2.11'
ORIGINATORS = ['192.0.2.%d' % i for i in range(21, 33)]
MID = 5000


def main(outdir):
    lst = []
    for src in ORIGINATORS:
        lst.append((src, RECEIVER, simple_stanag(MID, cksum=1, text=b'Message', ts_lst=lst)))
    for src in reversed(ORIGINATORS):
        lst.append((RECEIVER, src, with_cksum(ack(MID))))
    lst.append((ORIGINATORS[0], RECEIVER, simple_stanag(MID, cksum=1, text=b'Message', ts_lst=lst)))
    write_pcap(os.path.join(outdir, 'dmp-ids.pcap'),
               [(T0 + i + 1, udp_frame(s, d, p)) for i, (s, d, p) in enumerate(lst)])


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
