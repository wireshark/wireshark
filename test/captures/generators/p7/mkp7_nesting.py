#!/usr/bin/env python3
# Generates test/captures/p7_filter_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small P7 capture for the nesting of filters.

Filter -> and -> Filter can nest without limit. P7 over ROS on TCP port
102 (TPKT, COTP, session, presentation, ACSE), default OIDs: a bind, then
two List arguments:
  1. a filter nested 40 'and' levels deep (the limit is 32);
  2. a filter nested 2 levels deep, which is dissected completely.

Usage: mkp7_nesting.py <output directory>
Writes p7-filter-nesting.pcap.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

import mkp7  # noqa: E402
from x500lib import Assoc, write_pcap, tlv  # noqa: E402


def nest(f, depth):
    for _ in range(depth):
        f = tlv(0xa1, tlv(0x31, f))          # Filter.and [1] SET OF Filter
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    base = mkp7.filters()[0]
    F = []
    a = Assoc(F, 46001, mkp7.AC_MS_ACCESS_88, [(mkp7.CTX, mkp7.AS_MS_88)])
    a.open()
    for depth in (40, 2):
        a.op(mkp7.OP_LIST, mkp7.SET(mkp7.X(1, mkp7.selector_filter(nest(base, depth)))))
    a.close()
    write_pcap(os.path.join(out, 'p7-filter-nesting.pcap'), F)


if __name__ == '__main__':
    main()
