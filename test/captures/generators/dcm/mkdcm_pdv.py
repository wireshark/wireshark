#!/usr/bin/env python3
# Generates test/captures/dcm_pdv_list.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""P-DATA-TF PDUs with many PDVs for the DICOM dissector, the small form
of the reproducer of "DICOM: Fix quadratic PDV lookup" and of
"DICOM: Do not allocate file scope strings on every pass".

One association (presentation context 1 for verification, 3 for CT image
storage, implicit little endian) and four P-DATA-TF PDUs:

  1  a C-STORE-RQ command PDV and 23 data PDVs (22 fragments, the last
     fragment) on context 3
  2  24 C-ECHO-RQ command PDVs on context 1
  3  a C-STORE-RQ command PDV and 12 data fragments on context 3
  4  11 data fragments and the last fragment, which completes the data
     set of PDU 3

Usage: mkdcm_pdv.py <output directory>

Writes:
  dcm-pdv-list.pcap
"""

import os
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

from mkdcm import (Capture, Conn, simple_rq, simple_ac, pdv, pdata, cmd, tag, ILE, ILE_UID,  # noqa: E402
                   VERIFICATION, CT_STORAGE, CMD_LAST, DATA_MORE, DATA_LAST)

C_STORE_RQ, C_ECHO_RQ = 0x0001, 0x0030


def element(i):
    return tag(ILE, 0x0020, 0x0013, b'IS', b'%-2d' % (i % 100))


def main(outdir):
    cap = Capture()
    c = Conn(cap, 50701)
    c.c(simple_rq([(1, VERIFICATION, [ILE_UID]), (3, CT_STORAGE, [ILE_UID])]))
    c.s(simple_ac([(1, ILE_UID), (3, ILE_UID)]))

    store = cmd(C_STORE_RQ, msg_id=1, sop_class=CT_STORAGE, sop_inst=b'1.2.3.4', dataset=True)
    pdvs = [pdv(3, CMD_LAST, store)]
    pdvs += [pdv(3, DATA_MORE, element(i)) for i in range(22)]
    pdvs.append(pdv(3, DATA_LAST, element(22)))
    c.c(pdata(*pdvs))

    c.c(pdata(*[pdv(1, CMD_LAST, cmd(C_ECHO_RQ, msg_id=i, sop_class=VERIFICATION))
                for i in range(1, 25)]))

    store = cmd(C_STORE_RQ, msg_id=2, sop_class=CT_STORAGE, sop_inst=b'1.2.3.5', dataset=True)
    pdvs = [pdv(3, CMD_LAST, store)]
    pdvs += [pdv(3, DATA_MORE, element(i)) for i in range(12)]
    c.c(pdata(*pdvs))
    pdvs = [pdv(3, DATA_MORE, element(i)) for i in range(11)]
    pdvs.append(pdv(3, DATA_LAST, element(11)))
    c.c(pdata(*pdvs))
    cap.write(os.path.join(outdir, 'dcm-pdv-list.pcap'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
