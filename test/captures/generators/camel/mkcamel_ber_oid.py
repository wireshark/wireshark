#!/usr/bin/env python3
# CAMEL reached through the BER OID table from PRES and ACSE
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""The CAMEL application contexts are registered in the "ber.oid" table.
TCAP passes a tcap_private_t to the dissector it finds there, but ACSE and
PRES pass their own private data (a SESSION_DATA_STRUCTURE on the stack of
the SES dissector). CAMEL used to cast that to a tcap_private_t, read past
the end of the structure and dereference the result.

Usage: mkcamel_ber_oid.py [<output directory>]

Writes camel-ber-oid.pcapng:
  1-8   TCP port 102 (TPKT, COTP, SES): a connect whose presentation
        contexts are ACSE and CAMEL phase 4 (capssf-scfGenericAC), an
        AARQ for that application context, the accept, and a data transfer
        with a CAMEL ReleaseCall invoke in the CAMEL context
  9     Exported PDU for the "ses" dissector: a connectionless
        presentation with the same CAMEL context and invoke
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(HERE, '..', 'shared'))

from capgen import Pcapng, TcpFlow  # noqa: E402
from x500lib import (tlv, INT, OID, OCTS, BITS, SEQ, tpkt, cotp_cr, cotp_cc,  # noqa: E402
                     cotp_dt, ses_cn, ses_ac, ses_dt, pres_cp, pres_cpa, fully_encoded,
                     pdv, aarq, aare, spdu, ctx_item, OID_ACSE)

LT_ETHERNET = 1
LT_EXP_PDU = 252     # Wireshark Exported PDU

CAMEL_V4 = '0.4.0.0.1.23.3.4'    # capssf-scfGenericAC
CTX_ACSE = 1
CTX_CAMEL = 3

# ROS invoke: invoke ID 1, operation 22 (ReleaseCall), cause 80 90
RELEASE_CALL = tlv(0xa1, INT(1), INT(22), OCTS(b'\x80\x90'))
CONTEXTS = [(CTX_ACSE, OID_ACSE), (CTX_CAMEL, CAMEL_V4)]


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = Pcapng()
    eth = w.interface(LT_ETHERNET)
    exp = w.interface(LT_EXP_PDU)
    frames = []

    flow = TcpFlow(40102, 102)
    frames += flow.handshake()
    frames.append(flow.send(tpkt(cotp_cr())))
    frames.append(flow.recv(tpkt(cotp_cc())))
    cp = pres_cp(CONTEXTS, fully_encoded(pdv(CTX_ACSE, aarq(CAMEL_V4))))
    frames.append(flow.send(tpkt(cotp_dt(ses_cn(cp)))))
    cpa = pres_cpa(2, fully_encoded(pdv(CTX_ACSE, aare(CAMEL_V4))))
    frames.append(flow.recv(tpkt(cotp_dt(ses_ac(cpa)))))
    frames.append(flow.send(tpkt(cotp_dt(ses_dt(fully_encoded(pdv(CTX_CAMEL, RELEASE_CALL)))))))
    for i, f in enumerate(frames):
        w.packet(eth, f, ts=(1700000000 + i, 0))

    # connectionless presentation: a Unit-data presentation PDU after the SPDU
    # type 64 (Unit Data)
    cl = tlv(0x61, pdv(CTX_CAMEL, RELEASE_CALL))
    pres = SEQ(BITS(7, b'\x80', 0x80), OCTS(b'\x00\x01', 0x81), OCTS(b'\x00\x02', 0x82),
               tlv(0xa4, b''.join(ctx_item(c, o) for c, o in CONTEXTS)), cl)
    payload = spdu(64, b'') + pres
    w.packet(exp, tag(12, b'ses') + tag(0, b'') + payload, ts=(1700000100, 0))
    w.write(os.path.join(out, 'camel-ber-oid.pcapng'))


if __name__ == '__main__':
    main()
