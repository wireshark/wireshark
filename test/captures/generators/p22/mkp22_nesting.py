#!/usr/bin/env python3
# Generates test/captures/p22_ipm_nesting.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small P22 capture for the nesting of interpersonal messages.

IPM -> Body -> BodyPart -> MessageBodyPart -> MessageData -> IPM can nest
without limit (a forwarded message holding a forwarded message ...). One
P3 association on TCP port 102 (TPKT, COTP, session, presentation, ACSE,
ROS; default ports and OIDs), then one TCP segment with three TPKT PDUs,
each a P3 message-delivery invoke whose content is an IPM:
  1-5. nested 6 levels deep (below the limit of 8) and truncated at the
     innermost level, so an exception leaves the nested IPMs (the
     dissection depth must not leak into the next PDU of the segment);
  6. a valid IPM with a message body part nested once;
  7. a valid IPM nested 12 levels deep (the limit is 8).

Usage: mkp22_nesting.py <output directory>
Writes p22-ipm-nesting.pcap.
"""
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from x500lib import Assoc, write_pcap, tpkt, cotp_dt, ses_dt, fully_encoded, pdv, ros_invoke, SEQ, OCTS, UTCT, tlv  # noqa: E402
from x400lib import mts_id, delivered_content_type, orname  # noqa: E402
import ipmlib  # noqa: E402

AC_MTS_ACCESS_94 = '2.6.0.1.7'
AS_MTS = '2.6.0.2.11'
CTX = 3
OP_MESSAGE_DELIVERY = 5
DEPTH = 12
BAD_DEPTH = 6
BAD_PDUS = 5


def delivery_arg(content):
    # MessageDeliveryArgument: message-delivery-identifier, message-delivery-time,
    # other-fields (OtherMessageDeliveryFields, IMPLICIT SET), content
    return SEQ(mts_id('del-1'), UTCT(), tlv(0x31, delivered_content_type(22), orname()), OCTS(content))


def nested(depth, innermost):
    m = innermost
    for _ in range(depth):
        m = ipmlib.ipm_plain(ipmlib.heading(False), ipmlib.body(ipmlib.msg_bp(m)))
    return ipmlib.ipm(ipmlib.heading(False), ipmlib.body(ipmlib.ia5_bp('x'), ipmlib.msg_bp(m)))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    # innermost IPM of the first PDU: an untagged SEQUENCE whose heading SET
    # claims more octets than the content holds (the content tvb ends)
    bad = b'\x30\x06\x31\x04\x16\x7f'
    good = ipmlib.ipm_plain(ipmlib.heading(False), ipmlib.body(ipmlib.ia5_bp('ok')))
    contents = [nested(BAD_DEPTH, bad)] * BAD_PDUS + [nested(1, good), nested(DEPTH, good)]
    F = []
    a = Assoc(F, 43001, AC_MTS_ACCESS_94, [(CTX, AS_MTS)])
    a.open()
    seg = b''
    for i, inner in enumerate(contents):
        inv = ros_invoke(i + 1, OP_MESSAGE_DELIVERY, delivery_arg(inner))
        seg += tpkt(cotp_dt(ses_dt(fully_encoded(pdv(CTX, inv)))))
    a.c.send(False, seg)
    a.c.close()
    write_pcap(os.path.join(out, 'p22-ipm-nesting.pcap'), F)


if __name__ == '__main__':
    main()
