#!/usr/bin/env python3
# Generates test/captures/rtse_reentry.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# RTSE over the OSI upper layers (TCP port 102), two associations of the
# P1 MTA transfer application context:
#   port 47001  a P1 message of two data transfer segments whose envelope
#               has 3 private extensions with the OID 2.6.0.2.7 (id-as-mtse),
#               which P1 hands back to RTSE (re-entry with the reassembled
#               data)
#   port 47101  an RTTR APDU whose P1 envelope has a private extension with
#               OID 2.6.0.2.7 holding an RTTR again, 3 levels
# Both end in an exception inside the nested RTSE. The frames must show the
# same protocols, Info and expert info in one and in two passes.
# usage: mkrtse_reentry.py <outdir>
import gzip
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(here, '..', 'shared'))
sys.path.insert(1, here)
from mkp1 import AC_MTA_TRANSFER, AS_MTA_RTSE, CTX
from mkrtse import AS_MTSE, R, bind_arg, bind_res, rtoac_ex, rtorq_ex
from x400lib import NULL, OCTS, OID, SEQ, SET, ext_field, message_apdu, tlv, user_info
from x500lib import write_pcap

out = sys.argv[1] if len(sys.argv) > 1 else '.'
frames = []


def association(port):
    r = R(frames, port, AC_MTA_TRANSFER, [(CTX, AS_MTA_RTSE)])
    r.open(user_info(CTX, rtorq_ex(bind_arg())), user_info(CTX, rtoac_ex(bind_res())))
    return r


# association 1: reassembled data reaches RTSE again
exts = tuple(ext_field(AS_MTSE, NULL()) for _ in range(3))
msg = message_apdu(b'x', 22, nrecip=1, ext=exts, bilateral=False)
r = association(47001)
r.transfer(True, msg, direct=AS_MTSE, nseg=2, serial=b'1')
r.close()

# association 2: RTTR in P1 in RTTR ...
v = OCTS(b'')
for _ in range(3):
    env = SET(tlv(0xa3, SEQ(OID(AS_MTSE, 0x83), tlv(0xa2, v))))
    msg = tlv(0xa0, env, OCTS(b''))
    v = OCTS(tlv(0x28, OID(AS_MTSE), tlv(0xa0, msg)))
r = association(47101)
r.ses_td(True, v)
r.close()

path = os.path.join(out, 'rtse_reentry.pcap')
write_pcap(path, frames)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
