#!/usr/bin/env python3
# Generates test/captures/cmip_tcap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for CMIP and RTSE reached from TCAP.

TCAP finds the dissector of a dialogue in the ber.oid table by the
application context name and used to pass its own private data to it.
CMIP and RTSE read that as session data. Every frame is an Exported PDU
record naming the "tcap" dissector with a TCAP Begin:
  1  ACN 2.9.0.0.2 (CMIP), Invoke M-get
  2  CMIP Invoke M-set with an attribute id that is the RTSE context
  3  CMIP Invoke M-create with an attribute id that is the RTSE context
  4  ACN 2.5.9.5 (RTSE) directly
  5  CMIP Invoke with a global-form opcode: its argument is decoded by the
     opcode of no earlier packet (the opcode is reset per PDU)
  6  CMIP M-create (opcode 8) whose attribute 1 has a global-form id and
     attribute 2 a local-form id

Usage: mkcmip_tcap.py <output directory>
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def epdu(pdu):
    return capgen.exported_pdu(pdu, proto='tcap')

def tlv(tag, val):
    n = len(val)
    if n < 0x80:
        l = bytes([n])
    elif n < 0x100:
        l = bytes([0x81, n])
    else:
        l = bytes([0x82, n >> 8, n & 0xff])
    return bytes([tag]) + l + val


def oid(dotted):
    p = [int(x) for x in dotted.split('.')]
    out = bytes([p[0] * 40 + p[1]])
    for v in p[2:]:
        enc = [v & 0x7f]
        v >>= 7
        while v:
            enc.insert(0, 0x80 | (v & 0x7f))
            v >>= 7
        out += bytes(enc)
    return tlv(0x06, out)


def begin(component, acn='2.9.0.0.2'):
    aarq = tlv(0x60, tlv(0x80, b'\x07\x80') + tlv(0xa1, oid(acn)))
    ext = tlv(0x28, oid('0.0.17.773.1.1.1') + tlv(0xa0, aarq))
    dlg = tlv(0x6b, ext)
    comps = tlv(0x6c, component)
    return tlv(0x62, tlv(0x48, b'\x01\x02\x03\x04') + dlg + comps)


# Invoke: invokeId 1, opcode local 3 (M-get), GetArgument
# GetArgument ::= SEQUENCE { baseManagedObjectClass ObjectClass,
#   baseManagedObjectInstance ObjectInstance, ... }
objclass = tlv(0x80, b'\x51\x01')            # [0] globalForm OID (implicit)
objinst = tlv(0xa6, b'')                     # [6] distinguishedName (empty)
get_arg = tlv(0x30, objclass + objinst)
inv_get = tlv(0xa1, tlv(0x02, b'\x01') + tlv(0x02, b'\x03') + get_arg)

# Invoke M-set (4): SetArgument { class, instance, modificationList [12] SET OF
#   SEQUENCE { modifyOperator [2] OPTIONAL, attributeId, attributeValue ANY } }
# attributeId globalForm [0] IMPLICIT OID = 2.5.9.5 (registered for RTSE)
attrid = tlv(0x80, oid('2.5.9.5')[2:])
rtse_apdu = tlv(0xa1, b'')                   # RTSE rttr-apdu-ish, small
mod = tlv(0x30, attrid + rtse_apdu)
set_arg = tlv(0x30, objclass + objinst + tlv(0xac, mod))
inv_set = tlv(0xa1, tlv(0x02, b'\x02') + tlv(0x02, b'\x04') + set_arg)

# Invoke M-create (8): CreateArgument { managedObjectClass,
#   attributeList [7] IMPLICIT SET OF Attribute }; Attribute/value calls
#   call_ber_oid_callback() with actx->private_data (the tcap_private_t)
attr = tlv(0x30, attrid + tlv(0xa1, b'\x02\x01\x00'))
create_arg = tlv(0x30, objclass + tlv(0xa7, attr))
inv_create = tlv(0xa1, tlv(0x02, b'\x03') + tlv(0x02, b'\x08') + create_arg)

attr1 = tlv(0x30, tlv(0x80, oid('2.9.3.2.7.4')[2:]) + tlv(0x13, b'sys1'))
attr2 = tlv(0x30, tlv(0x81, b'\x05') + tlv(0x02, b'\x07'))
create_arg2 = tlv(0x30, objclass + tlv(0xa7, attr1 + attr2))
inv_create2 = tlv(0xa1, tlv(0x02, b'\x02') + tlv(0x02, b'\x08') + create_arg2)
inv_global = tlv(0xa1, tlv(0x02, b'\x01') + oid('2.9.9.9') + create_arg2)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    pdus = [begin(inv_get), begin(inv_set), begin(inv_create),
            begin(tlv(0xa1, b'\x02\x01\x00'), '2.5.9.5'),
            begin(inv_global), begin(inv_create2)]
    capgen.write_pcap(os.path.join(out, 'cmip_tcap.pcap'),
                      [epdu(p) for p in pdus],
                      linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main()
