#!/usr/bin/env python3
# Generates test/captures/ieee1609dot2_crl_null_private.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IEEE 1609.2 SecuredCrl (packet-ieee1609dot2.c), reproducer of the NULL
dereference fix: the CRL HeaderInfo carries a requested certificate whose
appPermissions made PsidSsp dereference the unset private data.

Usage: mkieee1609dot2_crl.py <outdir>
Writes <outdir>/ieee1609dot2-crl-null-private.pcap (Exported PDU):
 frame 1: dissector table ieee1609dot2.psid = 256, SecuredCrl directly
 frame 2: dissector ieee1609dot2.data, a signed Ieee1609Dot2Data whose
          unsecured payload is dispatched by HeaderInfo psid 256 to
          SecuredCrl
All certificate contents, keys and signatures are placeholder bytes.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import exported_pdu, write_pcap, LINKTYPE_WIRESHARK_UPPER_PDU


def ld(n):
    assert n < 128
    return bytes([n])

# Certificate (CertificateBase)
tbs_cert = (b'\x10'                 # preamble: ext=0, region=0, assurance=0, appPermissions=1
            + b'\x83'               # certificateId: none (NULL)
            + b'\x00\x00\x00'       # cracaId HashedId3
            + b'\x00\x01'           # crlSeries
            + b'\x00\x00\x00\x00'   # validity start Time32
            + b'\x80\x00\x01'       # duration microseconds 1
            + b'\x01\x01'           # appPermissions: quantity 1
            + b'\x00' + b'\x01\x20' # PsidSsp: preamble (no ssp), psPsid = 0x20
            + b'\x80' + b'\x00' * 32)  # verifyKeyIndicator (placeholder bytes)
cert = (b'\x00'                     # preamble: signature absent
        + b'\x03'                   # version 3
        + b'\x00'                   # type explicit
        + b'\x80' + b'\x00' * 8     # issuer sha256AndDigest (placeholder)
        + tbs_cert)

hi_crl = (b'\x80' + b'\x02\x01\x00'          # ext bit, psid 256
          + b'\x02\x04\x40'                 # extension bitmap: requestedCertificate
          + ld(len(cert)) + cert)

secured_crl = (b'\x80'          # SecuredCrlContent: signedData
               + b'\x00'        # CrlSignedDataPayload preamble: data absent
               + hi_crl)

# frame 2: Ieee1609Dot2Data { v3, signedData { hashId, tbsData { payload { data {
#   v3, unsecuredData <secured_crl> } }, headerInfo { psid 256 } }, signer, sig } }
inner = b'\x03' + b'\x80' + ld(len(secured_crl)) + secured_crl
hi_256 = b'\x00' + b'\x02\x01\x00'           # no ext, psid 256
data2 = (b'\x03' + b'\x81' + b'\x00'
         + b'\x40' + inner      # SignedDataPayload: ext=0, data=1, extDataHash=0
         + hi_256
         + b'\x82'              # signer self
         + b'\x80' + b'\x80' + b'\x00' * 32 + b'\x00' * 32)  # signature placeholder


def main(outdir):
    write_pcap(os.path.join(outdir, 'ieee1609dot2-crl-null-private.pcap'),
               [exported_pdu(secured_crl, table='ieee1609dot2.psid', table_value=256),
                exported_pdu(data2, proto='ieee1609dot2.data')],
               linktype=LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
