#!/usr/bin/env python3
# Generates test/captures/xra_tlv_lengths.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XRA TLV length capture: mkxra_tlv.py <outdir>.

XRA (link-layer type 273, DOCSIS 3.1 XRA) frames with:
  - MER TLVs and estimated power level TLVs whose length is shorter than
    the value they carry (0 and 1 octet), each followed by a TLV that must
    still be decoded, and the same TLVs with the proper length;
  - a PLC message channel block that ends exactly with a 6 octet DOCSIS
    REQ frame (its SID is 0, so the bytes the dissector reads as the frame
    length are 0), with and without a fill octet after it.
Writes xra_tlv_lengths.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import write_pcap

LINKTYPE_DOCSIS31_XRA31 = 273
DSCH, DSFREQ, MER, USCH, POWER = 1, 2, 9, 10, 21


def crc16_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def tlv(t, v):
    return bytes([t, len(v)]) + v


def xra(ptype, tlvs=b'', body=b''):
    return struct.pack('>BBH', 1, ptype, len(tlvs)) + tlvs + body


def docsis_req(sid=0, minislots=5):
    h = bytes([0xC4, minislots]) + struct.pack('>H', sid)
    return h + struct.pack('<H', crc16_x25(h))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    chan = tlv(DSCH, b'\x07')
    # 1-3: SC-QAM downstream, MER TLV of length 0, 1 (144 = 36 dB) and 2
    frames.append(xra(1, tlv(MER, b'') + chan))
    frames.append(xra(1, tlv(MER, b'\x90') + chan))
    frames.append(xra(1, tlv(MER, b'\x90\x91') + chan))
    # 4-6: fine ranging, power level TLV of length 0, 1 and 2 (-100 = -10.0 dBmV)
    chan = tlv(USCH, b'\x03')
    frames.append(xra(74, tlv(POWER, b'') + chan))
    frames.append(xra(74, tlv(POWER, b'\x01') + chan))
    frames.append(xra(74, tlv(POWER, struct.pack('>h', -100)) + chan))
    # 7-8: PLC, a timestamp block and a message channel block with one REQ
    ts = bytes([0x10]) + struct.pack('>Q', 0) + b'\x00\x00\x00'
    mc = bytes([0x31]) + struct.pack('>H', 0) + docsis_req()
    frames.append(xra(10, tlv(DSCH, b'\x9f'), ts + mc))
    frames.append(xra(10, tlv(DSCH, b'\x9f'), ts + mc + b'\xff'))
    write_pcap(os.path.join(outdir, 'xra_tlv_lengths.pcap'), frames,
               linktype=LINKTYPE_DOCSIS31_XRA31)


if __name__ == '__main__':
    main()
