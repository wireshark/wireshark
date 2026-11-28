#!/usr/bin/env python3
# Generates test/captures/gsm_rlcmac_csn1_fixes.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small GSM RLC/MAC capture for the CSN.1 library bounds and
the 64-bit bitmap fields.

Uses the helpers of mkgsm_rlcmac.py. All frames are PACCH control blocks
in GSMTAP over UDP (192.0.2.10 -> 192.0.2.20).

Usage: mkgsm_rlcmac_csn1.py <output directory>

Writes gsm_rlcmac-csn1-fixes.pcapng:
  1  Packet Downlink Ack/Nack (uplink) with the Received Block Bitmap
     0x0123456789abcdef (a FT_UINT8 field before the fix)
  2  Packet Uplink Ack/Nack (GPRS) with a 64 bit Received Block Bitmap
  3  Packet Pause with the 48 bit RAI 0x0123456789ab
  4  Packet Uplink Ack/Nack (EGPRS) in a 23 octet block: the URBB runs to
     the end of the message and fits the length field
  5  the same message in a 64 octet block: the URBB would be longer than
     255 bits, which its uint8_t length field cannot hold
  6  EGPRS Ack/Nack with a length octet (M_SERIALIZE) that fits
  7  EGPRS Ack/Nack whose length octet is longer than the message
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkgsm_rlcmac as g  # noqa: E402


def dl_header(b):
    """MAC header of a downlink control block without optional octets:
    payload type 1, RRBP 0, S/P 0, USF 0."""
    return b.put(1, 2).put(0, 2).put(0, 1).put(0, 3)


def uplink_ack_nack_egprs(b, with_length=None, desc_bits=None):
    """Packet Uplink Ack/Nack, EGPRS form, up to the EGPRS Ack/Nack
    union."""
    dl_header(b).put(9, 6).put(0, 2).put(0, 2).put(5, 5)
    b.put(1, 1)                      # union: EGPRS
    b.put(0, 2)                      # PU_AckNack_EGPRS_00
    b.put(3, 4).put(0, 1).put(0, 1).put(0, 1).put(0, 1)   # coding command...
    b.put(0, 1).put(0, 1)            # no TLLI, TBF_EST
    b.put(0, 1).put(0, 1).put(0, 1).put(0, 1)   # no PTA, PETA, power, ext
    if with_length is None:
        b.put(0, 1)                  # EGPRS_AckNack_Desc_t without length
    else:
        b.put(1, 1).put(with_length, 8)
    return b


def ack_desc(b, urbb):
    b.put(1, 1).put(1, 1).put(1, 1).put(0x2a5, 11)  # FINAL, BOW, EOW, SSN
    b.put(0, 1)                                     # no CRBB
    return b.putbits(urbb)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []

    # 1: Packet Downlink Ack/Nack, uplink
    b = g.Bits()
    b.put(1, 2).put(0, 5).put(0, 1).put(2, 6).put(3, 5)
    b.put(0, 1).put(0x15, 7).put(0x0123456789abcdef, 64).put(0, 1)
    frames.append(g.wrap('ul', b.bytes(23, 'zero'), 2))

    # 2: Packet Uplink Ack/Nack, GPRS form
    b = g.Bits()
    dl_header(b).put(9, 6).put(0, 2).put(0, 2).put(5, 5).put(0, 1)
    b.put(0, 2)                      # channel coding command
    b.put(0, 1).put(0x2a, 7).put(0x0123456789abcdef, 64)
    frames.append(g.wrap('dl', b.bytes(23, 'zero'), 9))

    # 3: Packet Pause. The descriptor starts at the first bit of the block,
    # so the TLLI and RAI are laid out from there; bits 8-13 are the message
    # type 9.
    b = g.Bits()
    tlli = (0x24 << 18) | 0x15a5a
    b.put(1, 2).put(tlli, 32).put(0x0123456789ab, 48)
    frames.append(g.wrap('ul', b.bytes(23, 'zero'), 9))

    # 4, 5: URBB to the end of the message
    urbb = '10' * 40
    frames.append(g.wrap('dl', ack_desc(uplink_ack_nack_egprs(g.Bits()), urbb)
                         .bytes(23, 'zero'), 9))
    urbb = '10' * 40
    b = ack_desc(uplink_ack_nack_egprs(g.Bits()), urbb)
    frames.append(g.wrap('dl', b.bytes(64, 'zero'), 9))

    # 6, 7: EGPRS Ack/Nack with a length octet
    b = uplink_ack_nack_egprs(g.Bits(), with_length=40)
    ack_desc(b, '10' * 10)
    frames.append(g.wrap('dl', b.bytes(23, 'zero'), 9))
    b = uplink_ack_nack_egprs(g.Bits(), with_length=250)
    ack_desc(b, '10' * 10)
    frames.append(g.wrap('dl', b.bytes(23, 'zero'), 9))

    g.write_pcapng(os.path.join(outdir, 'gsm_rlcmac-csn1-fixes.pcapng'), frames)
    print('frames', len(frames))


if __name__ == '__main__':
    main()
