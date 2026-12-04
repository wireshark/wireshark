#!/usr/bin/env python3
# Generates test/captures/wifi-nan_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for "Wi-Fi NAN: Bound the attribute
decoders to their attribute" and "Wi-Fi NAN: Fix the NDP status nibble
and restore the nesting depth" (packet-wifi-nan.c).

NAN attributes travel in public action frames (WFA subtype 19, Service
Discovery, and subtype 24, NAN action frames); every frame is an 802.11
frame with a radiotap header.

  1  Service Discovery frame, 100 FTM Ranging Report attributes of length 0
  2  NAN action frame (subtype 5), 60 Further Service Discovery attributes
     of length 0 (one length error each)
  3  NAN action frame (subtype 5): master indication attributes, then NDP
     attributes more than 32 octets into the frame with type 1 (response)
     and status 0, 1 and 2, and NDP extension attributes with status 0 and 2
  4  NDP extension with a vendor TLV shorter than its OUI
  5  Service Descriptor Extension attribute too short for its service info

Usage: mkwifi_nan_robust.py <output directory>
Writes wifi-nan-robust.pcap. Every packet is built with struct; nothing
comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from wlanlib import A2, NANB, Pcap, public_action_vendor

NAN_A = bytes.fromhex('02cc00000001')
NAN_B = bytes.fromhex('02cc00000002')
CLUSTER = bytes.fromhex('506f9a010a0b')
RNDI = bytes.fromhex('02cc000000a1')


def A(i, data):
    return bytes([i]) + struct.pack('<H', len(data)) + data


def sdf(*attrs):
    return public_action_vendor(0x13, b''.join(attrs), a1=NANB, a2=NAN_A, a3=CLUSTER)


def act(sub, *attrs):
    return public_action_vendor(0x18, bytes([sub]) + b''.join(attrs), a1=NAN_B, a2=NAN_A, a3=CLUSTER)


def ndp(ts, rndi=None):
    """NDP attribute: dialog token, type and status, reason, initiator NDI,
    NDP ID, control (no optional field present)."""
    d = bytes([1, ts, 0]) + A2 + bytes([7, 0])
    return A(0x10, d + (rndi or b''))


def ndpe(ts, rndi=None, tlvs=b''):
    d = bytes([1, ts, 0]) + A2 + bytes([7, 0])
    return A(0x29, d + (rndi or b'') + tlvs)


def main(out):
    pc = Pcap()
    pc.add(sdf(*[A(0x1c, b'')] * 100))
    pc.add(act(5, *[A(0x09, b'')] * 60))
    # type is the low nibble of the type/status octet, status the high one;
    # a response (type 1) with status 0 or 1 carries the responder NDI
    pc.add(act(5, *[A(0x00, b'\x01\x02')] * 12,
               ndp(0x01, RNDI), ndp(0x11, RNDI), ndp(0x21),
               ndpe(0x01, RNDI), ndpe(0x21)))
    pc.add(act(5, ndpe(0x00, tlvs=b'\x01\x01\x00\x01')))
    # instance 1, no control bits, then 3 octets of service info (6 are needed)
    pc.add(act(5, A(0x0e, b'\x01\x00\x00\x01\x02\x03')))
    pc.write(os.path.join(out, 'wifi-nan-robust.pcap'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
