#!/usr/bin/env python3
# Generates test/captures/nas_5gs_sechdr.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NAS-5GS security header type and payload containers.

The security header type is the low nibble of the second octet; the high
nibble is spare. The whole octet was compared, so a plain message with a
spare bit set was handled as security protected ("NAS-5GS: Mask the
security header type and restore the depth on errors"). The same change
restores the dissection depth after an exception in a payload container or
a user data container.

Usage: mknas_5gs_sechdr.py [<output directory>]

Exported PDU records (dissector "nas-5gs"), all synthetic:
  frame 1  plain Security mode complete (octet 2 is 0x00)
  frame 2  the same with the spare half octet 0xf (octet 2 is 0xf0)
  frame 3  the same with the spare half octet 0x5 (octet 2 is 0x50)
  frame 4  integrity protected (security header type 1), a MAC, a sequence
           number and the plain Security mode complete
  frame 5  UL NAS transport with payload container type 15: 100 entries of
           type 8 (CIoT user data container) whose content is an IPv4
           header that claims 60 octets and has 21, then an entry of type 14
           that holds the octets 0xca 0xfe. With the preference
           nas-5gs.decode_user_data_container_as:ip every user data entry
           raises an exception in the IPv4 dissector that the container
           catches.
Every record is built here; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def epdu(nas):
    return capgen.exported_pdu(nas, proto='nas-5gs')


def entries(n):
    ent = b''
    bad_ip = bytes([0x4f]) + bytes(20)
    for _ in range(n):
        ent += struct.pack('>H', 1 + len(bad_ip)) + bytes([0x08]) + bad_ip
    ent += struct.pack('>H', 3) + bytes([0x0e, 0xca, 0xfe])
    cont = bytes([n + 1]) + ent
    return bytes([0x7E, 0x00, 0x67, 0x0F]) + struct.pack('>H', len(cont)) + cont


def main(out):
    smc = bytes([0x7E, 0x00, 0x5E])
    frames = [epdu(smc), epdu(bytes([0x7E, 0xF0, 0x5E])), epdu(bytes([0x7E, 0x50, 0x5E])),
              epdu(bytes([0x7E, 0x01]) + bytes.fromhex('a1b2c3d4') + bytes([0x07]) + smc),
              epdu(entries(100))]
    pcap = os.path.join(out, 'nas_5gs_sechdr.pcap')
    capgen.write_pcap(pcap, frames, linktype=capgen.LINKTYPE_WIRESHARK_UPPER_PDU)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
