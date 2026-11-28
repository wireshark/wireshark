#!/usr/bin/env python3
# BGP UPDATE messages with long NLRI lists, and EVPN with an encapsulation community
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""BGP UPDATE messages (Exported PDUs for "bgp.pdu") for packet-bgp.c:

  1  MP_REACH_NLRI for VPLS (AFI 25, SAFI 65) with 300 NLRIs of 17 octets,
     each with a label block base of one label with the bottom of stack
     bit, and one NLRI of 14 octets that cannot hold a label
  2  the same with 300 NLRIs whose label does not have the bottom of stack
     bit. Decoding the label block used to run over all the NLRIs after it.
  3  MP_REACH_NLRI for IPv4 unicast with 300 prefixes with path
     identifiers (add-path)
  4  MP_REACH_NLRI for IPv4 unicast with 300 prefixes without path
     identifiers
  5  MP_REACH_NLRI for IPv4 labeled unicast (SAFI 4) with 300 prefixes with
     path identifiers
  6  MP_REACH_NLRI for EVPN (an Ethernet auto-discovery route) followed by
     an Encapsulation extended community for VXLAN in the same UPDATE: the
     route's last octets are shown as an MPLS label or as a VNI by the
     community, which a second pass used to change.

The add-path heuristic used to walk all the remaining NLRIs for every NLRI
of an attribute, which is quadratic in the length of the attribute.

Usage: mkbgp_nlri_lists.py [<output directory>]

Writes bgp-nlri-lists.pcap (LINKTYPE_WIRESHARK_UPPER_PDU). Every packet is
built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import write_pcap  # noqa: E402

LT_EXP_PDU = 252
NEXT_HOP = bytes([192, 0, 2, 1])


def tag(t, v):
    return struct.pack('>HH', t, len(v)) + v


def to_bgp(message):
    return tag(12, b'bgp.pdu') + tag(0, b'') + message


def attribute(flags, code, value):
    if len(value) > 255 or flags & 0x10:
        return struct.pack('>BBH', flags | 0x10, code, len(value)) + value
    return struct.pack('>BBB', flags, code, len(value)) + value


def mp_reach(afi, safi, nlri):
    return attribute(0x90, 14, struct.pack('>HBB', afi, safi, len(NEXT_HOP)) + NEXT_HOP +
                     b'\0' + nlri)


def update(attributes):
    body = struct.pack('>H', 0) + struct.pack('>H', len(attributes)) + attributes
    return b'\xff' * 16 + struct.pack('>HB', 19 + len(body), 2) + body


ORIGIN = attribute(0x40, 1, b'\x00')


def vpls_nlri(base, last_plen=None):
    """300 VPLS NLRIs: route distinguisher, VE ID, label block offset, label
    block size and a label block base of one label; optionally followed by
    an NLRI of last_plen octets."""
    nlri = b''
    for n in range(300):
        nlri += struct.pack('>H', 17) + struct.pack('>HHI', 0, 65000, n + 1) + \
            struct.pack('>HHH', n + 1, 0, 8) + base
    if last_plen is not None:
        nlri += struct.pack('>H', last_plen) + bytes(last_plen)
    return nlri


def frames():
    f = []
    # label 100 with the bottom of stack bit, and an NLRI of 14 octets
    f.append(to_bgp(update(ORIGIN + mp_reach(25, 65, vpls_nlri(bytes([0x00, 0x06, 0x41]), 14)))))
    # a label without the bottom of stack bit: the stack ends at the NLRI
    f.append(to_bgp(update(ORIGIN + mp_reach(25, 65, vpls_nlri(bytes([0x00, 0x06, 0x40]))))))
    # prefixes with a path identifier: 10.<n>.0.0/16, 4 octets of path ID first
    addpath = b''.join(struct.pack('>IB', 1000 + n, 16) + bytes([10, n % 256])
                       for n in range(300))
    f.append(to_bgp(update(ORIGIN + mp_reach(1, 1, addpath))))
    plain = b''.join(bytes([24, 10, n // 256, n % 256]) for n in range(300))
    f.append(to_bgp(update(ORIGIN + mp_reach(1, 1, plain))))
    # labeled unicast with path identifiers: label 100 (bottom of stack), /24 prefix
    labeled = b''.join(struct.pack('>IB', 2000 + n, 24 + 24) + bytes([0x00, 0x06, 0x41]) +
                       bytes([10, n // 256, n % 256]) for n in range(300))
    f.append(to_bgp(update(ORIGIN + mp_reach(1, 4, labeled))))
    # EVPN Ethernet auto-discovery (type 1): RD, ESI, Ethernet tag, MPLS label
    evpn = b'\x01\x19' + bytes(8) + bytes(10) + struct.pack('>I', 7) + b'\x00\x06\x41'
    encap = attribute(0xc0, 16, bytes([0x03, 0x0c, 0, 0, 0, 0, 0, 8]))
    f.append(to_bgp(update(ORIGIN + mp_reach(25, 70, evpn) + encap)))
    return f


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    write_pcap(os.path.join(out, 'bgp-nlri-lists.pcap'), frames(), linktype=LT_EXP_PDU)


if __name__ == '__main__':
    main()
