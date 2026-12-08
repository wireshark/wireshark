# Frame builders for the small ZigBee ZCL regression captures.
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic ZigBee frames: 802.15.4 (linktype 230, no FCS) -> ZigBee NWK ->
APS data -> ZCL, reached through the default zbee_nwk heuristic.  The
addresses are made up and nothing is secured."""

import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
import capgen

HA = 0x0104
SE = 0x0109
LINKTYPE_802_15_4 = 230


def wpan_nwk_aps(seq, cluster, zcl, profile=HA):
    """802.15.4 + NWK + APS around a ZCL frame."""
    mac = struct.pack('<HBHHH', 0x8841, seq & 0xff, 0x1234, 0x0000, 0x0001)
    nwk = struct.pack('<HHHBB', 0x0008, 0x0000, 0x0001, 0x1e, seq & 0xff)
    aps = struct.pack('<BBHHBB', 0x00, 0x01, cluster, profile, 0x01, seq & 0xff)
    return mac + nwk + aps + bytes(zcl)


def zcl_cmd(cmd, payload=b'', to_client=False, seq=1, specific=True):
    """ZCL header (no manufacturer code) + command id + payload."""
    fcf = (0x01 if specific else 0x00) | (0x08 if to_client else 0x00)
    return bytes([fcf, seq, cmd]) + bytes(payload)


class Frames:
    """Frames of a pcapng with an 802.15.4 interface and an Ethernet one.
    add() appends one ZCL frame (802.15.4), tcp() one Ethernet frame."""

    def __init__(self):
        self.frames = []        # (interface, bytes)

    def add(self, cluster, zcl, profile=HA):
        self.frames.append((0, wpan_nwk_aps(len(self.frames) + 1, cluster, zcl, profile)))
        return len(self.frames)

    def raw(self, frame):
        """An 802.15.4 frame as it is."""
        self.frames.append((0, frame))
        return len(self.frames)

    def tcp(self, payload, dport, sport=40000, seq=1000):
        """An Ethernet/IPv4/TCP segment (documentation addresses)."""
        seg = capgen.tcp(payload, sport, dport, seq=seq, ack=1, src=capgen.IP4_A, dst=capgen.IP4_B)
        ip = capgen.ipv4(seg, 6, src=capgen.IP4_A, dst=capgen.IP4_B)
        self.frames.append((1, capgen.eth(ip, 0x0800)))
        return len(self.frames)

    def write(self, path):
        w = capgen.Pcapng()
        w.interface(LINKTYPE_802_15_4)
        w.interface(capgen.LINKTYPE_ETHERNET)
        for i, (ifc, fr) in enumerate(self.frames):
            w.packet(ifc, fr, ts=capgen.ts_seconds(i))
        w.write(path)
