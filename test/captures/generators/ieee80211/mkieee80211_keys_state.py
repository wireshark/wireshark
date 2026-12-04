#!/usr/bin/env python3
# Generates test/captures/ieee80211_keys_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""IEEE 802.11: key handling glue and per-frame state.

Usage: mkieee80211_keys_state.py <outdir>

Writes ieee80211-keys-state.pcap (LINKTYPE_IEEE802_11) with five groups of
frames, each with its own addresses (02:00:00:00:00:xx).  Run it with the
wildcard-SSID passphrase "wireshark-test" in the 802.11 key table.

 1. A WPA2-PSK network with a 32 byte SSID and a CCMP frame; the key has no
    SSID of its own, so it only works if the 32 byte SSID reaches the
    decryption code.
 2. Two A-MSDUs with three EAPOL-Key group message 1 subframes each (three
    different GTKs after a handshake); in the second one the key data of the
    middle subframe cannot be decrypted.
 3. An association response (6 octets of fixed fields) from a station, an
    S1G beacon from the same address (its association responses have 4
    octets), and the association response again.
 4. Radio Measurement Report action frames with a Beacon Report whose
    Reported Frame Body subelement is 3 bytes long (the fixed fields are
    12), and a control with 12 bytes.
 5. Two BSSIDs with eight sources each whose address bytes add up to the
    same value; every source sends sequence number 7, again as a
    retransmission, and then sequence number 8.

Addresses and keys are made up.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
import dot11lib as d

PLAIN = d.llc(0x88b5) + b'decrypted-ok-'
SSID32 = b'wireshark-test-network-name-0123'


def group_1():
    ap, sta = d.mac(0x11), d.mac(0x12)
    frames, ptk = d.wpa2_handshake(ap, sta, ssid=SSID32)
    hdr = d.data_frame(ap, sta, d.mac(0x13), b'', tods=True, protected=True, seq=1)
    frames.append(d.ccmp_protect(hdr, ptk[32:48], PLAIN + b'ssid32', pn=1))
    return frames


def amsdu_frames(ap, sta, bad):
    frames, ptk = d.wpa2_handshake(ap, sta)
    kck, kek = ptk[:16], ptk[16:32]
    subs = b''
    for i in range(3):
        gtk = bytes(range(0xc0 + 16 * i, 0xd0 + 16 * i))
        kd = d.wrap(kek, d.kde(1, bytes([1, 0]) + gtk))
        if bad and i == 1:
            kd = bytes(range(len(kd)))
        g1 = d.eapol_with_mic(d.eapol_key(0x1382, key_len=16, replay=2 + i, key_data=kd), kck, 2)
        payload = d.llc(0x888e) + g1
        sub = sta + ap + struct.pack('>H', len(payload)) + payload
        subs += sub + b'\0' * ((-len(sub)) % 4)
    # QoS data from the AP to the station (FromDS), A-MSDU present
    hdr = (bytes([0x88, 0x02]) + b'\0\0' + sta + ap + ap + struct.pack('<H', 5 << 4)
           + bytes([0x80, 0x00]))
    frames.append(hdr + subs)
    return frames


def group_2():
    return (amsdu_frames(d.mac(0x21), d.mac(0x22), False)
            + amsdu_frames(d.mac(0x23), d.mac(0x24), True))


def group_3():
    a = d.mac(0x31)

    def assoc_resp():
        hdr = (struct.pack('<BBH', 0x10, 0, 0) + d.mac(0x32) + a + d.mac(0x32)
               + struct.pack('<H', 0x10))
        return hdr + struct.pack('<HHH', 0x0431, 0, 0xc001) + bytes([0, 3]) + b's1g'

    s1g_beacon = (struct.pack('<BBH', 0x1c, 0, 0) + a + struct.pack('<IB', 0x1000, 0)
                  + bytes([0, 3]) + b's1g')
    return [assoc_resp(), s1g_beacon, assoc_resp()]


def group_4():
    frames = []
    ap, sta = d.mac(0x41), d.mac(0x42)
    for body_len in (3, 12):
        rep = bytes([1, 0, 5, 0x51, 0x06]) + b'\0' * 8 + struct.pack('<H', 100) \
            + bytes([0, 40, 0]) + ap + bytes([0]) + struct.pack('<I', 0)
        rep += bytes([1, body_len]) + bytes(range(body_len))
        elem = d.ie(39, rep)
        body = bytes([5, 1, 1]) + elem
        frames.append(d.mgmt_frame(13, sta, ap, ap, body))
    return frames


def group_5():
    frames = []
    for ap in (d.mac(0x51), d.mac(0x52)):
        srcs = [bytes([0x02, 0, 0, a, 100 - a, 50]) for a in range(10, 18)]
        for seq, retry in ((7, False), (7, True), (8, False)):
            for src in srcs:
                frames.append(d.data_frame(ap, src, d.mac(0x53), d.llc(0x88b5) + b'retx',
                                           tods=True, seq=seq, retry=retry))
    return frames


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = group_1() + group_2() + group_3() + group_4() + group_5()
    d.write_pcap(os.path.join(outdir, 'ieee80211-keys-state.pcap'), frames)


if __name__ == '__main__':
    main()
