#!/usr/bin/env python3
# Generates test/captures/dot11decrypt_keys.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Dot11Decrypt: key handling with forged and repeated key material.

Usage: mkdot11decrypt_keys.py <outdir>

Writes dot11decrypt-keys.pcap (LINKTYPE_IEEE802_11) with seven groups of
frames.  The groups use their own station addresses (02:00:00:00:00:xx)
so that they do not influence each other.  Run it with the wildcard-SSID
passphrase "wireshark-test" in the 802.11 key table.

 1. A TDLS Setup Response with a valid MIC creates a security association
    (SA) that anybody can derive.  An EAPOL-Key message 1 with key
    descriptor version 1 for the same pair, then a TKIP frame with only
    five bytes of data and MIC (an assertion or a 4 GB memcpy before the
    fix).  Control: the same message 1 on a second pair, then a CCMP frame
    with the TDLS key, which must still decrypt.
 2. RC4 (descriptor version 1) group key message 1 whose Key Length is far
    larger than its Key Data Length; control with equal lengths.
 3. Fast BSS Transition reassociation requests with a one byte and a six
    byte R1KH-ID.
 4. Twenty TDLS Setup Responses with different SNonces for one pair, then
    CCMP data frames for the newest, the eighth newest, the ninth newest
    and the oldest TDLS key.
 5. A WPA2-PSK handshake, group key message 1 with GTK A, one with GTK B
    and twenty repeats of B, then group addressed frames under A and B.
 6. Two networks with different SSIDs, one passphrase without SSID:
    handshake and data of the first, of the second, of the first again
    after a new handshake.
 7. A TDLS Setup Confirm (it has no capability field) and a CCMP frame
    with the key derived from it.

Addresses and keys are made up.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
import dot11lib as d

MCAST = bytes.fromhex('01005e000001')
ANONCE = bytes(range(32))
SNONCE = bytes(range(32, 64))
PLAIN = d.llc(0x88b5) + b'decrypted-ok-'


def ccmp_to_sta(bssid, sta, tk, pn, text=b'x'):
    hdr = d.data_frame(bssid, sta, d.mac(0x0c), b'', tods=True, protected=True)
    return d.ccmp_protect(hdr, tk, d.llc(0x88b5) + b'decrypted-ok-' + text, pn=pn)


def group_1():
    """Groups 1 and 2: forged TDLS SA, EAPOL-Key message 1 and 2."""
    frames = []
    # (1) TKIP frame that is too short
    ap, init, resp, other = d.mac(1), d.mac(0x0a), d.mac(0x0b), d.mac(0x0c)
    bssid, sta = max(init, resp), min(init, resp)
    tdls, tk = d.tdls_frame(ap, init, resp, ANONCE, SNONCE)
    frames.append(tdls)
    frames.append(d.eapol_frame(bssid, sta, d.eapol_key(0x0089, key_len=32, nonce=bytes([0x55]) * 32)))
    hdr = d.data_frame(bssid, sta, other, b'', tods=True, protected=True)
    frames.append(d.tkip_protect(hdr, tk, bytes([0xaa]) * 5, tsc48=1))
    # control: the same message 1 on a second pair, CCMP with the TDLS key
    init, resp = d.mac(0x1a), d.mac(0x1b)
    bssid, sta = max(init, resp), min(init, resp)
    tdls, tk = d.tdls_frame(ap, init, resp, ANONCE, SNONCE)
    frames.append(tdls)
    frames.append(d.eapol_frame(bssid, sta, d.eapol_key(0x0089, key_len=32, nonce=bytes([0x55]) * 32)))
    frames.append(ccmp_to_sta(bssid, sta, tk, 1))
    # (2) RC4 key data shorter than Key Length
    init, resp = d.mac(0x2a), d.mac(0x2b)
    bssid, sta = max(init, resp), min(init, resp)
    tdls, tk = d.tdls_frame(ap, init, resp, ANONCE, SNONCE)
    frames.append(tdls)
    iv = bytes(range(0xa0, 0xb0))
    key_len = 300
    extra = b'\x41' * (key_len - 1 + 8)
    frames.append(d.eapol_frame(bssid, sta, d.eapol_key(0x0381, key_len=key_len, iv=iv,
                                                        key_data=b'\x42', extra=extra)))
    # control: Key Length equals Key Data Length (a 32 byte TKIP group key)
    gtk = bytes(range(0xd0, 0xf0))
    enc = d.rc4(iv + b'\0' * 16, gtk, drop=256)
    frames.append(d.eapol_frame(bssid, sta, d.eapol_key(0x0381, key_len=32, iv=iv, key_data=enc)))
    return frames


def group_3():
    """(3) FT reassociation requests with a short R1KH-ID."""
    ap, sta = d.mac(0x31), d.mac(0x32)
    rsne = d.ie(48, struct.pack('<H', 1) + bytes.fromhex('000fac04') + struct.pack('<H', 1)
                + bytes.fromhex('000fac04') + struct.pack('<H', 1) + bytes.fromhex('000fac04')
                + struct.pack('<H', 0))
    mde = d.ie(54, b'\x12\x34\x01')
    frames = []
    for r1len in (1, 6):
        sub = bytes([1, r1len]) + b'\x77' * r1len + bytes([3, 4]) + b'r0kh'
        fte = d.ie(55, struct.pack('<H', 0) + b'\0' * 16 + bytes(range(32)) + bytes(range(32, 64)) + sub)
        body = struct.pack('<HH', 0x0011, 10) + ap + d.ie(0, b'testnet') + rsne + mde + fte
        frames.append(d.mgmt_frame(2, ap, sta, ap, body))
    return frames


def group_4():
    """(4) Twenty TDLS SAs for one pair."""
    ap, init, resp = d.mac(1), d.mac(0x4a), d.mac(0x4b)
    bssid, sta = max(init, resp), min(init, resp)
    frames, tks = [], []
    for i in range(20):
        fr, tk = d.tdls_frame(ap, init, resp, ANONCE, struct.pack('>I', i + 1) * 8, dialog=i)
        frames.append(fr)
        tks.append(tk)
    for n, i in enumerate((19, 12, 11, 0)):
        frames.append(ccmp_to_sta(bssid, sta, tks[i], n + 1))
    return frames


def group_5():
    """(5) Repeated group keys."""
    ap, sta = d.mac(0x51), d.mac(0x52)
    frames, ptk = d.wpa2_handshake(ap, sta)
    kek = ptk[16:32]
    gtk_a = bytes(range(0xc0, 0xd0))
    gtk_b = bytes(range(0xe0, 0xf0))
    seq = [gtk_a, gtk_b] + [gtk_b] * 20
    for i, gtk in enumerate(seq):
        kd = d.wrap(kek, d.kde(1, bytes([1, 0]) + gtk))
        g1 = d.eapol_key(0x1382, key_len=16, replay=2 + i, key_data=kd)
        frames.append(d.eapol_frame(ap, sta, g1, to_ap=False))
    hdr = d.data_frame(MCAST, ap, d.mac(0x53), b'', tods=False, fromds=True, protected=True)
    for n, gtk in enumerate((gtk_a, gtk_b)):
        frames.append(d.ccmp_protect(hdr, gtk, PLAIN + b'group', pn=n + 1, keyid=1))
    return frames


def group_6():
    """(6) One passphrase without SSID, two networks."""
    frames = []
    nets = [(d.mac(0x61), d.mac(0x62), b'wlan-one'), (d.mac(0x63), d.mac(0x64), b'wlan-two')]
    for n, (ap, sta, ssid) in enumerate(nets + nets[:1]):
        anonce = bytes([n + 1]) * 32
        snonce = bytes([n + 0x41]) * 32
        hs, ptk = d.wpa2_handshake(ap, sta, anonce=anonce, snonce=snonce, ssid=ssid)
        frames.extend(hs)
        hdr = d.data_frame(ap, sta, d.mac(0x65), b'', tods=True, protected=True)
        frames.append(d.ccmp_protect(hdr, ptk[32:48], PLAIN + ssid, pn=n + 1))
    return frames


def group_7():
    """(7) TDLS Setup Confirm."""
    ap, init, resp = d.mac(1), d.mac(0x7a), d.mac(0x7b)
    bssid, sta = max(init, resp), min(init, resp)
    fr, tk = d.tdls_frame(ap, init, resp, ANONCE, SNONCE, confirm=True)
    return [fr, ccmp_to_sta(bssid, sta, tk, 1)]


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = group_1() + group_3() + group_4() + group_5() + group_6() + group_7()
    d.write_pcap(os.path.join(outdir, 'dot11decrypt-keys.pcap'), frames)


if __name__ == '__main__':
    main()
