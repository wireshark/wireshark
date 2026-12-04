#!/usr/bin/env python3
# Helpers for the IEEE 802.11 key handling generators
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Helpers for the generators of the 802.11 key handling captures.

Builds raw 802.11 frames (LINKTYPE_IEEE802_11) with synthetic addresses
(02:00:00:00:00:xx) and real crypto with made-up keys: TDLS TPK derivation
and MIC, WPA2-PSK 4-way handshake (PBKDF2, PRF, HMAC MICs), TKIP per-packet
keys, CCMP and AES key wrap.  Needs the cryptography package.
"""
import hashlib
import hmac
import os
import re
import struct
import sys
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
except ImportError:  # older cryptography
    from cryptography.hazmat.primitives.ciphers.algorithms import ARC4

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

LINKTYPE_IEEE802_11 = 105


def mac(n):
    return bytes([0x02, 0, 0, 0, 0, n])


def write_pcap(path, frames):
    capgen.write_pcap(path, frames, linktype=LINKTYPE_IEEE802_11)


def llc(ethertype):
    return bytes.fromhex('aaaa03000000') + struct.pack('>H', ethertype)


def data_frame(a1, a2, a3, payload, tods=True, fromds=False, protected=False, seq=0, retry=False):
    flags = ((0x01 if tods else 0) | (0x02 if fromds else 0) | (0x40 if protected else 0)
             | (0x08 if retry else 0))
    return bytes([0x08, flags]) + b'\0\0' + a1 + a2 + a3 + struct.pack('<H', seq << 4) + payload


def mgmt_frame(subtype, a1, a2, a3, body, seq=0):
    return bytes([subtype << 4, 0]) + b'\0\0' + a1 + a2 + a3 + struct.pack('<H', seq << 4) + body


def ie(eid, body):
    assert len(body) <= 255
    return bytes([eid, len(body)]) + body


def beacon(bssid, ssid, extra=b''):
    body = struct.pack('<QHH', 0, 100, 0x0011) + ie(0, ssid) + ie(1, b'\x82\x84\x8b\x96') + extra
    return mgmt_frame(8, b'\xff' * 6, bssid, bssid, body)


# ---------------------------------------------------------------- RC4 / CRC

def rc4(key, data, drop=0):
    c = Cipher(ARC4(key), mode=None).encryptor()
    if drop:
        c.update(b'\0' * drop)
    return c.update(data)


def crc32_le(data):
    return struct.pack('<I', zlib.crc32(data) & 0xffffffff)


# ---------------------------------------------------------------- TKIP

_SBOX = None


def _sbox():
    global _SBOX
    if _SBOX is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', '..',
                            'epan', 'crypt', 'dot11decrypt_tkip.c')
        with open(path) as f:
            src = f.read()
        body = src[src.index('Sbox[256] = {'):]
        body = body[:body.index('};')]
        _SBOX = [int(x, 16) for x in re.findall(r'0x[0-9A-Fa-f]{4}', body)]
        assert len(_SBOX) == 256
    return _SBOX


def _S(v):
    s = _sbox()
    lo = v & 0xff
    hi = (v >> 8) & 0xff
    return (s[lo] ^ (((s[hi] << 8) | (s[hi] >> 8)) & 0xffff)) & 0xffff


def _mk16(hi, lo):
    return (lo | (hi << 8)) & 0xffff


def _rotr1(v):
    return ((v >> 1) | (v << 15)) & 0xffff


def tkip_seed(tk, ta, tsc48):
    """Per-packet WEP seed (16 bytes) for TKIP, as in dot11decrypt_tkip.c."""
    tsc16 = tsc48 & 0xffff
    tsc = (tsc48 >> 16) & 0xffffffff
    ttak = [tsc & 0xffff, (tsc >> 16) & 0xffff, _mk16(ta[1], ta[0]), _mk16(ta[3], ta[2]),
            _mk16(ta[5], ta[4]), 0]
    for i in range(8):
        j = 2 * (i & 1)
        ttak[0] = (ttak[0] + _S(ttak[4] ^ _mk16(tk[1 + j], tk[0 + j]))) & 0xffff
        ttak[1] = (ttak[1] + _S(ttak[0] ^ _mk16(tk[5 + j], tk[4 + j]))) & 0xffff
        ttak[2] = (ttak[2] + _S(ttak[1] ^ _mk16(tk[9 + j], tk[8 + j]))) & 0xffff
        ttak[3] = (ttak[3] + _S(ttak[2] ^ _mk16(tk[13 + j], tk[12 + j]))) & 0xffff
        ttak[4] = (ttak[4] + _S(ttak[3] ^ _mk16(tk[1 + j], tk[0 + j])) + i) & 0xffff

    def le(o):
        return tk[o] | (tk[o + 1] << 8)
    ttak[5] = (ttak[4] + tsc16) & 0xffff
    ttak[0] = (ttak[0] + _S(ttak[5] ^ le(0))) & 0xffff
    ttak[1] = (ttak[1] + _S(ttak[0] ^ le(2))) & 0xffff
    ttak[2] = (ttak[2] + _S(ttak[1] ^ le(4))) & 0xffff
    ttak[3] = (ttak[3] + _S(ttak[2] ^ le(6))) & 0xffff
    ttak[4] = (ttak[4] + _S(ttak[3] ^ le(8))) & 0xffff
    ttak[5] = (ttak[5] + _S(ttak[4] ^ le(10))) & 0xffff
    ttak[0] = (ttak[0] + _rotr1(ttak[5] ^ le(12))) & 0xffff
    ttak[1] = (ttak[1] + _rotr1(ttak[0] ^ le(14))) & 0xffff
    ttak[2] = (ttak[2] + _rotr1(ttak[1])) & 0xffff
    ttak[3] = (ttak[3] + _rotr1(ttak[2])) & 0xffff
    ttak[4] = (ttak[4] + _rotr1(ttak[3])) & 0xffff
    ttak[5] = (ttak[5] + _rotr1(ttak[4])) & 0xffff
    seed = bytearray(16)
    seed[0] = (tsc16 >> 8) & 0xff
    seed[1] = (((tsc16 >> 8) | 0x20) & 0x7f)
    seed[2] = tsc16 & 0xff
    seed[3] = ((ttak[5] ^ le(0)) >> 1) & 0xff
    for i in range(6):
        seed[4 + 2 * i] = ttak[i] & 0xff
        seed[5 + 2 * i] = (ttak[i] >> 8) & 0xff
    return bytes(seed)


def tkip_protect(hdr, tk, plaintext_with_mic, tsc48=1, keyid=0):
    """hdr: 802.11 header with the Protected bit set. Returns the full frame.
    The caller supplies data plus whatever Michael MIC bytes it wants; only
    the ICV is checked by dot11decrypt."""
    ta = hdr[10:16]
    seed = tkip_seed(tk, ta, tsc48)
    iv = bytes([(tsc48 >> 8) & 0xff, (((tsc48 >> 8) | 0x20) & 0x7f), tsc48 & 0xff,
                0x20 | (keyid << 6)]) + struct.pack('<I', (tsc48 >> 16) & 0xffffffff)
    ct = rc4(seed, plaintext_with_mic + crc32_le(plaintext_with_mic))
    return hdr + iv + ct


# ---------------------------------------------------------------- CCMP

def ccmp_protect(hdr, tk, plaintext, pn=1, keyid=0):
    """CCMP-128 for a non-QoS 3-address data frame header (24 bytes)."""
    assert len(hdr) == 24
    fc0, fc1 = hdr[0], hdr[1]
    a1, a2, a3 = hdr[4:10], hdr[10:16], hdr[16:22]
    aad = bytes([fc0 & 0x8f, (fc1 & 0xc7) | 0x40]) + a1 + a2 + a3 + bytes([hdr[22] & 0x0f, 0])
    nonce = bytes([0]) + a2 + pn.to_bytes(6, 'big')
    ct = AESCCM(tk, tag_length=8).encrypt(nonce, plaintext, aad)
    pnb = pn.to_bytes(6, 'little')
    ccmph = bytes([pnb[0], pnb[1], 0, 0x20 | (keyid << 6)]) + pnb[2:6]
    return hdr + ccmph + ct


# ---------------------------------------------------------------- TDLS

def tdls_tpk(anonce, snonce, init, resp, bssid):
    lo, hi = sorted([anonce, snonce])
    key_input = hashlib.sha256(lo + hi).digest()
    a, b = sorted([init, resp])
    tpk = hmac.new(key_input, b'\x01\x00' + b'TDLS PMK' + a + b + bssid + b'\x00\x01',
                   hashlib.sha256).digest()
    return tpk[:16], tpk[16:]   # KCK, TK


def aes_cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def tdls_setup_body(bssid, init, resp, anonce, snonce, dialog=1, confirm=False):
    """TDLS Setup Response (or Setup Confirm) action body (from the category
    byte on) with a valid FTE MIC as dot11decrypt computes it.  The Setup
    Confirm has no capability field."""
    kck, tk = tdls_tpk(anonce, snonce, init, resp, bssid)
    rsne = ie(48, struct.pack('<H', 1) + bytes.fromhex('000fac04') + struct.pack('<H', 1)
              + bytes.fromhex('000fac04') + struct.pack('<H', 1) + bytes.fromhex('000fac07')
              + struct.pack('<H', 0x0200))
    timeout = ie(56, bytes([2]) + struct.pack('<I', 3600))
    link = ie(101, bssid + init + resp)
    fte_wo = struct.pack('<H', 0) + b'\0' * 16 + anonce + snonce
    fte = ie(55, fte_wo)
    seq = bytes([3 if confirm else 2])  # action + 1
    mic = aes_cmac(kck, init + resp + seq + link + rsne + timeout + fte[0:4] + b'\0' * 16 + fte[20:])
    fte = fte[:4] + mic + fte[20:]
    if confirm:
        body = bytes([12, 2]) + struct.pack('<H', 0) + bytes([dialog])
    else:
        body = bytes([12, 1]) + struct.pack('<H', 0) + bytes([dialog]) + struct.pack('<H', 0x0001)
    body += rsne + timeout + fte + link
    return body, tk


def tdls_frame(ap, init, resp, anonce, snonce, dialog=1, confirm=False):
    body, tk = tdls_setup_body(ap, init, resp, anonce, snonce, dialog, confirm)
    payload = llc(0x890d) + bytes([2]) + body
    return data_frame(ap, resp, init, payload, tods=True), tk


# ---------------------------------------------------------------- EAPOL / WPA2

def eapol_key(key_info, key_len=16, replay=1, nonce=b'\0' * 32, iv=b'\0' * 16,
              rsc=b'\0' * 8, kid=b'\0' * 8, mic=b'\0' * 16, key_data=b'',
              key_data_len=None, extra=b'', desc=2):
    if key_data_len is None:
        key_data_len = len(key_data)
    body = (bytes([desc]) + struct.pack('>HHQ', key_info, key_len, replay) + nonce + iv
            + rsc + kid + mic + struct.pack('>H', key_data_len) + key_data + extra)
    return bytes([2, 3]) + struct.pack('>H', len(body)) + body


def eapol_frame(bssid, sta, eapol, to_ap=True):
    payload = llc(0x888e) + eapol
    if to_ap:
        return data_frame(bssid, sta, bssid, payload, tods=True)
    return data_frame(sta, bssid, bssid, payload, tods=False, fromds=True)


def psk_from_passphrase(passphrase, ssid):
    return hashlib.pbkdf2_hmac('sha1', passphrase, ssid, 4096, 32)


def prf(key, label, data, nbytes):
    out = b''
    i = 0
    while len(out) < nbytes:
        out += hmac.new(key, label + b'\0' + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:nbytes]


def ptk_wpa2(pmk, aa, spa, anonce, snonce, nbytes=48):
    a, b = sorted([aa, spa])
    n1, n2 = sorted([anonce, snonce])
    return prf(pmk, b'Pairwise key expansion', a + b + n1 + n2, nbytes)


def eapol_with_mic(eapol, kck, ver):
    """Fill in the MIC of an EAPOL-Key frame (16-byte MIC at offset 81)."""
    if ver == 1:
        m = hmac.new(kck, eapol, hashlib.md5).digest()
    else:
        m = hmac.new(kck, eapol, hashlib.sha1).digest()[:16]
    return eapol[:81] + m + eapol[97:]


def kde(dtype, data):
    return ie(0xdd, bytes.fromhex('000fac') + bytes([dtype]) + data)


def wrap(kek, data):
    if len(data) % 8:
        data += b'\xdd' + b'\0' * (7 - len(data) % 8)
    if len(data) < 16:
        data += b'\0' * (16 - len(data))
    return aes_key_wrap(kek, data)


# ---------------------------------------------------------------- WPA2-PSK handshake

PASSPHRASE = b'wireshark-test'
SSID = b'testnet'


def rsne_psk(akm=2, pairwise=4, group=4, caps=0):
    return ie(48, struct.pack('<H', 1) + bytes.fromhex('000fac') + bytes([group])
              + struct.pack('<H', 1) + bytes.fromhex('000fac') + bytes([pairwise])
              + struct.pack('<H', 1) + bytes.fromhex('000fac') + bytes([akm])
              + struct.pack('<H', caps))


def wpa2_handshake(ap, sta, anonce=bytes(range(32)), snonce=bytes(range(100, 132)),
                   passphrase=PASSPHRASE, ssid=SSID, m2_key_data=None, replay=1):
    """Return (frames [beacon, M1, M2], ptk) for a WPA2-PSK CCMP handshake
    (key descriptor version 2, HMAC-SHA1 MIC)."""
    pmk = psk_from_passphrase(passphrase, ssid)
    ptk = ptk_wpa2(pmk, ap, sta, anonce, snonce)
    if m2_key_data is None:
        m2_key_data = rsne_psk()
    frames = [beacon(ap, ssid, rsne_psk())]
    m1 = eapol_key(0x008a, key_len=16, replay=replay, nonce=anonce)
    frames.append(eapol_frame(ap, sta, m1, to_ap=False))
    m2 = eapol_key(0x010a, key_len=0, replay=replay, nonce=snonce, key_data=m2_key_data)
    m2 = eapol_with_mic(m2, ptk[:16], 2)
    frames.append(eapol_frame(ap, sta, m2))
    return frames, ptk
