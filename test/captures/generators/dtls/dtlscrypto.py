#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Helpers for the DTLS decryption generators (mkdtls_decrypt.py): frames,
DTLS records and handshake messages, the TLS 1.2 PRF and DTLS 1.2 record
protection, DTLS 1.3 HKDF-Expand-Label and unified-header record protection
with record number encryption. Test keys only, synthetic addresses only."""
import hashlib
import hmac
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CLI = '192.0.2.1'
SRV = '192.0.2.2'
CPORT = 40000
SPORT = 5684          # CoAP over DTLS: udp.port registered for DTLS by default

DTLS10, DTLS12, DTLS13 = 0xfeff, 0xfefd, 0xfefc


def frame(payload, srv=False, cport=CPORT, sport=SPORT, cli=CLI, srvip=SRV, ident=1):
    if srv:
        u = capgen.udp(payload, sport, cport, src=srvip, dst=cli)
        ip = capgen.ipv4(u, 17, src=srvip, dst=cli, ident=ident)
        return capgen.eth(ip, 0x0800, dst=capgen.MAC_A, src=capgen.MAC_B)
    u = capgen.udp(payload, cport, sport, src=cli, dst=srvip)
    ip = capgen.ipv4(u, 17, src=cli, dst=srvip, ident=ident)
    return capgen.eth(ip, 0x0800, dst=capgen.MAC_B, src=capgen.MAC_A)


def write(path, frames, keylog=None):
    w = capgen.Pcapng()
    w.interface(capgen.LINKTYPE_ETHERNET)
    if keylog:
        w.secrets(capgen.SECRETS_TLS_KEYLOG, keylog.encode())
    for i, fr in enumerate(frames):
        w.packet(0, fr, ts=(capgen.TS_BASE + i, 0))
    w.write(path)
    print(path, len(frames), 'frames')


def record(ctype, body, epoch=0, seq=0, version=DTLS12, cid=b''):
    return struct.pack('!BHH', ctype, version, epoch) + seq.to_bytes(6, 'big') + cid + \
        struct.pack('!H', len(body)) + body


def hs(mtype, body, mseq=0, foff=0, flen=None, total=None):
    total = len(body) if total is None else total
    frag = body[foff:foff + flen] if flen is not None else body[foff:]
    return struct.pack('!B', mtype) + total.to_bytes(3, 'big') + struct.pack('!H', mseq) + \
        foff.to_bytes(3, 'big') + len(frag).to_bytes(3, 'big') + frag


def ext(t, data):
    return struct.pack('!HH', t, len(data)) + data


def exts(*e):
    b = b''.join(e)
    return struct.pack('!H', len(b)) + b


def v8(b):
    return bytes([len(b)]) + b


def v16(b):
    return struct.pack('!H', len(b)) + b


def client_hello(random32, suites, extensions=b'', version=DTLS12, cookie=b'', sid=b''):
    return struct.pack('!H', version) + random32 + v8(sid) + v8(cookie) + \
        v16(b''.join(struct.pack('!H', s) for s in suites)) + v8(b'\x00') + extensions


def server_hello(random32, suite, extensions=b'', version=DTLS12, sid=b'', comp=0):
    return struct.pack('!H', version) + random32 + v8(sid) + struct.pack('!HB', suite, comp) + extensions


# ------------------------------------------------------------ TLS 1.2 PRF

def p_hash(md, secret, seed, n):
    out, a = b'', seed
    while len(out) < n:
        a = hmac.new(secret, a, md).digest()
        out += hmac.new(secret, a + seed, md).digest()
    return out[:n]


def prf12(secret, label, seed, n, md=hashlib.sha256):
    return p_hash(md, secret, label + seed, n)


def prf10(secret, label, seed, n):
    half = (len(secret) + 1) // 2
    s1, s2 = secret[:half], secret[-half:]
    a = p_hash(hashlib.md5, s1, label + seed, n)
    b = p_hash(hashlib.sha1, s2, label + seed, n)
    return bytes(x ^ y for x, y in zip(a, b))


def key_block12(ms, crand, srand, maclen, keylen, ivlen, prf=prf12):
    kb = prf(ms, b'key expansion', srand + crand, 2 * (maclen + keylen + ivlen))
    o = 0
    out = {}
    for name, ln in (('cmac', maclen), ('smac', maclen), ('ckey', keylen), ('skey', keylen),
                     ('civ', ivlen), ('siv', ivlen)):
        out[name] = kb[o:o + ln]
        o += ln
    return out


def gcm12(key, salt, epoch, seq, ctype, plain, version=DTLS12, explicit=None):
    """DTLS 1.2 AES-GCM record fragment (explicit nonce + ciphertext + tag)."""
    if explicit is None:
        explicit = epoch.to_bytes(2, 'big') + seq.to_bytes(6, 'big')
    nonce = salt + explicit
    aad = epoch.to_bytes(2, 'big') + seq.to_bytes(6, 'big') + struct.pack('!BHH', ctype, version, len(plain))
    return explicit + AESGCM(key).encrypt(nonce, plain, aad)


def gcm12_cid(key, salt, epoch, seq, plain_with_type, cid, version=DTLS12):
    """RFC 9146 tls12_cid AES-GCM record fragment (non-deprecated AAD)."""
    explicit = epoch.to_bytes(2, 'big') + seq.to_bytes(6, 'big')
    nonce = salt + explicit
    aad = b'\xff' * 8 + bytes([25, len(cid), 25]) + struct.pack('!H', version) + \
        epoch.to_bytes(2, 'big') + seq.to_bytes(6, 'big') + cid + struct.pack('!H', len(plain_with_type))
    return explicit + AESGCM(key).encrypt(nonce, plain_with_type, aad)


# ------------------------------------------------------------ (D)TLS 1.3

def hkdf_expand(secret, info, n, md=hashlib.sha256):
    out, t, i = b'', b'', 1
    while len(out) < n:
        t = hmac.new(secret, t + info + bytes([i]), md).digest()
        out += t
        i += 1
    return out[:n]


def expand_label(secret, label, ctx, n, prefix=b'dtls13', md=hashlib.sha256):
    full = prefix + label
    info = struct.pack('!H', n) + v8(full) + v8(ctx)
    return hkdf_expand(secret, info, n, md)


def keys13(secret, keylen=16):
    return (expand_label(secret, b'key', b'', keylen), expand_label(secret, b'iv', b'', 12),
            expand_label(secret, b'sn', b'', keylen))


def dtls13_record(keys, seq, inner_type, content, epoch_bits, s16=True, lbit=True, cid=b'', pad=0):
    """Unified header record, AES-GCM, with record number encryption."""
    key, iv, sn = keys
    flags = 0x20 | (0x10 if cid else 0) | (0x08 if s16 else 0) | (0x04 if lbit else 0) | (epoch_bits & 3)
    plain = content + bytes([inner_type]) + b'\0' * pad
    clen = len(plain) + 16
    seqb = seq.to_bytes(2 if s16 else 1, 'big')
    hdr = bytes([flags]) + cid + seqb + (struct.pack('!H', clen) if lbit else b'')
    nonce = (int.from_bytes(iv, 'big') ^ seq).to_bytes(12, 'big')
    ct = AESGCM(key).encrypt(nonce, plain, hdr)
    enc = Cipher(algorithms.AES(sn), modes.ECB()).encryptor()
    mask = enc.update(ct[:16]) + enc.finalize()
    eseq = bytes(a ^ b for a, b in zip(seqb, mask))
    return bytes([flags]) + cid + eseq + (struct.pack('!H', clen) if lbit else b'') + ct


def hsfrag(mtype, total, mseq, foff, data):
    """One handshake fragment with explicit fragment data."""
    return struct.pack('!B', mtype) + total.to_bytes(3, 'big') + struct.pack('!H', mseq) + \
        foff.to_bytes(3, 'big') + len(data).to_bytes(3, 'big') + data


class Dtls13Session:
    """A DTLS 1.3 session with made-up traffic secrets (keys in the key log):
    plaintext ClientHello/ServerHello, then encrypted unified-header records
    in epoch 2 (handshake) and 3 (application).  Sequence numbers per
    direction and epoch."""

    def __init__(self, cr, cport=CPORT, sport=SPORT, suite=0x1301, cid_c=b'', cid_s=b''):
        self.cr, self.cport, self.sport = cr, cport, sport
        self.sec = {}
        for d in (0, 1):
            for ep in (2, 3):
                self.sec[(d, ep)] = hashlib.sha256(cr + bytes([d, ep]) + b'wireshark-test').digest()
        self.keys = {k: keys13(v) for k, v in self.sec.items()}
        self.seq = {}
        self.mseq = [0, 0]
        self.suite = suite
        self.cid = {0: cid_s, 1: cid_c}     # CID to put in records sent by d (the peer's CID)

    def keylog(self):
        cr = self.cr.hex()
        return ''.join(f'{lab} {cr} {self.sec[k].hex()}\n' for lab, k in (
            ('CLIENT_HANDSHAKE_TRAFFIC_SECRET', (0, 2)), ('SERVER_HANDSHAKE_TRAFFIC_SECRET', (1, 2)),
            ('CLIENT_TRAFFIC_SECRET_0', (0, 3)), ('SERVER_TRAFFIC_SECRET_0', (1, 3))))

    def hello_frames(self, ch_exts=b'', sh_exts=b''):
        ch = client_hello(self.cr, [self.suite], exts(ext(43, bytes([2]) + struct.pack('!H', DTLS13)), ch_exts))
        sh = server_hello(b'\x5e' * 32, self.suite, exts(ext(43, struct.pack('!H', DTLS13)), sh_exts))
        self.mseq = [1, 1]
        return [frame(record(22, hs(1, ch, 0)), cport=self.cport, sport=self.sport),
                frame(record(22, hs(2, sh, 0)), srv=True, cport=self.cport, sport=self.sport)]

    def rec(self, srv, epoch, inner_type, content, pad=0, s16=True, lbit=True, use_cid=False):
        d = 1 if srv else 0
        s = self.seq.get((d, epoch), 0)
        self.seq[(d, epoch)] = s + 1
        cid = self.cid[d] if use_cid else b''
        return dtls13_record(self.keys[(d, epoch)], s, inner_type, content, epoch & 3, s16=s16,
                             lbit=lbit, cid=cid, pad=pad)

    def msg(self, srv, mtype, body):
        d = 1 if srv else 0
        m = hs(mtype, body, self.mseq[d])
        self.mseq[d] += 1
        return m

    def frame(self, payload, srv):
        return frame(payload, srv=srv, cport=self.cport, sport=self.sport)


def cbc_protect(keys, srv, epoch, seq, ctype, plain, version, etm=False, md=hashlib.sha1, iv=None):
    """DTLS 1.0/1.2 AES-128-CBC with HMAC (MAC-then-encrypt, or encrypt-then-MAC)."""
    from cryptography.hazmat.primitives import padding as _p  # noqa: F401
    mk = keys['smac' if srv else 'cmac']
    ek = keys['skey' if srv else 'ckey']
    iv = iv if iv is not None else hashlib.md5(bytes([srv, epoch & 0xff]) + seq.to_bytes(6, 'big')).digest()
    hdr = epoch.to_bytes(2, 'big') + seq.to_bytes(6, 'big') + struct.pack('!BH', ctype, version)

    def enc(data):
        padn = 15 - (len(data) % 16)
        data += bytes([padn]) * (padn + 1)
        e = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor()
        return iv + e.update(data) + e.finalize()
    if etm:
        # encrypt the plaintext, MAC over IV + ciphertext
        padn = 15 - (len(plain) % 16)
        data = plain + bytes([padn]) * (padn + 1)
        e = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor()
        c = iv + e.update(data) + e.finalize()
        return c + hmac.new(mk, hdr + struct.pack('!H', len(c)) + c, md).digest()
    mac = hmac.new(mk, hdr + struct.pack('!H', len(plain)) + plain, md).digest()
    return enc(plain + mac)
