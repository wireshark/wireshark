#!/usr/bin/env python3
# Generates test/captures/ssh_robustness.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for SSH robustness (packet-ssh.c).

Usage: mkssh_robust.py <output directory>

Writes ssh-robustness.pcapng with one connection per case (client ports
40001-40005, server port 22). The Decryption Secrets Block at the start
holds placeholder bytes, not real key material; no packet is encrypted
(connections 1 and 5 negotiate cipher and MAC "none", the others only show
the key exchange and opaque filler).

  40001  CHANNEL_DATA for a channel that is only created by a later
         "subsystem sftp" request, then an SFTP message split over two
         CHANNEL_DATA packets
  40002  a second KEXDH_REPLY that picks a longer cipher for the
         server-to-client direction when keys exist for the first one
         only (SHARED_SECRET for the first server cookie)
  40003  six KEXDH_REPLY messages in one segment with a PRIVATE_KEY entry
         for the session cookie
  40004  aes128-ctr/hmac-sha2-256 with a SHARED_SECRET entry among 300
         entries whose cookies differ only in their last four bytes
  40005  300 SSH_MSG_IGNORE records in one segment, twice

Addresses are from 192.0.2.0/24.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import LINKTYPE_ETHERNET, Pcapng, TcpFlow

SSH_KEYLOG = 0x5353484b          # 'SSHK'


def sstr(b):
    if isinstance(b, str):
        b = b.encode()
    return struct.pack('!I', len(b)) + b


def pkt(payload, pad=4):
    # RFC 4253 binary packet; total length a multiple of 8, at least 4 padding bytes
    while (4 + 1 + len(payload) + pad) % 8:
        pad += 1
    return struct.pack('!IB', 1 + len(payload) + pad, pad) + payload + b'\0' * pad


def kexinit(kex='diffie-hellman-group14-sha1', enc='none', mac='none', cookie=b'\x11' * 16,
            enc_s2c=None):
    p = bytes([20]) + cookie
    enc_s2c = enc if enc_s2c is None else enc_s2c
    for nl in (kex, 'ssh-ed25519', enc, enc_s2c, mac, mac, 'none', 'none', '', ''):
        p += sstr(nl)
    return pkt(p + b'\0' + b'\0' * 4)


def kexdh_init(e=b'\x01' * 32):
    return pkt(bytes([30]) + sstr(e))


def kexdh_reply():
    hostkey = sstr('ssh-ed25519') + sstr(b'\x02' * 32)
    sig = sstr('ssh-ed25519') + sstr(b'\x03' * 64)
    return pkt(bytes([31]) + sstr(hostkey) + sstr(b'\x04' * 32) + sstr(sig))


def newkeys():
    return pkt(bytes([21]))


def channel_data(recipient, data):
    return pkt(bytes([94]) + struct.pack('!I', recipient) + sstr(data))


def channel_request(recipient, name, extra=b''):
    return pkt(bytes([98]) + struct.pack('!I', recipient) + sstr(name) + b'\0' + extra)


class Conn:
    """Client port cport to server port 22; send(0, ...) is client to server."""

    def __init__(self, cport):
        self.flow = TcpFlow(cport, 22)
        self.frames = self.flow.handshake()

    def send(self, d, payload):
        self.frames.append(self.flow.send(payload) if d == 0 else self.flow.recv(payload))

    def banners(self):
        self.send(0, b'SSH-2.0-client\r\n')
        self.send(1, b'SSH-2.0-server\r\n')


def none_handshake(c):
    c.banners()
    c.send(0, kexinit())
    c.send(1, kexinit())
    c.send(0, kexdh_init())
    c.send(1, kexdh_reply())
    c.send(0, newkeys())
    c.send(1, newkeys())


def cookie_n(n):
    return b'\0' * 12 + struct.pack('>I', n)


conns = []
secrets = b''

# 40001: CHANNEL_DATA before the channel exists, then a split SFTP message
c = Conn(40001)
none_handshake(c)
c.send(0, channel_data(0, struct.pack('!IB', 5, 1) + b'\0\0\0\3'))
c.send(0, channel_request(0, 'subsystem', sstr('sftp')))
c.send(0, channel_data(0, struct.pack('!IB', 9, 1) + b'\0\0'))
c.send(0, channel_data(0, b'\0\3' + b'\0' * 4))
conns.append(c)

# 40002: keys for aes128-ctr only, then a reply that chooses aes256-ctr
kex = 'diffie-hellman-group14-sha256'
secrets += b'22' * 16 + b' SHARED_SECRET ' + b'05' * 32 + b'\n'
c = Conn(40002)
c.banners()
c.send(0, kexinit(kex, enc='aes128-ctr', enc_s2c='aes256-ctr', cookie=b'\x11' * 16))
c.send(1, kexinit(kex, enc='aes128-ctr', enc_s2c='zzz', cookie=b'\x22' * 16))
c.send(0, kexdh_init())
c.send(1, kexdh_reply())
c.send(1, kexinit(kex, enc='aes128-ctr', enc_s2c='aes256-ctr', cookie=b'\x33' * 16))
c.send(1, kexdh_reply())
c.send(1, newkeys())
conns.append(c)

# 40003: several KEXDH_REPLY messages with a private key for the cookie
kex = 'diffie-hellman-group18-sha512'
secrets += b'44' * 16 + b' PRIVATE_KEY ' + b'7f' + b'a5' * 1024 + b'\n'
c = Conn(40003)
c.banners()
c.send(0, kexinit(kex, cookie=b'\x33' * 16))
c.send(1, kexinit(kex, cookie=b'\x44' * 16))
c.send(0, kexdh_init(b'\x5a' * 1024))
c.send(1, kexdh_reply() * 6)
conns.append(c)

# 40004: a secret among colliding cookies (they differ in the last 4 bytes only)
kex = 'diffie-hellman-group14-sha256'
for i in range(300):
    if i == 150:
        secrets += cookie_n(i).hex().encode() + b' SHARED_SECRET ' + b'06' * 32 + b'\n'
    else:
        secrets += cookie_n(i).hex().encode() + b' 00\n'
c = Conn(40004)
c.banners()
c.send(0, kexinit(kex, enc='aes128-ctr', mac='hmac-sha2-256', cookie=b'\x55' * 16))
c.send(1, kexinit(kex, enc='aes128-ctr', mac='hmac-sha2-256', cookie=cookie_n(150)))
c.send(0, kexdh_init())
c.send(1, kexdh_reply())
c.send(0, newkeys())
c.send(1, newkeys())
c.send(0, bytes(range(48)) + bytes(32))
conns.append(c)

# 40005: many records in one segment (4 bytes of length 4: padding, SSH_MSG_IGNORE, 2 padding)
c = Conn(40005)
c.banners()
for _ in range(2):
    c.send(0, bytes.fromhex('0000000402020000') * 300)
conns.append(c)

w = Pcapng()
w.interface(LINKTYPE_ETHERNET)
w.secrets(SSH_KEYLOG, secrets)
i = 0
for c in conns:
    for fr in c.frames:
        w.packet(0, fr, ts=(1700000000 + i, 0))
        i += 1
outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
w.write(os.path.join(outdir, 'ssh-robustness.pcapng'))
