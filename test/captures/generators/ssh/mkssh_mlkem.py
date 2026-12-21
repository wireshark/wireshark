#!/usr/bin/env python3
# Generates test/captures/ssh-mlkem-hybrid.pcap and
# test/keys/ssh-mlkem-hybrid.keys
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate one SSH session for each ML-KEM hybrid key exchange, with a
SHARED_SECRET keylog line for each.

Each session negotiates aes128-ctr and hmac-sha2-256. After NEWKEYS, the
client and the server each send one encrypted SSH_MSG_IGNORE. The key
exchange blobs and the shared secret are fixed bytes, not a real ML-KEM
exchange: the dissector only hashes them. The exchange hash is
HASH(V_C || V_S || I_C || I_S || K_S || string(C_INIT) || string(S_REPLY)
|| string(K)), and the keys come from RFC 4253, section 7.2, with the
hash of the key exchange method.

Usage: mkssh_mlkem.py <capture output directory> [<keys output directory>]
"""
import hashlib
import hmac
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from tlslib import Flow, write_pcap

# name: (client blob length, server blob length, hash)
KEXES = {
    'mlkem768x25519-sha256': (1184 + 32, 1088 + 32, hashlib.sha256),
    'mlkem768nistp256-sha256': (1184 + 65, 1088 + 65, hashlib.sha256),
    'mlkem1024nistp384-sha384': (1568 + 97, 1568 + 97, hashlib.sha384),
}
V_C = b'SSH-2.0-OpenSSH_10.0'
V_S = b'SSH-2.0-OpenSSH_10.0'


def u32(n):
    return struct.pack('>I', n)


def string(b):
    return u32(len(b)) + b


def name_list(names):
    return string(','.join(names).encode())


def fill(label, n):
    """n fixed bytes, different for each label."""
    out = b''
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label + u32(i)).digest()
        i += 1
    return out[:n]


def kexinit(cookie, kex):
    return (bytes([20]) + cookie + name_list([kex]) + name_list(['ssh-ed25519']) +
            name_list(['aes128-ctr']) * 2 + name_list(['hmac-sha2-256']) * 2 +
            name_list(['none']) * 2 + name_list([]) * 2 + b'\0' + u32(0))


def packet(payload, block=8):
    pad = block - (5 + len(payload)) % block
    if pad < 4:
        pad += block
    return u32(1 + len(payload) + pad) + bytes([pad]) + payload + bytes(pad)


def derive(digest, k, h, letter, need):
    key = digest(string(k) + h + letter + h).digest()
    while len(key) < need:
        key += digest(string(k) + h + key).digest()
    return key[:need]


def encrypted_ignore(digest, k, h, iv_letter, key_letter, mac_letter, text):
    iv = derive(digest, k, h, iv_letter, 16)
    key = derive(digest, k, h, key_letter, 16)
    mac_key = derive(digest, k, h, mac_letter, 32)
    plain = packet(bytes([2]) + string(text), 16)
    # Sequence number 3: KEXINIT, the key exchange message and NEWKEYS came first.
    mac = hmac.new(mac_key, u32(3) + plain, hashlib.sha256).digest()
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(plain) + enc.finalize() + mac


def session(index, kex):
    c_len, s_len, digest = KEXES[kex]
    label = kex.encode()
    c_cookie = fill(label + b'client cookie', 16)
    s_cookie = fill(label + b'server cookie', 16)
    i_c = kexinit(c_cookie, kex)
    i_s = kexinit(s_cookie, kex)
    c_init = fill(label + b'client init', c_len)
    s_reply = fill(label + b'server reply', s_len)
    k_s = string(b'ssh-ed25519') + string(fill(label + b'host key', 32))
    signature = string(b'ssh-ed25519') + string(fill(label + b'signature', 64))
    k = fill(label + b'shared secret', digest().digest_size)
    h = digest(string(V_C) + string(V_S) + string(i_c) + string(i_s) + string(k_s) +
               string(c_init) + string(s_reply) + string(k)).digest()

    flow = Flow(40001 + index, 22)
    flow.c(V_C + b'\r\n')
    flow.s(V_S + b'\r\n')
    flow.c(packet(i_c))
    flow.s(packet(i_s))
    flow.c(packet(bytes([30]) + string(c_init)))
    flow.s(packet(bytes([31]) + string(k_s) + string(s_reply) + string(signature)))
    flow.c(packet(bytes([21])))
    flow.s(packet(bytes([21])))
    flow.c(encrypted_ignore(digest, k, h, b'A', b'C', b'E', b'client ' + label))
    flow.s(encrypted_ignore(digest, k, h, b'B', b'D', b'F', b'server ' + label))
    return flow.frames, f'{c_cookie.hex()} SHARED_SECRET {k.hex()}\n'


def main():
    cap_dir = sys.argv[1]
    key_dir = sys.argv[2] if len(sys.argv) > 2 else cap_dir
    frames = []
    keys = ''
    for index, kex in enumerate(KEXES):
        f, line = session(index, kex)
        frames += f
        keys += line
    write_pcap(os.path.join(cap_dir, 'ssh-mlkem-hybrid.pcap'), frames)
    with open(os.path.join(key_dir, 'ssh-mlkem-hybrid.keys'), 'w') as f:
        f.write(keys)


if __name__ == '__main__':
    main()
