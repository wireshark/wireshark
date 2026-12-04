#!/usr/bin/env python3
# Generates test/captures/kerberos_keys.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the key handling of packet-kerberos.c: keys that
are learnt from cleartext, long-term keys that are loaded after them and
encrypted PA-FX-FAST nesting.

Every packet is built here with struct; nothing comes from a real network.
Addresses are from 192.0.2.0/24. The encryption calls the system MIT
libkrb5 through ctypes (krb5_c_encrypt). Every key is a fixed test pattern;
the long-term key is in the Kerberos Decryption Secrets Block of the
capture, which also turns decryption on. The ciphertext differs from run
to run (random confounder).

  frame 1   bare EncKrbCredPart with 20 cleartext keys (all are learnt)
  frame 2   bare EncAPRepPart with the subkey S in the clear (learnt and
            kept for the AP-REP subkey path)
            -- the Decryption Secrets Block follows here --
  frame 3   KRB-PRIV encrypted with S (usage 13)
  frame 4   the same EncAPRepPart again
  frame 5   AS-REQ with a PA-ENC-TIMESTAMP encrypted with the long-term
            key of the block (loaded after the keys of frames 1 and 2)
  frame 6   KRB-ERROR whose e-data nests 3 encrypted PA-FX-FAST replies
  frame 7   KRB-ERROR whose e-data nests 20 of them (the limit is 16)

Usage: mkkerberos_keys.py <output directory>
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen
from mkkerberos_regress import (
    KEY,
    KEYLOG,
    app,
    bint,
    ctx,
    encrypt,
    gstr,
    octet,
    principal,
    seq,
    tlv,
    udp,
)

SECRETS_KRB5KEYLOG = 0x4b524235
SUBKEY = bytes([0x5a]) * 32
LEVELS = 20
SHORT = 3


def enc_key(value):
    return seq(ctx(0, bint(18)) + ctx(1, octet(value)))


def enc_krb_cred_part(keys):
    """Bare [APPLICATION 29] EncKrbCredPart, one KrbCredInfo (only the
    key) per key."""
    infos = b''.join(seq(ctx(0, enc_key(k))) for k in keys)
    return app(29, seq(ctx(0, seq(infos))))


def enc_data(etype, cipher):
    return seq(ctx(0, bint(etype)) + ctx(2, octet(cipher)))


def fast_error(levels):
    """KRB-ERROR whose e-data holds a PA-FX-FAST reply nested 'levels'
    deep: every level is a KrbFastResponse encrypted with usage 52."""
    resp = seq(ctx(0, seq(b'')) + ctx(3, bint(0)))      # innermost KrbFastResponse
    pa = None
    for _ in range(levels):
        cipher = encrypt(18, KEY, resp, 52)
        fast_reply = ctx(0, seq(ctx(0, enc_data(18, cipher))))
        pa = seq(ctx(1, bint(136)) + ctx(2, octet(fast_reply)))
        resp = seq(ctx(0, seq(pa)) + ctx(3, bint(0)))
    return app(30, seq(ctx(0, bint(5)) + ctx(1, bint(30)) + ctx(4, tlv(0x18, b'20261101000000Z')) +
                       ctx(5, bint(0)) + ctx(6, bint(60)) + ctx(9, gstr('TEST.EXAMPLE')) +
                       ctx(10, principal(2, ['krbtgt', 'TEST.EXAMPLE'])) + ctx(12, octet(seq(pa)))))


def main(outdir):
    keys = [bytes([i + 1]) * 32 for i in range(20)]
    ap_rep_part = app(27, seq(ctx(0, tlv(0x18, b'20261101000000Z')) + ctx(1, bint(0)) +
                              ctx(2, enc_key(SUBKEY))))
    priv_part = app(28, seq(ctx(0, octet(b'private data'))))
    krb_priv = app(21, seq(ctx(0, bint(5)) + ctx(1, bint(21)) +
                           ctx(3, enc_data(18, encrypt(18, SUBKEY, priv_part, 13)))))
    ts = seq(ctx(0, tlv(0x18, b'20261101000000Z')) + ctx(1, bint(0)))
    pa = seq(ctx(1, bint(2)) + ctx(2, octet(enc_data(18, encrypt(18, KEY, ts, 1)))))
    as_req = app(10, seq(ctx(1, bint(5)) + ctx(2, bint(10)) + ctx(3, seq(pa))))

    frames = [udp(enc_krb_cred_part(keys), sport=50001),
              udp(ap_rep_part, sport=50002),
              udp(krb_priv, sport=50003),
              udp(ap_rep_part, sport=50004),
              udp(as_req, sport=50005),
              udp(fast_error(SHORT), sport=88, dport=50006, sip=(192, 0, 2, 88), dip=(192, 0, 2, 1)),
              udp(fast_error(LEVELS), sport=88, dport=50007, sip=(192, 0, 2, 88), dip=(192, 0, 2, 1))]
    w = capgen.Pcapng()
    w.interface(capgen.LINKTYPE_ETHERNET)
    for i, fr in enumerate(frames):
        if i == 2:
            w.secrets(SECRETS_KRB5KEYLOG, KEYLOG.encode())
        w.packet(0, fr, ts=(capgen.TS_BASE + i, 0))
    w.write(os.path.join(outdir, 'kerberos-keys.pcapng'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
