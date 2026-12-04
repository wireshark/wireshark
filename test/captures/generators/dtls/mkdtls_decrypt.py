#!/usr/bin/env python3
# Generates test/captures/dtls_decrypt_state.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture for the key handling and decryption state of DTLS
(packet-dtls.c and the key code of packet-tls-utils.c).

Every key is a made-up test secret that is carried in the pcapng
Decryption Secrets Block of the capture; nothing comes from a real
network. DTLS is found on UDP port 5684 and on SCTP PPI 47 (both default).

  Session 1 (client port 41001), DTLS 1.3 with early data
    frame 1   ClientHello with early_data
    frame 2   client early data record (epoch 1), decrypts
    frame 3   server record with epoch bits 01: a server never sends
              0-RTT data, so the 0-RTT keys must not be loaded for it
  Session 2 (client port 41002), DTLS 1.3 with early data
    frames 4-5  ClientHello with early_data, ServerHello
    frame 6   client record with epoch bits 01 that does not decrypt
    frame 7   a valid early data record: not decrypted, the trial
              decryption runs only once per session
    frame 8   server EncryptedExtensions and Finished in epoch 2: they
              decrypt with the cipher suite of the ServerHello
    frame 9   server KeyUpdate in epoch 3, frame 10 application data in
              epoch 4 (the updated keys)
  Session 3 (client port 41003), DTLS 1.2 AES-128-GCM
    frames 11-13  ClientHello, ServerHello + ChangeCipherSpec + Finished,
                  application data (epoch 1)
    frames 14-15  a second ServerHello + ChangeCipherSpec (new server
                  random, so new keys) and application data (epoch 2)
                  that only decrypts with the new keys
  Sessions 4 and 5 (client ports 41004, 41005), DTLS 1.2 with a
    connection ID
    frames 16-19  ClientHello and ServerHello of two sessions with
                  connection IDs of different lengths
    frame 20  one datagram with two tls12_cid records of the second
              session on a new conversation
  Session 6 (client port 41006), DTLS 1.2 with the NULL cipher
    frames 21-27  after the ChangeCipherSpec the records are "decrypted"
                  without a key. One message has 1000 fragments, a
                  further fragment of it is refused (too many fragments)
                  in a datagram with a second record that holds the last
                  fragment of another message: that message is
                  reassembled the same way in every pass
  Session 7 (SCTP, ports 40007 and 3868)
    frame 28  chunk 1 is a truncated DTLS record, chunk 2 a ClientHello
    frame 29  ServerHello: both hellos are in one DTLS stream

Usage: mkdtls_decrypt.py <output directory>
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen
from dtlscrypto import (
    DTLS13,
    Dtls13Session,
    client_hello,
    dtls13_record,
    expand_label,
    ext,
    exts,
    frame,
    gcm12,
    hs,
    hsfrag,
    key_block12,
    keys13,
    record,
    server_hello,
)

SPORT = 5684


def v8(b):
    return bytes([len(b)]) + b


def coap(path):
    """A CoAP GET request for /<path>; the decrypted application data of
    the sessions, so that the decryption shows in coap.opt.uri_path."""
    return bytes([0x40, 0x01, 0x12, sum(path.encode()) & 0xff, 0xb0 | len(path)]) + path.encode()


def cid_ext(cid):
    return ext(54, v8(cid))


def sctp_frame(chunks, srv, cport, sport=3868):
    s = capgen.sctp(chunks, sport if srv else cport, cport if srv else sport, 0x01020304)
    src, dst = ('192.0.2.2', '192.0.2.1') if srv else ('192.0.2.1', '192.0.2.2')
    return capgen.eth(capgen.ipv4(s, 132, src=src, dst=dst), 0x0800)


def main(outdir):
    frames = []
    keylog = ''

    def add(fr):
        frames.append(fr)

    # ---- session 1: server record with epoch bits 01
    cr1 = bytes(range(32))
    early1 = bytes.fromhex('11' * 32)
    ch = client_hello(cr1, [0x1301], exts(ext(43, bytes([2]) + struct.pack('!H', DTLS13)),
                                          ext(42, b'')))
    add(frame(record(22, hs(1, ch, 0)), cport=41001))
    add(frame(dtls13_record(keys13(early1), 0, 23, coap('early1'), epoch_bits=1), cport=41001))
    add(frame(bytes([0x21, 0x00]) + b'\x5a' * 24, srv=True, cport=41001))
    keylog += f'CLIENT_EARLY_TRAFFIC_SECRET {cr1.hex()} {early1.hex()}\n'

    # ---- session 2: early data trial runs once, key update
    s = Dtls13Session(bytes(range(64, 96)), cport=41002)
    early2 = bytes.fromhex('22' * 32)
    for fr in s.hello_frames(ch_exts=ext(42, b'')):
        add(fr)
    add(s.frame(bytes([0x2d, 0x00, 0x00, 0x00, 0x20]) + b'\xa5' * 32, False))
    add(s.frame(dtls13_record(keys13(early2), 1, 23, coap('early2'), epoch_bits=1), False))
    add(s.frame(s.rec(True, 2, 22, s.msg(True, 8, b'\x00\x00')) +
                s.rec(True, 2, 22, s.msg(True, 20, b'\x77' * 32)), True))
    add(s.frame(s.rec(True, 3, 22, s.msg(True, 24, b'\x00')), True))
    upd = expand_label(s.sec[(1, 3)], b'traffic upd', b'', 32)
    d4 = dtls13_record(keys13(upd), 0, 23, coap('updated'), epoch_bits=0)
    add(s.frame(d4, True))
    keylog += s.keylog() + f'CLIENT_EARLY_TRAFFIC_SECRET {s.cr.hex()} {early2.hex()}\n'

    # ---- session 3: DTLS 1.2 AES-128-GCM, second ServerHello re-derives the keys
    cr3 = bytes(range(100, 132))
    ms3 = b'\x33' * 48
    suite = 0xc02f
    sr = [bytes([0x41]) * 32, bytes([0x42]) * 32]
    kb = [key_block12(ms3, cr3, r, 0, 16, 4) for r in sr]
    add(frame(record(22, hs(1, client_hello(cr3, [suite]), 0)), cport=41003))
    fin = hs(20, b'\x0c' * 12, 1)
    add(frame(record(22, hs(2, server_hello(sr[0], suite), 0), seq=0) + record(20, b'\x01', seq=1) +
              record(22, gcm12(kb[0]['skey'], kb[0]['siv'], 1, 0, 22, fin), epoch=1, seq=0),
              srv=True, cport=41003))
    add(frame(record(23, gcm12(kb[0]['skey'], kb[0]['siv'], 1, 1, 23, coap('first')),
                     epoch=1, seq=1), srv=True, cport=41003))
    add(frame(record(22, hs(2, server_hello(sr[1], suite), 1), seq=2) + record(20, b'\x01', seq=3),
              srv=True, cport=41003))
    add(frame(record(23, gcm12(kb[1]['skey'], kb[1]['siv'], 2, 0, 23, coap('second')),
                     epoch=2, seq=0), srv=True, cport=41003))
    keylog += f'CLIENT_RANDOM {cr3.hex()} {ms3.hex()}\n'

    # ---- sessions 4 and 5: connection IDs of two lengths
    cids = [(41004, b'\xc1\x01\x02\x03', b'\x51\x52'), (41005, b'\xc2\x11\x12\x13\x14\x15', b'\x71\x72\x73')]
    for n, (port, ccid, scid) in enumerate(cids):
        crn = hashlib.sha256(b'cid%d' % n).digest()
        add(frame(record(22, hs(1, client_hello(crn, [suite], exts(cid_ext(ccid))), 0)),
                  cport=port))
        srn = hashlib.sha256(b'scid%d' % n).digest()
        add(frame(record(22, hs(2, server_hello(srn, suite, exts(cid_ext(scid))), 0)), srv=True, cport=port))
    two = b''.join(record(25, bytes([0x30 + n]) * 16, epoch=1, seq=n, cid=cids[1][2])
                   for n in (0, 1))
    add(frame(two, cport=41099))

    # ---- session 6: NULL cipher, fragment limit with two decrypted records
    mac = b'\x4d' * 20

    def prot(ctype, body, seq):
        return record(ctype, body + mac, epoch=1, seq=seq)
    c6 = 41006
    add(frame(record(22, hs(1, client_hello(b'\x01' * 32, [0x0002]), 0)), cport=c6))
    add(frame(record(22, hs(2, server_hello(b'\x02' * 32, 0x0002), 0)), srv=True, cport=c6))
    add(frame(record(20, b'\x01', seq=1) + prot(22, hs(20, b'\x0c' * 12, 1), 0), cport=c6))
    add(frame(record(20, b'\x01', seq=1) + prot(22, hs(20, b'\x0d' * 12, 1), 0), srv=True, cport=c6))
    m1 = b''.join(hsfrag(20, 0xffffff, 5, i, b'\x41') for i in range(1000))
    add(frame(prot(22, m1, 1), cport=c6))
    fin6 = bytes(range(0x30, 0x3c))
    add(frame(prot(22, hsfrag(20, 12, 6, 0, fin6[:6]), 2), cport=c6))
    add(frame(prot(22, hsfrag(20, 0xffffff, 5, 5000, b'\x41'), 3) +
              prot(22, hsfrag(20, 12, 6, 6, fin6[6:]), 4), cport=c6))

    # ---- session 7: SCTP chunk that throws, then a ClientHello
    bad = bytes([22, 0xfe, 0xfd, 0, 0]) + bytes(6) + b'\x00\x05'
    chs = record(22, hs(1, client_hello(b'\x07' * 32, [suite]), 0))
    shs = record(22, hs(2, server_hello(b'\x08' * 32, suite), 0))
    add(sctp_frame(capgen.sctp_data(bad, 1, 47) + capgen.sctp_data(chs, 2, 47), False, 40007))
    add(sctp_frame(capgen.sctp_data(shs, 1, 47), True, 40007))

    w = capgen.Pcapng()
    w.interface(capgen.LINKTYPE_ETHERNET)
    w.secrets(capgen.SECRETS_TLS_KEYLOG, keylog.encode())
    for i, fr in enumerate(frames):
        w.packet(0, fr, ts=(capgen.TS_BASE + i, 0))
    w.write(os.path.join(outdir, 'dtls-decrypt-state.pcapng'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
