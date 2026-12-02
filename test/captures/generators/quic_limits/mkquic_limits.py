#!/usr/bin/env python3
# Generates test/captures/quic_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic QUIC capture for the CRYPTO reassembly, the pass-to-pass state,
the Connection ID limit, the out of order STREAM segment limit and the
Follow Stream list.

Usage: mkquic_limits.py <outdir>   (run with the aioquic venv python)
Writes quic-limits.pcap. Every client port is one scenario:
  50001  CRYPTO frames with a gap and a zero length CRYPTO frame
  50002  a CRYPTO frame followed by a STREAM frame (the state of stream 4)
  50003  Initials with 40 different DCIDs on one 5-tuple
  50004  a Client Initial and 270 Retry packets with different SCIDs
  50005  an Initial with 260 NEW_CONNECTION_ID frames
  50006  STREAM frames of 60 streams with the IDs in decreasing order
  50007  1030 STREAM frames of one stream with decreasing offsets (a gap)
  50008  a Client Initial followed by a coalesced packet with the Fixed bit
         clear, then an Initial with a token (the grease bit state)
The Initial packets are protected with the public Initial keys by aioquic;
this script has no cryptography of its own and the capture has no secrets.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import eth, ipv4, udp, write_pcap
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.packet import QuicPacketType
from aioquic.quic.packet_builder import QuicPacketBuilder

C, S = '192.0.2.1', '192.0.2.2'
SCID = bytes.fromhex('8899aabb')


def varint(v):
    if v < 0x40:
        return struct.pack('!B', v)
    if v < 0x4000:
        return struct.pack('!H', v | 0x4000)
    if v < 0x40000000:
        return struct.pack('!I', v | 0x80000000)
    return struct.pack('!Q', v | 0xC000000000000000)


def initial(dcid, pn, frames, size=1200):
    """One protected Client Initial; frames is a list of (type, body)."""
    crypto = CryptoPair()
    crypto.setup_initial(dcid, is_client=True, version=1)
    b = QuicPacketBuilder(host_cid=SCID, peer_cid=dcid, version=1, is_client=True,
                          max_datagram_size=size, packet_number=pn)
    b.start_packet(QuicPacketType.INITIAL, crypto)
    for ftype, body in frames:
        b.start_frame(ftype, capacity=1 + len(body)).push_bytes(body)
    dgrams, _ = b.flush()
    return b''.join(dgrams)


def crypto_frame(off, data):
    return (0x06, varint(off) + varint(len(data)) + data)


def stream_frame(sid, data):            # type 0x0a: LEN bit, no offset
    return (0x0a, varint(sid) + varint(len(data)) + data)


def stream_off_frame(sid, off, data):   # type 0x0e: OFF and LEN bits
    return (0x0e, varint(sid) + varint(off) + varint(len(data)) + data)


frames = []


def add(payload, sport, dport, to_server=True):
    src, dst = (C, S) if to_server else (S, C)
    ip = ipv4(udp(payload, sport, dport, src, dst), 17, src=src, dst=dst, ident=len(frames) + 1)
    if to_server:
        frames.append(eth(ip, 0x0800))
    else:
        frames.append(eth(ip, 0x0800, dst=bytes.fromhex('020000000001'), src=bytes.fromhex('020000000002')))


def plain_initial(dcid, token=b'', first=0xc3):
    """An Initial that is not protected (it does not decrypt)."""
    body = bytes(24)
    return (bytes([first]) + struct.pack('!I', 1) + bytes([len(dcid)]) + dcid + bytes([0]) +
            bytes([len(token)]) + token + struct.pack('!H', 0x4000 | len(body)) + body)


# 50001: CRYPTO at offset 10 (gap), at offset 20 with length 0, at offset 0
dcid = bytes.fromhex('0011223344556601')
for pn, (off, data) in enumerate([(10, b'B' * 5), (20, b''), (0, b'\x01\x00\x00\x40\x03')]):
    add(initial(dcid, pn, [crypto_frame(off, data)]), 50001, 443)

# 50002: the same CRYPTO frames, the last packet also has a STREAM frame
dcid = bytes.fromhex('0011223344556602')
cf = [[crypto_frame(10, b'B' * 5)], [crypto_frame(20, b'')],
      [crypto_frame(0, b'\x01\x00\x00\x40\x03'), stream_frame(4, b'hello')]]
for pn, f in enumerate(cf):
    add(initial(dcid, pn, f), 50002, 443)

# 50003: Initials with different DCIDs on one 5-tuple
for i in range(40):
    add(plain_initial(struct.pack('!Q', 0x1000000000000000 + i)), 50003, 443)

# 50004: Retry packets with different SCIDs, 270 > the 256 CIDs tracked per side
dcid = bytes.fromhex('0011223344556604')
add(plain_initial(dcid), 50004, 443)
for i in range(270):
    rscid = struct.pack('!Q', 0x2000000000000000 + i)
    retry = (bytes([0xf0]) + struct.pack('!I', 1) + bytes([4]) + SCID + bytes([8]) + rscid +
             b'tok' + bytes(16))
    add(retry, 443, 50004, to_server=False)

# 50005: 260 NEW_CONNECTION_ID frames, the last ones are over the limit
dcid = bytes.fromhex('0011223344556605')
nci = [(0x18, varint(seq) + varint(0) + bytes([8]) + struct.pack('!Q', 0x3000000000000000 + seq) +
        struct.pack('!QQ', 0x5a5a5a5a5a5a5a5a, seq)) for seq in range(1, 261)]
add(initial(dcid, 0, nci, size=16300), 50005, 443)

# 50006: 60 streams, IDs in decreasing order, 4 bytes of data each
dcid = bytes.fromhex('0011223344556606')
sf = [stream_frame(4 * (60 - i), b'd%02d' % (60 - i)) for i in range(60)]
add(initial(dcid, 0, sf[:30], size=16300), 50006, 443)
add(initial(dcid, 1, sf[30:], size=16300), 50006, 443)

# 50007: 1030 out of order segments (offset gap never filled) of stream 4
dcid = bytes.fromhex('0011223344556607')
off = 4000
of = []
for i in range(1030):
    of.append(stream_off_frame(4, off, b'x'))
    off -= 2
add(initial(dcid, 0, of, size=16300), 50007, 443)

# 50008: grease bit state: coalesced packet with the Fixed bit clear
dcid = bytes.fromhex('0011223344556608')
add(plain_initial(dcid) + plain_initial(dcid, first=0x83), 50008, 443)
add(plain_initial(dcid, token=b'x'), 50008, 443)

out = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(out, 'quic-limits.pcap'), frames)
