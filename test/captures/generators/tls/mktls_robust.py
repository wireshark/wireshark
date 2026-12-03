#!/usr/bin/env python3
# Generates test/captures/tls_handshake_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for TLS handshake robustness (packet-tls.c).

Usage: mktls_robust.py <output directory>

Writes tls-handshake-robustness.pcap with one connection per case, each
on its own client port (all TCP to port 443, except the two SCTP ones):

  40001  a handshake fragment whose bytes were cut by the snaplen, then a
         complete one-message record (no reassembly with an empty fragment)
  40002  CompressedCertificate (type 25) with zlib, brotli and zstd: a
         valid frame, and ones whose declared length is
         too small or too large
  40003  a Certificate message sent in 1-byte records (reassembles)
  40004  a message in 4200 1-byte records (more than 4096 fragments)
  40005  TLS over SCTP with the NULL cipher suite and an HTTP response
         without Content-Length (reassembly until FIN)
  40006  TLS over SCTP where a record throws, then a ServerHello in the
         next DATA chunk of the same packet (same TLS stream)

The compressed frames are hand-built stored blocks (brotli uncompressed
meta-block, zstd raw block, zlib from the standard library). Addresses are
from 192.0.2.0/24; no keys and no real traffic.
"""
import os
import struct
import sys
import zlib

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import (
    IP4_A,
    IP4_B,
    MAC_A,
    MAC_B,
    TcpFlow,
    eth,
    ipv4,
    sctp,
    sctp_data,
    write_pcap,
)


def rec(ct, body, ver=0x0303):
    return struct.pack('!BHH', ct, ver, len(body)) + body


def hs(t, body):
    return struct.pack('!B', t) + len(body).to_bytes(3, 'big') + body


def client_hello(ciphers=b'\x13\x01'):
    body = b'\x03\x03' + b'\x11' * 32 + b'\x00'
    body += struct.pack('!H', len(ciphers)) + ciphers + b'\x01\x00' + b'\x00\x00'
    return hs(1, body)


def server_hello(cipher=b'\x13\x01'):
    return hs(2, b'\x03\x03' + b'\x22' * 32 + b'\x00' + cipher + b'\x00' + b'\x00\x00')


# TLS_RSA_WITH_NULL_SHA: no keys exist, the MAC is not checked and the
# application data is handed on as plain text.
NULL_SHA = b'\x00\x02'
MAC20 = b'\x5a' * 20

# A Certificate message body of the TLS 1.2 form with an empty list.
CERT_BODY = b'\x00\x00\x00'


def zstd_raw(data):
    # magic, descriptor (window only), window byte, one last raw block
    return (struct.pack('<I', 0xFD2FB528) + b'\x00' + bytes([7 << 3])
            + (1 | (len(data) << 3)).to_bytes(3, 'little') + data)


def brotli_stored(data):
    # WBITS 16, an uncompressed meta-block (MLEN-1 at bit 4, ISUNCOMPRESSED
    # at bit 20), then the empty last meta-block
    head = ((len(data) - 1) << 4) | (1 << 20)
    return head.to_bytes(3, 'little') + data + b'\x03'


def compcert(alg, declared, comp):
    return hs(25, struct.pack('!H', alg) + declared.to_bytes(3, 'big')
              + len(comp).to_bytes(3, 'big') + comp)


frames = []

# 40001: truncated handshake fragment
f = TcpFlow(40001, 443)
frames += f.handshake()
r1 = rec(22, b'\x01\x00\x00\x64' + b'\x03\x03' + b'\x00' * 4, 0x0301)
fr = f.send(r1)
frames.append((fr[:-3], len(fr)))
frames.append(f.send(rec(22, b'\x0e\x00\x00\x00', 0x0301)))

# 40002: CompressedCertificate, valid and with a declared length too small or large
f = TcpFlow(40002, 443)
frames += f.handshake()
frames.append(f.send(rec(22, client_hello(), 0x0301)))
algs = ((1, zlib.compress(CERT_BODY)), (2, brotli_stored(CERT_BODY)), (3, zstd_raw(CERT_BODY)))
for alg, comp in algs:
    frames.append(f.recv(rec(22, compcert(alg, len(CERT_BODY), comp))))
for declared in (len(CERT_BODY) - 1, len(CERT_BODY) + 2):
    for alg, comp in algs:
        frames.append(f.recv(rec(22, compcert(alg, declared, comp))))

# 40003 and 40004: handshake messages in 1-byte records
msg = hs(11, CERT_BODY)
for port, n in ((40003, 0), (40004, 4200)):
    f = TcpFlow(port, 443)
    frames += f.handshake()
    frames.append(f.send(rec(22, client_hello(), 0x0301)))
    if n == 0:
        data = b''.join(rec(22, msg[i:i + 1]) for i in range(len(msg)))
    else:
        # Certificate message of 2^24-1 bytes, which never completes
        data = b''.join(rec(22, (b'\x0b\xff\xff\xff' + b'\x00' * n)[i:i + 1]) for i in range(n))
    for i in range(0, len(data), 6 * 1000):
        frames.append(f.recv(data[i:i + 6 * 1000]))

# SCTP: ppi not in sctp.ppi, so the port table (443 = TLS) selects TLS
PPI = 0x7f001234
tsn = {}


def spkt(cport, to_server, payloads, tsn0):
    src, dst = (IP4_A, IP4_B) if to_server else (IP4_B, IP4_A)
    sp, dp = (cport, 443) if to_server else (443, cport)
    chunks = b''.join(sctp_data(p, tsn0 + i, PPI) for i, p in enumerate(payloads))
    macs = (MAC_A, MAC_B) if to_server else (MAC_B, MAC_A)
    return eth(ipv4(sctp(chunks, sp, dp, 0x01020304), 132, src=src, dst=dst),
               0x0800, dst=macs[1], src=macs[0])


# 40005: NULL cipher suite, HTTP response without Content-Length
c, s = [100], [900]


def cs(payloads, to_server):
    t = c if to_server else s
    frames.append(spkt(40005, to_server, payloads, t[0]))
    t[0] += len(payloads)


cs([rec(22, client_hello(NULL_SHA), 0x0301)], True)
cs([rec(22, server_hello(NULL_SHA) + hs(14, b''))], False)
cs([rec(22, hs(16, b'\x00\x02\xaa\xbb')) + rec(20, b'\x01')
    + rec(22, hs(20, b'\x33' * 12) + MAC20)], True)
cs([rec(20, b'\x01') + rec(22, hs(20, b'\x44' * 12) + MAC20)], False)
cs([rec(23, b'GET / HTTP/1.1\r\nHost: example.test\r\n\r\n' + MAC20)], True)
cs([rec(23, b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello' + MAC20)], False)

# 40006: a heartbeat record of length 1 throws; the next chunk is a ServerHello
frames.append(spkt(40006, True, [rec(22, client_hello(), 0x0301)], 1))
frames.append(spkt(40006, False, [rec(24, b'\x01'), rec(22, server_hello())], 10))

outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
write_pcap(os.path.join(outdir, 'tls-handshake-robustness.pcap'), frames)
