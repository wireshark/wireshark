#!/usr/bin/env python3
# Generates test/captures/smb2_compress_limits.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""SMB2 compression transform messages for the output limit of the LZ77,
LZ77+Huffman and LZNT1 decompressors ("SMB2: Limit decompression to the
declared original size", "tvbuff: Add output limits to the LZNT1 and
LZ77+Huffman decompressors").

Usage: mksmb2_compress.py [<output directory>]

Writes smb2-compress-limits.pcap, SMB2 responses over TCP 445
(192.0.2.2 -> 192.0.2.1), one compression transform per frame:
  1  LZ77 (literals only) of a 100 octet SMB2 message, valid
  2  LZ77+Huffman of the same message, valid
  3  LZNT1 of the same message, valid
  4  LZ77+Huffman: every 3 octets of input are one 65538 octet match,
     OriginalSize 64
  5  LZNT1: every 5 octet chunk copies 4098 octets, OriginalSize 64
  6  LZ77: a literal and one match of 16 MB, OriginalSize 16
  7  chained LZNT1 with the same chunks as 5, original size 64
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from capgen import TcpFlow, write_pcap


def smb2_echo_response(mid):
    return (b'\xfeSMB' + struct.pack('<HHIHHII', 64, 0, 0, 0x0d, 1, 1, 0) +
            struct.pack('<QIIQ', mid, 0, 1, 0x1000) + b'\0' * 16 + struct.pack('<HH', 4, 0))


def message():
    """A 100 octet SMB2 message: echo response plus padding."""
    m = smb2_echo_response(1)
    return m + bytes((i * 7 + 3) & 0xff for i in range(100 - len(m)))


def lz77_literals(data):
    """MS-XCA plain LZ77, every symbol a literal."""
    out = bytearray()
    for i in range(0, len(data), 32):
        chunk = data[i:i + 32]
        flags = 0
        if len(chunk) < 32:
            flags = (1 << (32 - len(chunk))) - 1    # fill bits after the last symbol
        out += struct.pack('<I', flags) + chunk
    if len(data) % 32 == 0:
        out += struct.pack('<I', 0xffffffff)
    return bytes(out)


def lznt1_raw(data):
    """LZNT1 chunks stored without compression."""
    out = b''
    for c in range(0, len(data), 4096):
        chunk = data[c:c + 4096]
        out += struct.pack('<H', 0x3000 | (len(chunk) - 1)) + chunk
    return out


def lz77huff_literals(data):
    """MS-XCA LZ77+Huffman with all 512 symbols at length 9 (code == symbol)."""
    table = b'\x99' * 256
    bits = ''.join(format(b, '09b') for b in data) + format(256, '09b')
    words = 2
    have = 32
    consumed = 0
    while consumed < len(bits):
        consumed += 1
        have -= 1
        if have < 16:
            words += 1
            have += 16
    bits += '0' * (words * 16 - len(bits))
    return table + b''.join(struct.pack('<H', int(bits[w * 16:(w + 1) * 16], 2))
                            for w in range(words))


def transform(orig_size, alg, data):
    return b'\xfcSMB' + struct.pack('<IHHI', orig_size, alg, 0, 0) + data


def lz77huff_bomb(n):
    tree = bytearray(256)
    tree[0] = 0x01          # symbol 0 (literal 0x00): code length 1 -> code '0'
    tree[135] = 0x10        # symbol 271 (match, offset bits 0, length nibble 15): '1'
    return bytes(tree) + b'\xff\x7f' + b'\xff' * n


def lznt1_chunks(n):
    data = struct.pack('<H', 0x8003) + b'\x02A' + struct.pack('<H', 0x0FFF)
    return data + (struct.pack('<H', 0x8002) + b'\x01' + struct.pack('<H', 0x0FFF)) * n


def main(outdir):
    flow = TcpFlow(sport=49152, dport=445)     # recv() sends from the server
    msg = message()
    payloads = [
        transform(len(msg), 2, lz77_literals(msg)),
        transform(len(msg), 3, lz77huff_literals(msg)),
        transform(len(msg), 1, lznt1_raw(msg)),
        transform(64, 3, lz77huff_bomb(60)),
        transform(64, 1, lznt1_chunks(40)),
        transform(16, 2, struct.pack('<I', 0x7fffffff) + b'A' + struct.pack('<H', 7) + b'\x0f' +
                  b'\xff' + struct.pack('<H', 0) + struct.pack('<I', 16 * 1024 * 1024 - 4)),
    ]
    data = lznt1_chunks(40)
    payloads.append(b'\xfcSMB' + struct.pack('<I', 64) +
                    struct.pack('<HHI', 1, 1, len(data) + 4) + struct.pack('<I', 64) + data)
    frames = [flow.recv(struct.pack('>I', len(p)) + p) for p in payloads]
    write_pcap(os.path.join(outdir, 'smb2-compress-limits.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
