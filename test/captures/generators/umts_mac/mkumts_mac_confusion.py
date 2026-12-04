#!/usr/bin/env python3
# Generates test/captures/umts_mac_confusion.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate umts_mac_confusion.pcapng: UMTS MAC state that other dissectors wrote.

Usage: mkumts_mac_confusion.py <outdir>

Interface 0 is Exported PDU (252), interface 1 Ethernet.

Frames 1-2 (Exported PDU, addresses 192.0.2.1:5000 -> 192.0.2.2:6000): frame
1 is an HS-DSCH type 1 data frame found by the fp_fp_mux heuristic, which
creates an HS-DSCH FP conversation. Frame 2 is an FP Hint that says RACH
for the same addresses; its MAC PDU carries a C-RNTI. MAC used to read the
HS-DSCH channel info of the conversation as RACH channel info.

Frames 3 on: an RPCAP stream (heuristic, TCP port 2002) whose PACKET
messages carry Exported PDU records, in two connections. Each segment holds
a "fp_hint" record followed by a "mac.fdd.edch.type2" record. FP Hint
stores per-frame data of its own, which MAC-is used to read as its MAC-is
info. Three segments per connection build MAC-is segments of one channel:
a middle segment of TSN 5, a head segment of TSN 4 and a tail segment of
TSN 5. In the first connection the middle is longer than head and tail
together (the reassembled length is exceeded), in the second the tail
is as long as the middle (the walk ends without a tail).
All addresses are documentation addresses.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(1, os.path.join(HERE, '..', 'shared'))
import capgen
from umtslib import crc7, crc16

C, S = '192.0.2.1', '192.0.2.2'
PORT = 2002


def tlv(tag, val):
    return struct.pack('>HH', tag, len(val)) + val


def addr_tags(src, dst, sport, dport):
    return (tlv(20, capgen.ip4(src)) + tlv(21, capgen.ip4(dst)) + tlv(24, struct.pack('>I', 3))
            + tlv(25, struct.pack('>I', sport)) + tlv(26, struct.pack('>I', dport)))


def by_name(name, pdu, tags=b''):
    return tlv(12, name.encode()) + tags + tlv(0, b'') + pdu


def by_heur(name, pdu, tags=b''):
    return tlv(13, name.encode()) + tags + tlv(0, b'') + pdu


def hsdsch_type1_frame():
    """HS-DSCH type 1 data frame that passes the fp_mux heuristic: one
    336 bit MAC-d PDU, 55 octets."""
    rest = bytes([0x00]) + struct.pack('>H', 336 << 3) + bytes([1]) + b'\x00\x00'
    payload = bytes(55 - 7 - 2)
    return bytes([crc7(rest) << 1]) + rest + payload + struct.pack('>H', crc16(payload))


def fp_hint(channel_type, chan_hdr, payload, rbs, cid=8):
    """FP Hint header, ATM AAL2 info, payload. rbs: (urnti, rlc mode,
    content, rbid, ctmux)."""
    body = bytes(chan_hdr) + bytes([len(rbs)])
    for urnti, mode, content, rbid, ctmux in rbs:
        b4 = (mode & 3) | ((content & 3) << 2) | ((rbid & 0xf) << 4)
        b5 = ((rbid >> 4) & 1) | (ctmux << 1)
        body += struct.pack('<I', urnti) + bytes([b4, b5, 0, 0])
    hdr = struct.pack('<HBB', 4 + len(body), 0, channel_type) + body
    return hdr + struct.pack('>II', cid, (1 << 20) | (32 << 4)) + payload


def rach_with_crnti():
    """FP RACH data frame with one 168 bit transport block: TCTF 01
    (DCCH/DTCH), UE-ID type 01 (C-RNTI) 0x1234, C/T 0."""
    bits = '01' + '01' + format(0x1234, '016b') + '0000'
    tb = bytearray(21)
    tb[0:3] = (int(bits, 2) << (24 - len(bits))).to_bytes(3, 'big')
    fp = bytes([0x00, 0x05, 0x01, 0x00]) + bytes(tb) + b'\x00\x00\x00'
    blk = struct.pack('<I', 1 | (168 << 9))
    return fp_hint(1, blk, fp, [(0x11, 3, 1, 1, 1)])


def rpcap(typ, value=0, payload=b''):
    return struct.pack('!BBHI', 0, typ, value, len(payload)) + payload


def rpcap_packet(inner):
    return rpcap(7, 0, struct.pack('!IIIII', 1700000000, 0, len(inner), len(inner), 1) + inner)


def rb_entry(content=0, ctmux=0):
    return struct.pack('<IBBH', 0, ((content & 3) << 2) | 1, ctmux << 1, 0)


def macis_hint(sdulen):
    """FP Hint, RACH, frame type 2 (no FP frame behind it), eight radio
    bearers: ctmux[0] = 1 and content[4] = sdulen."""
    rbs = [rb_entry(ctmux=1)] + [rb_entry() for _ in range(3)] \
        + [rb_entry(content=sdulen)] + [rb_entry() for _ in range(3)]
    body = struct.pack('<I', 1 | (8 << 9)) + bytes([len(rbs)]) + b''.join(rbs)
    return struct.pack('<HBB', 4 + len(body), 2, 1) + body


def macis_segment(ss, tsn, sdulen):
    return bytes([(ss << 6) | (tsn & 0x3f)]) + bytes(range(0x41, 0x41 + sdulen))


def rpcap_flow(cport, lens):
    flow = capgen.TcpFlow(cport, PORT, src=C, dst=S, isn_c=1000, isn_s=5000)
    frames = flow.handshake()
    frames.append(flow.send(rpcap(3, 0, b'any')))
    frames.append(flow.recv(rpcap(0x83, 0, struct.pack('!Ii', 252, 0))))
    for (ss, tsn), ln in zip(((3, 5), (2, 4), (1, 5)), lens):
        seg = rpcap_packet(by_name('fp_hint', macis_hint(ln))) \
            + rpcap_packet(by_name('mac.fdd.edch.type2', macis_segment(ss, tsn, ln)))
        frames.append(flow.recv(seg))
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    w = capgen.Pcapng()
    epdu = w.interface(capgen.LINKTYPE_WIRESHARK_UPPER_PDU)
    ether = w.interface(capgen.LINKTYPE_ETHERNET)
    tags = addr_tags(C, S, 5000, 6000)
    records = [(epdu, by_heur('fp_fp_mux', hsdsch_type1_frame(), tags)),
               (epdu, by_name('fp_hint', rach_with_crnti(), tags))]
    for f in rpcap_flow(50000, (3, 1, 1)) + rpcap_flow(50001, (1, 1, 2)):
        records.append((ether, f))
    for i, (ifc, pkt) in enumerate(records):
        w.packet(ifc, pkt, ts=capgen.ts_seconds(i))
    w.write(os.path.join(out, 'umts_mac_confusion.pcapng'))


if __name__ == '__main__':
    main()
