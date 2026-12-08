#!/usr/bin/env python3
# Generates test/captures/xcp_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XCP per-PDU state capture: mkxcp_state.py <outdir>.

XCP over UDP: ECU 192.0.2.85 port 5555, master 192.0.2.10 (needs the
mapping table XCP_Mapping_UDP_TCP with "IPv4","192.0.2.85","UDP","5555","1").
Frames:
  - an ODT whose entries were allocated but never written (a DAQ packet
    for it must not use an unset size);
  - CONNECT with a one octet address granularity, an UPLOAD, a second
    CONNECT with a four octet granularity and another UPLOAD (the first
    UPLOAD must keep its granularity in a second pass);
  - a DAQ list configured with one 2 octet entry and a DTO, then freed and
    configured again with a 4 octet entry and a DTO for the same PID;
  - UNLOCK and GET_SEED with their length bytes;
  - two XCP PDUs in one datagram.
Writes xcp_state.pcap."""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from capgen import eth, ipv4, udp, write_pcap

ECU, MASTER = '192.0.2.85', '192.0.2.10'
ctr = 0


def xcp(pkt):
    global ctr
    ctr += 1
    return struct.pack('<HH', len(pkt), ctr) + pkt


def dgram(src, dst, sport, dport, pdus):
    return eth(ipv4(udp(b''.join(xcp(p) for p in pdus), sport, dport), 17, src=src, dst=dst), 0x0800)


def m2s(*pdus):
    return dgram(MASTER, ECU, 40000, 5555, pdus)


def s2m(*pdus):
    return dgram(ECU, MASTER, 5555, 40000, pdus)


def connect(gran):
    '''CONNECT and its response; gran 0: byte, 1: word, 2: dword'''
    return [m2s(bytes([0xFF, 0x00])),
            s2m(bytes([0xFF, 0x00, gran << 1, 0x08, 0x08, 0x00, 0x01, 0x01]))]


def daq_config(entry_size, write=True):
    out = [m2s(bytes([0xD6])), s2m(bytes([0xFF])),                           # FREE_DAQ
           m2s(bytes([0xD5, 0x00, 0x01, 0x00])), s2m(bytes([0xFF])),         # ALLOC_DAQ 1
           m2s(bytes([0xD4, 0x00, 0x00, 0x00, 0x01])), s2m(bytes([0xFF])),   # ALLOC_ODT 1
           m2s(bytes([0xD3, 0x00, 0x00, 0x00, 0x00, 0x01])), s2m(bytes([0xFF]))]   # 1 entry
    if write:
        out += [m2s(bytes([0xE2, 0x00, 0x00, 0x00, 0x00, 0x00])), s2m(bytes([0xFF])),    # SET_DAQ_PTR
                m2s(bytes([0xE1, 0xFF, entry_size, 0x00]) + struct.pack('<I', 0x5000)),  # WRITE_DAQ
                s2m(bytes([0xFF]))]
    out += [m2s(bytes([0xDE, 0x02, 0x00, 0x00])), s2m(bytes([0xFF, 0x00]))]   # START_STOP select, first PID 0
    return out


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    # 1: ODT entries never written, then a DTO for them
    frames += connect(0)
    frames += daq_config(0, write=False)
    frames.append(s2m(bytes([0x00]) + bytes(range(1, 33))))
    # 2: the granularity of a session changes with a second CONNECT
    frames.append(m2s(bytes([0xF5, 0x04])))
    frames.append(s2m(bytes([0xFF, 0x11, 0x22, 0x33, 0x44])))
    frames += connect(2)
    frames.append(m2s(bytes([0xF5, 0x01])))
    frames.append(s2m(bytes([0xFF, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44])))
    # 3: the same PID belongs to different ODTs before and after FREE_DAQ
    frames += connect(0)
    frames += daq_config(2)
    frames.append(s2m(bytes([0x00, 0xA1, 0xA2])))
    frames += daq_config(4)
    frames.append(s2m(bytes([0x00, 0xB1, 0xB2, 0xB3, 0xB4])))
    # 4: UNLOCK and GET_SEED
    frames.append(m2s(bytes([0xF8, 0x00, 0x01])))
    frames.append(s2m(bytes([0xFF, 0x04, 0x51, 0x52, 0x53, 0x54])))
    frames.append(m2s(bytes([0xF7, 0x03, 0x61, 0x62, 0x63])))
    frames.append(s2m(bytes([0xFF, 0x00])))
    # 5: two PDUs in one datagram
    frames.append(m2s(bytes([0xFF, 0x00]), bytes([0xF5, 0x02])))
    frames.append(s2m(bytes([0xFF, 0x00, 0x00, 0x08, 0x08, 0x00, 0x01, 0x01]),
                      bytes([0xFF, 0x77, 0x88])))
    write_pcap(os.path.join(outdir, 'xcp_state.pcap'), frames)


if __name__ == '__main__':
    main()
