# Generates test/captures/fcp_multiframe_state.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Two FCP commands in one FCIP segment, then their two responses in one
segment. FCP used to keep a single conversation record per packet, so the
second FC frame of a packet showed the request data of the first frame
once the packet was dissected again (tshark -2)."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

out = sys.argv[1] if len(sys.argv) > 1 else '.'
A = b'\x01\x02\x03'
B = b'\x01\x04\x05'
F_CTL = 0x380000
RESP = 0x800000


def fc(r_ctl, fctl, oxid, rxid, sid, did, payload):
    return (struct.pack('>B3sB3sB', r_ctl, did, 0, sid, 0x08) + fctl.to_bytes(3, 'big') +
            struct.pack('>BBHHHI', 0, 0, 0, oxid, rxid, 0) + payload)


def fcip(frame):
    flen = (28 + 4 + len(frame) + 4 + 4) // 4
    hdr = (bytes([1, 1, 0xfe, 0xfe, 1, 1, 0xfe, 0xfe, 0, 0, 0xff, 0xff]) +
           struct.pack('>HH', flen, (~flen) & 0x3ff) + bytes(12))
    return hdr + bytes([0x2e, 0x2e, 0xd1, 0xd1]) + frame + bytes(4) + bytes([0x42, 0x42, 0xbd, 0xbd])


def cmd(lun, cdb, dl=0x24):
    return bytes([0, lun, 0, 0, 0, 0, 0, 0]) + bytes([0, 0, 0, 0x02]) + cdb.ljust(16, b'\0') + struct.pack('>I', dl)


def rsp():
    return bytes(8) + bytes(2) + bytes(2) + bytes(12)


p1 = (fcip(fc(0x06, F_CTL, 1, 0xffff, A, B, cmd(5, b'\x28\0\0\0\0\x10\0\0\x01\0', 512))) +
      fcip(fc(0x06, F_CTL, 2, 0xffff, A, B, cmd(7, b'\x12\0\0\0\x24\0'))))
p2 = (fcip(fc(0x07, F_CTL | RESP, 1, 0x10, B, A, rsp())) +
      fcip(fc(0x07, F_CTL | RESP, 2, 0x11, B, A, rsp())))

flow = capgen.TcpFlow(51515, 3225)
frames = [flow.send(p1), flow.recv(p2)]
capgen.write_pcap(os.path.join(out, 'fcp_multiframe_state.pcap'), frames)
