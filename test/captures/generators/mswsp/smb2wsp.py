# Minimal SMB2 transport for MS-WSP messages (synthetic addresses only).
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Opens the named pipe MsFteWds with an SMB2 Create request and response,
then carries each MS-WSP message as SMB2 Write request data (client to
server, "in") or Read response data (server to client, "out"). Every
Conn is its own TCP connection and SMB2 session, so one capture can hold
many independent pipes."""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402

CREATE, READ, WRITE = 5, 8, 9
F_RESP = 1
TID = 7
FID = bytes.fromhex('0123456789abcdef') + struct.pack('<Q', 0x1111222233334444)


def nbss(smb):
    return b'\x00' + struct.pack('>I', len(smb))[1:] + smb


def create_req(name):
    n = name.encode('utf-16-le')
    body = struct.pack('<HBBIQQIIIIIHHII', 57, 0, 0, 2, 0, 0, 0x12019f, 0, 7, 1, 0x40,
                       64 + 56, len(n), 0, 0)
    return body + n


def create_rep():
    t0 = 132000000000000000
    body = struct.pack('<HBBIQQQQQQII', 89, 0, 0, 1, t0, t0, t0, t0, 4096, 0, 0x80, 0)
    return body + FID + struct.pack('<II', 0, 0) + b'\0'


def write_req(data):
    return struct.pack('<HHIQ16sIIHHI', 49, 64 + 48, len(data), 0, FID, 0, 0, 0, 0, 0) + data


def read_req(length=65536):
    return struct.pack('<HBBIQ16sIIIHH', 49, 0x50, 0, length, 0, FID, 0, 0, 0, 0, 0) + b'\0'


def read_rep(data):
    return struct.pack('<HBBIII', 17, 0x50, 0, len(data), 0, 0) + data


def wsp_hdr(msg, status=0):
    return struct.pack('<IIII', msg, status, 0, 0)


class Conn:
    def __init__(self, n, pipe='MsFteWds'):
        """n: number of the connection (client port 49200 + n, session id)."""
        self.flow = capgen.TcpFlow(49200 + n, 445, isn_c=1000, isn_s=5000, checksum=True)
        self.ses = 0x4000000012345600 + n
        self.pipe = pipe
        self.frames = []
        self.mid = 1

    def hdr(self, cmd, flags=0, status=0):
        w = struct.pack('<I', status) if flags & F_RESP else struct.pack('<HH', 0, 0)
        return b'\xfeSMB' + struct.pack('<HH', 64, 0) + w + \
            struct.pack('<HHIIQ', cmd, 1, flags, 0, self.mid) + \
            struct.pack('<II', 0, TID) + struct.pack('<Q', self.ses) + b'\0' * 16

    def c2s(self, smb):
        self.frames.append(self.flow.send(nbss(smb)))

    def s2c(self, smb):
        self.frames.append(self.flow.recv(nbss(smb)))

    def open_pipe(self):
        self.c2s(self.hdr(CREATE) + create_req(self.pipe))
        self.s2c(self.hdr(CREATE, F_RESP) + create_rep())
        self.mid += 1

    def wsp_in(self, msg):
        self.c2s(self.hdr(WRITE) + write_req(msg))
        self.s2c(self.hdr(WRITE, F_RESP) + struct.pack('<HHIIHH', 17, 0, len(msg), 0, 0, 0) + b'\0')
        self.mid += 1

    def wsp_out(self, msg):
        self.c2s(self.hdr(READ) + read_req())
        self.s2c(self.hdr(READ, F_RESP) + read_rep(msg))
        self.mid += 1

    def msgs(self, msgs):
        """msgs: list of ('in'|'out', bytes), after opening the pipe."""
        self.open_pipe()
        for d, m in msgs:
            (self.wsp_in if d == 'in' else self.wsp_out)(m)
        return self
