#!/usr/bin/env python3
# Generates test/captures/mswsp_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the MS-WSP robustness capture. Usage: mkmswsp_robust.py <outdir>
MS-WSP is reached by the heuristic smb2_wsp on SMB2 pipe data of the named
pipe MsFteWds (TCP 445). Every case is its own TCP connection and SMB2
session, in this order:
  connect_ok      a valid CPMConnectIn
  connlen         CPMConnectIn with trailing octets
  propsetlen      CPMConnectIn with a wrong property set size
  rtype, rtphrase CPMCreateQueryIn with an unknown and an RTPhrase restriction
  relop, relopmod CPMCreateQueryIn with invalid relational operators
  clsid, clsidvec property restrictions whose VT_CLSID value cannot be shown
  sortset         CPMCreateQueryIn with an invalid sort aggregate type
  boolvec         property restriction holding a VT_VECTOR|VT_BOOL value
  divzero         CPMGetRowsIn with _cbReserved 0, then the GetRowsOut
  var_clsid, var_lpstr, vec_lpstr, vec_clsid
                  VT_VARIANT row values of types the row parser cannot show
  rows_zero       GetRowsOut with 2^32-1 rows and a row size of 0
  rows_toomany    GetRowsOut with more rows than fit in the message
  rows_ok         GetRowsOut with one valid row
  msglist         100 CPMConnectIn messages on one pipe, then a valid
                  CPMGetRowsIn/Out whose context lies far back
Everything is synthetic."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
sys.dont_write_bytecode = True
import capgen  # noqa: E402
from smb2wsp import Conn, wsp_hdr  # noqa: E402

BASE = 0x10000


def connect_in(blob1=4, blob2=4, trailing=b''):
    m = wsp_hdr(0xC8)
    m += struct.pack('<III', 0x102, 1, blob1)       # 16 version, 20 ClientIsRemote, 24 cbBlob1
    m += b'\0' * 4                                   # 28 pad to 8
    m += struct.pack('<I', blob2)                    # 32 cbBlob2
    m += b'\0' * 12                                  # 36 pad to 16
    m += 'M'.encode('utf-16-le') + b'\0\0'           # 48 MachineName
    m += 'U'.encode('utf-16-le') + b'\0\0'           # 52 UserName
    m += struct.pack('<I', 0)                        # 56 cPropSets = 0
    m += b'\0' * 4                                   # 60 pad to 8
    m += struct.pack('<I', 0)                        # 64 cExtPropSet = 0
    m += b'\0' * 4                                   # 68 pad to 8
    return m + trailing                              # 72


def connect_out():
    return wsp_hdr(0xC8) + struct.pack('<I', 0x102) + b'\0' * 28


def createquery_restriction(restr):
    m = wsp_hdr(0xCA)
    m += struct.pack('<I', 0)          # 16 size
    m += bytes([0, 1, 1, 1])           # 20 no CColumnSet, CRestriction present, count 1, present
    m += restr                         # 24 CRestriction
    m += b'\0' * 64
    return m


def prop_restriction(relop, variant):
    r = struct.pack('<III', 5, 1000, relop)         # 24 RTProperty, 28 weight, 32 relop
    r += b'\0' * 4                                   # 36 pad to 8
    r += bytes(range(16))                            # 40 GUID
    r += struct.pack('<II', 1, 2)                    # 56 kind PROPID, 60 propid
    r += variant                                     # 64 CBaseStorageVariant
    return r


def column(vtype, value=None, status=None):
    c = b'\0' * 4                                    # 36 pad to 8
    c += bytes(range(0x20, 0x30))                    # 40 GUID
    c += struct.pack('<II', 1, 7)                    # 56 PRSPEC_PROPID, propid
    c += struct.pack('<I', vtype)                    # 64 vType
    c += b'\0'                                       # 68 aggregateused
    if value is None:
        c += b'\0'                                   # 69 valueused = 0
    else:
        c += b'\1' + struct.pack('<HH', value[0], value[1])  # 69 used, 70 offset, 72 size
    if status is None:
        c += b'\0'
    else:
        c += b'\1'
        if (36 + len(c)) % 2:
            c += b'\0'
        c += struct.pack('<H', status)
    c += b'\0'                                       # lengthused = 0
    return c


def setbindings_in(brow, col):
    m = wsp_hdr(0xD0)
    m += struct.pack('<IIIII', 1, brow, 4, 0, 1)     # hcursor, cbRow, cbBindingDesc, dummy, cColumns
    m += col
    return m + b'\0' * 48


def getrows_in(cbreserved):
    return wsp_hdr(0xCC) + struct.pack('<IIIIIIIIII', 1, 1, 64, 0, cbreserved, 0x1000, BASE, 0, 0, 0)


def getrows_out(nrows, rows=b''):
    return wsp_hdr(0xCC) + struct.pack('<III', nrows, 0, 0) + rows + b'\0' * 64


def variant(vtype, rest=b''):
    return struct.pack('<HHI', vtype, 0, 0) + rest


def rows_case(brow, col, cbreserved, nrows, rows=b''):
    return [('in', connect_in()), ('out', connect_out()), ('in', setbindings_in(brow, col)),
            ('in', getrows_in(cbreserved)), ('out', getrows_out(nrows, rows))]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    status_col = column(0x03, status=0)              # VT_I4, status at row offset 0
    var_col = column(0x0C, value=(0, 16))            # VT_VARIANT value at row offset 0
    cases = [
        ('connect_ok', [('in', connect_in())]),
        ('connlen', [('in', connect_in(trailing=b'\0' * 8))]),
        ('propsetlen', [('in', connect_in(blob1=5))]),
        ('rtype', [('in', createquery_restriction(struct.pack('<II', 0xdeadbeef, 0)))]),
        ('rtphrase', [('in', createquery_restriction(struct.pack('<III', 0x00fffffd, 0, 0)))]),
        ('relop', [('in', createquery_restriction(
            prop_restriction(0x0f, struct.pack('<HBB', 2, 0, 0) + b'\0' * 4)))]),
        ('relopmod', [('in', createquery_restriction(
            prop_restriction(0x404, struct.pack('<HBB', 2, 0, 0) + b'\0' * 4)))]),
        ('clsid', [('in', createquery_restriction(
            prop_restriction(4, struct.pack('<HBB', 0x48, 0, 0) + b'\x11' * 16)))]),
        ('clsidvec', [('in', createquery_restriction(
            prop_restriction(4, struct.pack('<HBBI', 0x1048, 0, 0, 1) + b'\x11' * 16)))]),
        ('sortset', [('in', wsp_hdr(0xCA) + struct.pack('<I', 0) + bytes([0, 0, 1, 0]) +
                      struct.pack('<I', 1) + bytes([7]) + b'\0' * 64)]),
        ('boolvec', [('in', createquery_restriction(
            prop_restriction(0, struct.pack('<HBBI', 0x100B, 0, 0, 1) + struct.pack('<H', 0xffff))))]),
        ('divzero', rows_case(64, var_col, 0, 1, variant(0x48, b'\x11' * 16))),
        ('var_clsid', rows_case(64, var_col, 4, 1, variant(0x48, b'\x11' * 16))),
        ('var_lpstr', rows_case(64, var_col, 4, 1,
                                variant(0x1e, struct.pack('<I', BASE + 40) + b'\0' * 8))),
        ('vec_lpstr', rows_case(64, var_col, 4, 1,
                                variant(0x101e, struct.pack('<II', 1, BASE + 44) +
                                        struct.pack('<I', BASE + 48) + b'\0' * 8))),
        ('vec_clsid', rows_case(64, var_col, 4, 1,
                                variant(0x1048, struct.pack('<II', 1, BASE + 44) +
                                        struct.pack('<I', BASE + 48) + b'\0' * 16))),
        ('rows_zero', rows_case(0, status_col, 4, 0xffffffff)),
        ('rows_toomany', rows_case(16, status_col, 4, 0x7fffffff)),
        ('rows_ok', rows_case(16, status_col, 4, 1, b'\0' * 16)),
    ]
    conns = []
    for n, (name, msgs) in enumerate(cases):
        conns.append(Conn(n).msgs(msgs))
    # one pipe with many Connect messages, then a GetRows whose context is far back
    c = Conn(len(cases))
    c.open_pipe()
    c.wsp_in(connect_in())
    c.wsp_out(connect_out())
    c.wsp_in(setbindings_in(16, status_col))
    c.wsp_in(getrows_in(4))
    for _ in range(100):
        c.wsp_in(connect_in())
    c.wsp_out(getrows_out(1, b'\0' * 16))
    conns.append(c)
    frames = []
    for c in conns:
        frames += c.frames
    capgen.write_pcap(os.path.join(out, 'mswsp_robust.pcap'), frames)


if __name__ == '__main__':
    main()
