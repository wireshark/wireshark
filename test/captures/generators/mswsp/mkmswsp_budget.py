#!/usr/bin/env python3
# Generates test/captures/mswsp_budget.pcap.gz and mswsp_props.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MS-WSP: row value budget, property names and SMB1 depth (synthetic).

Usage: mkmswsp_budget.py <outdir>

mswsp_budget.pcap holds one TCP connection (SMB2 on the named pipe
MsFteWds, MS-WSP is reached by the smb2_wsp heuristic): CPMSetBindingsIn
with 40 VT_VARIANT columns that bind the same row value, and a
GetRowsOut with one row whose value is a vector of 220 strings whose
addresses all point at one string of 64 characters (130 octets): 8800
decoded values, 1.1 million octets, more than the 1 MiB budget of a
GetRowsOut. The 17600 tree items stay below the generic limit of 50000
items that do not advance, so tshark -V shows the budget expert info.

mswsp_props.pcap has one TCP connection for each case (tcp.stream 0-2 are
SMB2 on the pipe, 3 is SMB1 on the pipe):
  0  the GetRowsOut case again with 2 columns and a vector of 3 strings:
     valid, decoded
  1  CPMSetBindingsIn whose column names its property (kind
     PRSPEC_LPWSTR) with a name that is longer than the message
  2  CPMSetBindingsIn whose column names its property "abcd"
  3  SMB1 Write AndX requests in one TCP segment: three CPMCreateQueryIn
     whose RTNot restriction chain ends inside the data (a nested
     restriction that throws), followed by a valid CPMConnectIn
Everything is built here; nothing comes from a real network.
"""
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', 'shared'))
sys.path.insert(0, os.path.join(HERE, '..', 'smb_common'))
sys.dont_write_bytecode = True
import capgen
import mksmb
from mkmswsp_robust import connect_in, connect_out
from smb2wsp import Conn, wsp_hdr

BASE = 0x10000
GUID = bytes(range(0x20, 0x30))


def variant_column(propid=7, name=None):
    """One CTableColumn of type VT_VARIANT whose value is at row offset 0."""
    c = b'\0' * 4                                    # padding to 8
    c += GUID
    if name is None:
        c += struct.pack('<II', 1, propid)           # PRSPEC_PROPID
    else:
        c += struct.pack('<II', 0, propid) + name    # PRSPEC_LPWSTR, name length in characters
    c += struct.pack('<I', 0x0C)                     # vType VT_VARIANT
    c += b'\0'                                       # aggregateused
    c += b'\1' + struct.pack('<HH', 0, 16)           # valueused, valueoffset 0, valuesize 16
    c += b'\0'                                       # statusused
    c += b'\0'                                       # lengthused
    return c


def setbindings_in(columns, ncols):
    m = wsp_hdr(0xD0)
    m += struct.pack('<IIIII', 1, 16, 4, 0, ncols)   # hcursor, cbRow, cbBindingDesc, dummy, cColumns
    m += columns
    return m + b'\0' * 48


def getrows_in():
    return wsp_hdr(0xCC) + struct.pack('<IIIIIIIIII', 1, 1, 16, 0, 4, 0x10000, BASE, 0, 0, 0)


def getrows_out(n, s):
    m = wsp_hdr(0xCC) + struct.pack('<III', 1, 0, 0)  # cRowsReturned 1, eType 0, chapt 0
    arr = 44
    sofs = arr + 4 * n
    m += struct.pack('<HHIII', 0x101F, 0, 0, n, BASE + arr)   # VT_VECTOR|VT_LPWSTR, count, address
    m += struct.pack('<I', BASE + sofs) * n
    m += ('A' * s).encode('utf-16-le') + b'\0\0'
    return m


def rows_case(ncols, n, s):
    return [('in', connect_in()), ('out', connect_out()),
            ('in', setbindings_in(variant_column() * ncols, ncols)),
            ('in', getrows_in()), ('out', getrows_out(n, s))]


def smb1_frames(count, depth):
    """SMB1 Write AndX requests of MS-WSP messages on the pipe \\MsFteWds."""
    fid = 0x7000
    U8, U16, U32 = mksmb.U8, mksmb.U16, mksmb.U32

    def create_query_rtnot():
        m = wsp_hdr(0xCA) + struct.pack('<I', 0)
        m += b'\0\1\1\1'                             # no column set, restriction present, count 1, present
        return m + struct.pack('<II', 3, 0) * depth  # RTNot, weight, ... the data ends

    def write_andx(c, data):
        w = U8(0xff, 0) + U16(0) + U16(fid) + U32(0, 0) + U16(0, 0, 0, len(data), 32 + 1 + 24 + 2 + 1)
        return c.smb(0x2f, False, w, b'\0' + data)

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, 'smb1.pcap')
        cap = mksmb.Cap(path)
        c = mksmb.Conn(cap, 49300, uni=True)
        mksmb.session_setup_nt(c)
        c.tid = 5
        c.nextmid()
        c.send(True, mksmb.tcx_req(c, r'\\SRV\IPC$', 'IPC', pw=b'\0'))
        c.send(False, c.smb(0x75, True, U8(0xff, 0) + U16(0, 1) + U32(0x1f01ff, 0),
                            [b'IPC\0', ''], tid=5))
        mksmb.nt_create(c, r'\MsFteWds', fid, ftype=2)
        pdus = []
        for _ in range(count):
            c.nextmid()
            pdus.append(write_andx(c, create_query_rtnot()))
        c.nextmid()
        pdus.append(write_andx(c, connect_in()))
        c.send(True, *pdus)
        cap.close()
        return capgen.read_pcap(path)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    named_ok = variant_column(4, 'abcd'.encode('utf-16-le'))
    named_bad = variant_column(0x40000000, 'abcd'.encode('utf-16-le'))
    cases = [
        rows_case(2, 3, 4),
        [('in', connect_in()), ('in', setbindings_in(named_bad, 1))],
        [('in', connect_in()), ('in', setbindings_in(named_ok, 1))],
    ]
    capgen.write_pcap(os.path.join(out, 'mswsp_budget.pcap'),
                      Conn(0).msgs(rows_case(40, 220, 64)).frames)
    frames = []
    for n, msgs in enumerate(cases):
        frames += Conn(n).msgs(msgs).frames
    frames += smb1_frames(3, 200)
    capgen.write_pcap(os.path.join(out, 'mswsp_props.pcap'), frames)


if __name__ == '__main__':
    main()
