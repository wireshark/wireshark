#!/usr/bin/env python3
# Generates test/captures/tds_robustness.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the small TDS robustness capture (nothing comes from a network).

    python3 mktds_robust.py <outdir>

writes tds-robustness.pcap. It uses the helpers of mktds.py and holds
crafted tokens of three kinds, each followed by valid ones:

- a COLMETADATA whose CryptoMetadata has an unknown base type (column
  encryption of TDS 7.4), then a ROW and then a valid encrypted column;
- NVARCHAR(max) parameters: valid chunks, and chunks of 0xFFFFFFFF bytes;
- a Sybase cursor with ROW tokens, and a cursor without columns that
  gets a packet of one-byte ROW tokens.

The addresses are from 192.0.2.0/24.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mktds import (
    Q_BATCH,
    Q_LOGIN,
    Q_LOGIN7,
    Q_RESP,
    Q_RPC,
    Q_TDS5,
    Conn,
    Fmt,
    Pcap,
    allhdr,
    cektable,
    colmeta,
    cryptometa,
    curdeclare,
    curfetch,
    curinfo,
    done,
    featureextack,
    int_row,
    login7,
    login45,
    loginack,
    loginack_sybase,
    nl,
    plp,
    rf2_col,
    rowfmt2,
    rpc_id,
    rpc_param,
    sy_done,
    t_bl,
    t_fixed,
    t_largec,
    u16,
    us,
)


def build(cap):
    port = [49100]

    def conn():
        port[0] += 1
        return Conn(cap, port[0], 1433)

    # --- 1. COLMETADATA that stops at an encrypted column of an unknown type
    cap.section('TDS 7.4: CryptoMetadata with an unknown base type')
    c = conn()
    c.c(nl(Q_LOGIN7, login7(0x74000004)))
    c.s(nl(Q_RESP, loginack(0x74000004) + featureextack([(0x04, b'\x01')]) + done(0xfd, 0, 0, 0)))
    c.c(nl(Q_BATCH, allhdr() + u16('select id, ssn, n from people')))
    bad = struct.pack('<H', 0) + struct.pack('<I', 0) + b'\x00'    # ordinal, user type, type 0x00
    # COLMETADATA stops after the unknown type of column 2 (no column name follows);
    # the ROW token follows at once and has a value for each of three columns
    cols = (b'\x81' + struct.pack('<H', 3) + cektable([]) +
            struct.pack('<IH', 0, 0) + t_fixed(0x38) + bytes([2]) + u16('id') +
            struct.pack('<IH', 0, 0x0800) + t_fixed(0x38) + bad)
    # the row has a value for each of the three columns; the third was never filled in
    c.s(nl(Q_RESP, cols + int_row(struct.pack('<i', 7), struct.pack('<i', 8), struct.pack('<i', 9)) +
           done(0xfd, 0x0010, 0xc1, 1)))
    # the next result set has a valid encrypted column with a known base type (INT4)
    good = struct.pack('<H', 0) + cryptometa(t_bl(0x26, 4))
    cols = colmeta([('id', t_fixed(0x38), 0x0000, b''),
                    ('ssn', bytes([0xa5]) + struct.pack('<H', 8000), 0x0800, good)],
                   cek=cektable([(7, [(bytes(range(16)), 'MSSQL_CERTIFICATE_STORE',
                                       'CurrentUser/My/0123ABCD', 'RSA_OAEP')])]))
    c.s(nl(Q_RESP, cols + int_row(struct.pack('<i', 1), us(bytes(range(32)))) +
           done(0xfd, 0x0010, 0xc1, 1)))

    # --- 2. NVARCHAR(max) parameters: valid chunks, then chunks of 0xFFFFFFFF
    cap.section('TDS: PLP chunk lengths')
    c = conn()
    ti = t_largec(0xe7, 0xffff)
    rpc = rpc_id(10, 0, rpc_param('@a', ti, plp([u16('ab'), u16('cd'), u16('ef')], 'unk')))
    c.c(nl(Q_RPC, allhdr() + rpc))
    # a chunk of 1 byte, six chunk lengths of 0xFFFFFFFF, then a chunk of 8 bytes
    body = struct.pack('<Q', 0xfffffffffffffffe) + struct.pack('<I', 1) + b'A'
    body += b'\xff' * (3 * 6 + 1)
    body += struct.pack('<I', 8)[1:] + b'B\x00' * 4 + struct.pack('<I', 0)
    c.c(nl(Q_RPC, allhdr() + rpc_id(10, 0, rpc_param('@a', ti, body))))
    c.c(nl(Q_RPC, allhdr() + rpc_id(10, 0, rpc_param('@a', ti, plp([u16('gh')], 'unk')))))

    # --- 3. Sybase cursors and ROW tokens
    cap.section('Sybase 5.0: ROW tokens of a cursor')
    f5 = Fmt(False, 'ascii')
    c = conn()
    c.c(nl(Q_LOGIN, login45(0x05000000)))
    c.s(nl(Q_RESP, loginack_sybase(f5)))
    c.c(nl(Q_TDS5, curdeclare('cur1', 'select a from t', f5)))
    fmt1 = rowfmt2([rf2_col('', '', '', 'tab', 'a', 0x38, f5)], f5)
    c.s(nl(Q_RESP, curinfo(5, 3, 0x0003, f5, rowcnt=3) + fmt1 + sy_done(0xfd, 0, f5, 0)))
    c.c(nl(Q_TDS5, curfetch(5, f5, 1)))
    rows = b''.join(b'\xd1' + f5.p4(v) for v in (11, 22, 33, 44))
    c.s(nl(Q_RESP, rows + sy_done(0xfd, 0x10, f5, 4)))
    # a cursor whose only column has the type NULL: a ROW token has no data
    c = conn()
    c.c(nl(Q_LOGIN, login45(0x05000000)))
    c.s(nl(Q_RESP, loginack_sybase(f5)))
    c.c(nl(Q_TDS5, curdeclare('cur2', 'select 2', f5)))
    c.s(nl(Q_RESP, curinfo(6, 3, 0x0003, f5, rowcnt=3) + rowfmt2([rf2_col('', '', '', 'tab', 'z', 0x1f, f5)], f5) + sy_done(0xfd, 0, f5, 0)))
    c.c(nl(Q_TDS5, curfetch(6, f5, 1)))
    c.s(nl(Q_RESP, b'\xd1' * 200 + sy_done(0xfd, 0x10, f5, 0)))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    cap = Pcap()
    build(cap)
    cap.write(os.path.join(out, 'tds-robustness.pcap'))
    if '-v' in sys.argv:
        for a, b, n in cap.ranges():
            print(f'  {a}-{b}  {n}')


if __name__ == '__main__':
    main()
