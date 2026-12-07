#!/usr/bin/env python3
# MySQL NULL parameter capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""MySQL (packet-mysql.c, TCP port 3306): parameters that are set in the
NULL bitmap but have a type other than MYSQL_TYPE_NULL, as libmysql sends
them. Such a parameter has no value octets.

 connection 1: COM_STMT_EXECUTE of a statement with two parameters,
               ('bob', NULL) and (NULL, 30), the NULL typed as LONG;
 connection 2: COM_QUERY with two query attributes, a NULL typed as LONG
               and a LONG of 7.

Usage: mkmysql_null.py [<output directory>]
writes mysql-null.pcap (rename to mysql_null.pcap.gz after gzip -9n)
Every packet is built with struct; nothing comes from a real network.
"""
import os
import sys

from mkmysql import (
    COM_QUERY,
    COM_STMT_EXECUTE,
    COM_STMT_PREPARE,
    CU,
    DE,
    LF,
    LP,
    PA,
    PM,
    QA,
    S_AC,
    SC,
    T_LONG,
    T_VARSTRING,
    Flow,
    Pcap,
    cmd,
    eof,
    exec_params,
    fielddef,
    greeting,
    lestr,
    login,
    ok,
    pdu,
    prepare_ok,
    u32,
    val_string,
)


def execute(f, types, vals, nulls):
    f.c2s(pdu(0, bytes([COM_STMT_EXECUTE]) + u32(1) + b'\x00' + u32(1) + exec_params(types, vals, nulls=nulls)))
    f.s2c(pdu(1, ok(1, 0, S_AC)))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    pc = Pcap()

    f = Flow(pc, 50001)
    f.s2c(pdu(0, greeting(b'8.0.36', caps=LP | LF | CU | SC, status=S_AC, ext=PM | PA)))
    f.c2s(pdu(1, login(LP | LF | CU | SC, PM | PA, plugin=b'mysql_native_password')))
    f.s2c(pdu(2, ok(0, 0, S_AC)))
    f.c2s(cmd(COM_STMT_PREPARE, b'INSERT INTO users (name, age) VALUES (?, ?)'))
    f.s2c(pdu(1, prepare_ok(1, 0, 2)))
    f.s2c(pdu(2, fielddef(b'?', T_VARSTRING)), pdu(3, fielddef(b'?', T_LONG)), pdu(4, eof()))
    execute(f, [T_VARSTRING, T_LONG], [val_string(b'bob')], [1])
    execute(f, [T_LONG, T_LONG], [u32(30)], [0])

    f = Flow(pc, 50002)
    f.s2c(pdu(0, greeting(b'8.0.36', caps=LP | LF | CU | SC, status=S_AC, ext=PM | PA | DE | QA)))
    f.c2s(pdu(1, login(LP | LF | CU | SC, PM | PA | DE | QA, plugin=b'mysql_native_password')))
    f.s2c(pdu(2, ok(0, 0, S_AC)))
    qa = (b'\x02\x01' + b'\x01' + b'\x01' + bytes([T_LONG, 0]) + lestr(b'a') +
          bytes([T_LONG, 0]) + lestr(b'b') + u32(7))
    f.c2s(cmd(COM_QUERY, qa + b'SELECT 1'))
    f.s2c(pdu(1, ok(0, 0, S_AC)))

    pc.write(os.path.join(outdir, 'mysql-null.pcap'))


if __name__ == '__main__':
    main()
