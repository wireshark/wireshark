#!/usr/bin/env python3
# Generates test/captures/rpc_gss3.pcapng.gz and rpc_gss3_violations.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""RPCSEC_GSS version 3 (RFC 7861) control messages on NFSv4 NULLPROC.

rpc-gss3.pcapng follows the RFC:
  frames 1-3    TCP handshake
  frames 4-5    RPCSEC_GSS_CREATE with integrity on parent handle PARENT01:
                a channel binding MIC and a LABEL, a PRIVS (two names) and
                an unknown (7) assertion; the reply binds child handle
                CHILD001 with the same assertions
  frames 6-7    RPCSEC_GSS_DATA (NFSv4 NULL) on the child handle
  frames 8-9    RPCSEC_GSS_LIST with integrity for LABEL, PRIVS and 9
  frames 10-11  RPCSEC_GSS_LIST with rpc_gss_svc_channel_prot on the child

rpc-gss3-violations.pcapng breaks one RFC rule per call:
  frames 4-5    CREATE with credential version 1 (RFC 7861 2.4)
  frame  6      CREATE with rpc_gss_svc_none (2.7)
  frame  7      CREATE with rpc_gss_svc_channel_prot (2.7)
  frame  8      LIST with rpc_gss_svc_none (2.7)
  frame  9      CREATE with multi-principal authentication under integrity
                (2.7.1.1)
  frames 10-11  CREATE returning child CHILD002, then frame 12 is a
                CREATE with CHILD002 as the parent (2)
  frames 13-14  DATA on handle VERS0001 with version 1, then version 3
                (2.2)
  frame  15     an XDR optional (the channel binding) whose bool is 2
  frame  16     4 bytes after the arguments in the integrity databody
  frame  17     an integrity databody of 2 bytes
  frame  18     a PRIVS assertion with a single rp_name instead of the
                rp_name<> array of the RFC: the arguments run past the
                databody
Nothing comes from a real network; the GSS-API MICs and checksums are
empty, and the verifiers are AUTH_NULL.
Usage: mkrpc_gss3.py <outdir>
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mkrpc as m

u, xstr, rec = m.u, m.xstr, m.rec
NFS = 100003
DATA, CREATE, LIST = 0, 5, 6
NONE, INTEG, PRIV, CHAN = 1, 2, 3, 4
LABEL, PRIVS = 0, 1


def gss(proc, handle, seq=1, svc=INTEG, vers=3):
    return m.flavor(6, u(vers, proc, seq, svc) + xstr(handle))


def integ(seq, body, extra=b''):
    databody = u(seq) + body
    return u(len(databody) + len(extra)) + databody + extra + u(0)


def opt(value=None, flag=1):
    return u(0) if value is None else u(flag) + value


def label(text, lfs=1, pi=2):
    return u(lfs, pi) + xstr(text)


def privs(names, privilege):
    return u(len(names)) + b''.join(xstr(n) for n in names) + xstr(privilege)


def assertions(*items):
    return u(len(items)) + b''.join(items)


def create_args(mp=None, chan=None, items=()):
    return opt(mp) + opt(chan) + assertions(*items)


def mp_auth(handle):
    return xstr(handle) + xstr(b'')     # inner handle, empty MIC


class Conn:
    def __init__(self, cap):
        self.tcp = m.Tcp(cap, 800, 2049)
        self.tcp.handshake()
        self.xid = 0x300

    def call(self, cred, body):
        self.xid += 1
        self.tcp.c2s(rec(m.call(self.xid, NFS, 4, 0, body, cred=cred)))
        return self.xid

    def reply(self, xid, body):
        self.tcp.s2c(rec(m.reply(xid, body)))


ITEMS = (u(LABEL) + label('system_u:object_r:nfs_t:s0'),
         u(PRIVS) + privs(['copy_to_auth', 'PRIVlocal'], b'\x01\x02\x03'),
         u(7) + xstr(b'ext'))


def good(cap):
    c = Conn(cap)
    args = create_args(chan=xstr(b''), items=ITEMS)
    x = c.call(gss(CREATE, b'PARENT01'), integ(1, args))
    res = xstr(b'CHILD001') + opt() + opt(xstr(b'')) + assertions(*ITEMS)
    c.reply(x, integ(1, res))
    x = c.call(gss(DATA, b'CHILD001', seq=2), integ(2, b''))
    c.reply(x, integ(2, b''))
    x = c.call(gss(LIST, b'PARENT01', seq=3), integ(3, u(3, LABEL, PRIVS, 9)))
    res = u(3) + u(LABEL) + u(1) + label('', pi=0) \
        + u(PRIVS) + u(1) + privs(['copy_from_auth'], b'') \
        + u(9) + xstr(b'xyz')
    c.reply(x, integ(3, res))
    x = c.call(gss(LIST, b'CHILD001', seq=4, svc=CHAN), u(1, LABEL))
    c.reply(x, u(1) + u(LABEL) + u(0))


def violations(cap):
    c = Conn(cap)
    lab = (u(LABEL) + label('user_u:user_r:user_t:s0'),)
    args = create_args(items=lab)
    x = c.call(gss(CREATE, b'PARENT0V', vers=1), integ(1, args))
    c.reply(x, integ(1, xstr(b'CHILD00A') + opt() + opt() + assertions(*lab)))
    c.call(gss(CREATE, b'PARENT02', seq=2, svc=NONE), args)
    c.call(gss(CREATE, b'PARENT02', seq=3, svc=CHAN), args)
    c.call(gss(LIST, b'PARENT02', seq=4, svc=NONE), u(1, LABEL))
    c.call(gss(CREATE, b'PARENT02', seq=5),
           integ(5, create_args(mp=mp_auth(b'INNER001'), items=lab)))
    x = c.call(gss(CREATE, b'PARENT03', seq=6), integ(6, args))
    c.reply(x, integ(6, xstr(b'CHILD002') + opt() + opt() + assertions(*lab)))
    c.call(gss(CREATE, b'CHILD002', seq=7), integ(7, args))
    c.call(gss(DATA, b'VERS0001', seq=8, vers=1), integ(8, b''))
    c.call(gss(DATA, b'VERS0001', seq=9), integ(9, b''))
    c.call(gss(CREATE, b'PARENT04', seq=10), integ(10, opt() + opt(xstr(b''), flag=2) + assertions()))
    c.call(gss(CREATE, b'PARENT04', seq=11), integ(11, args, extra=u(0)))
    c.call(gss(CREATE, b'PARENT04', seq=12), u(2) + b'\0\0\0\0' + u(0))
    single = u(PRIVS) + xstr('copy_to_auth') + xstr(b'\x01')
    c.call(gss(CREATE, b'PARENT04', seq=13), integ(13, create_args(items=(single,))))


def main(outd):
    os.makedirs(outd, exist_ok=True)
    cap = m.Cap()
    good(cap)
    cap.write(os.path.join(outd, 'rpc-gss3.pcapng'))
    cap = m.Cap()
    violations(cap)
    cap.write(os.path.join(outd, 'rpc-gss3-violations.pcapng'))


main(sys.argv[1] if len(sys.argv) > 1 else '.')
