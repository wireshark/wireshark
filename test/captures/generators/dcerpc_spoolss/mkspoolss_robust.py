#!/usr/bin/env python3
# Generates test/captures/dcerpc_spoolss_relstr.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the string work limit and three decoding
fixes of the SPOOLSS dissector (packet-dcerpc-spoolss.c).

Connection-oriented DCE/RPC over TCP, as in mkdcerpc_spoolss.py, whose
helpers are used here. Every relative string of a buffer carries an
offset taken from the packet. The dissector converts a string once per
buffer and offset, and lets the converted strings of one buffer add up to
the size of the buffer at most.

 - EnumPrinterDrivers, level 1, a buffer of 24 DRIVER_INFO_1 whose
   strings all start in one long string. Eight entries share one offset
   (one conversion), 16 entries start at other offsets of the same string
   (overlapping strings) and exceed the budget of the buffer.
 - EnumPrinterDrivers, level 1, five entries with overlapping strings
   that fit in the budget of a larger buffer: each one is decoded.
 - RFFPCNEX with a printer and a job NOTIFY_OPTION: each option's fields
   are named for its own type.
 - EnumJobs, level 2, with three JOB_INFO_2 whose security descriptor
   offset is relative to its structure: two descriptors with different
   masks, and a third job that points at the descriptor of the second
   (shown once).

Usage: mkspoolss_robust.py <output directory>

Writes:
  dcerpc_spoolss-relstr.pcap   the requests and responses
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from mkdcerpc_spoolss import (Spoolss, Rel, T, S, u32, buffer_ptr, secdesc,  # noqa: E402
                              devmode, systime, notify_options, ustr, wz,
                              HND_NOTIFY, HND_JOB, ERR_OK, ENV)
from rpcgen import pcap  # noqa: E402


def rel_driver_infos(offsets, string, pad=0):
    """a buffer of DRIVER_INFO_1 (one offset each, relative to the start of
    its structure) whose strings are taken from `string`, a UTF-16 text
    that starts after the structures; offsets are in characters from the
    start of the text"""
    base = 4 * len(offsets)
    buf = b''
    for i, o in enumerate(offsets):
        buf += u32(base + 2 * o - 4 * i)
    buf += string + b'\0' * pad
    return buf


def enum_drivers(s, buf, count):
    req = u32(0) + u32(0) + u32(1) + u32(0) + u32(len(buf))
    resp = buffer_ptr(buf) + u32(len(buf)) + u32(count) + u32(ERR_OK)
    s.call(0x0a, req, resp)


def conn_relstr(frames, port):
    s = Spoolss(frames, port)
    # one string of 150 characters and its NUL; the buffer is 400 octets
    text = ('ABCDEFGHIJ' * 15).encode('utf-16-le') + b'\0\0'
    offs = [0] * 8 + [1 + j for j in range(16)]
    buf = rel_driver_infos(offs, text)
    buf += b'\0' * ((-len(buf)) % 4)
    enum_drivers(s, buf, len(offs))
    # five overlapping strings in a larger buffer: the budget is enough
    text = ('abcdefghij' * 2).encode('utf-16-le') + b'\0\0'
    buf = rel_driver_infos([0, 1, 2, 3, 4], text, pad=400)
    buf += b'\0' * ((-len(buf)) % 4)
    enum_drivers(s, buf, 5)
    s.conn.fin()


def conn_notify_options(frames, port):
    s = Spoolss(frames, port)
    s.call(0x45, ustr('\\\\PRINTSRV\\Office Laser') + u32(0) + u32(0) + u32(0) + u32(0x08)
           + u32(1) + u32(0x00020004) + u32(1, 28, 0, 0, 7601, 6, 1, 0), HND_NOTIFY + u32(ERR_OK))
    # printer fields: server name (0), printer name (1), share name (2);
    # job fields: printer name (0), machine name (1), port name (2),
    # user name (3)
    opts = notify_options([(0, [0, 1, 2]), (1, [0, 1, 2, 3])])
    req = HND_NOTIFY + u32(0x00000100, 0) + u32(0) + u32(123) + opts
    s.call(0x41, req, u32(ERR_OK))
    s.conn.fin()


def job_info_2_rel(jobid, doc, mask):
    """JOB_INFO_2 whose security descriptor offset is relative to the
    structure"""
    return [T(jobid), S('Office Laser'), S('\\\\WS042'), S('bob'), S(doc), S('bob'),
            S('NT EMF 1.008'), S('winprint'), S(''), S('HP LaserJet 4'),
            ('blob', devmode(name='Office Laser'), 4, 4, False),
            S('Printing'),
            ('blob', secdesc(mask), 4, 0, False),
            T(0x7ff), T(1), T(2), T(0), T(0), T(12), T(482133),
            ('raw', systime(2024, 5, 5, 3, 7, 13, 0, 1)), T(2500), T(5)]


def conn_jobs(frames, port):
    s = Spoolss(frames, port)
    jobs = [job_info_2_rel(1, 'one.txt', 0x00000010),
            job_info_2_rel(2, 'two.txt', 0x00000004),
            job_info_2_rel(3, 'three.txt', 0x00000004)]
    size = Rel.size(jobs[0])
    buf = bytearray(Rel.build(jobs))
    sd_field = 4 + 4 * 9 + 4 + 4          # JobId, nine strings, DevMode, Status
    rel2 = struct.unpack_from('<I', buf, size + sd_field)[0]
    # job 3 points at the descriptor of job 2
    struct.pack_into('<I', buf, 2 * size + sd_field, rel2 - size)
    buf = bytes(buf)
    req = HND_JOB + u32(0, 10, 2) + buffer_ptr(b'\0' * len(buf)) + u32(len(buf))
    s.call(0x04, req, buffer_ptr(buf) + u32(len(buf)) + u32(3) + u32(ERR_OK))
    s.conn.fin()


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    conn_relstr(frames, 50001)
    conn_notify_options(frames, 50002)
    conn_jobs(frames, 50003)
    pcap(os.path.join(out, 'dcerpc_spoolss-relstr.pcap'), frames)


if __name__ == '__main__':
    main()
