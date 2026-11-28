#!/usr/bin/env python3
# Ceph: state per PDU, a client on port 65535 and encoded structs with a wrong size
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Cases of the Ceph dissector (packet-ceph.c) that depend on the state it
keeps for each PDU and on the size of encoded structs:

  - The connection state used to be saved for every PDU of a frame (a frame
    of KEEPALIVE PDUs saved one copy each, found again with a linear search
    on every later pass). It is now kept per frame, numbered by PDU, and
    unchanged states are shared.
  - A client that uses TCP port 65535 looked like a connection whose roles
    were not known yet, which was tested with the client port 0xFFFF.
  - An encoded struct that declares a size smaller than its content used
    to be followed by a jump back to its declared end, so the following
    bytes were dissected again as the next items. A size larger than the
    content continues at the declared end.

Usage: mkceph_pdu_state.py [<output directory>]

Writes ceph-pdu-state.pcap:
  connection 1  client.4100 on port 41000 and mon.0: an OSD PG Create with
                two pg_create_t structs, one with a size 8 octets larger
                than its content and one with a size of 4, then a
                segment of 300 KEEPALIVE PDUs from the client
  connection 2  a client on port 65535 and mon.0: a PG Create from the
                server, then a KEEPALIVE segment from each side
Every packet is built here; nothing comes from a real network.
"""

import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

import mkceph as m  # noqa: E402

KEEPALIVES = 300


def pg_create_msg(first, second):
    """OSD PG Create (0x59): epoch, a count of 2, then (pg, pg_create_t) twice."""
    return (m.u64(20) + m.u32(2) + m.pg(1, 10) + first + m.pg(1, 11) + second)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    cap = m.Capture()

    c, cl, mon = m.setup(cap, '192.0.2.1', 41000, '192.0.2.10', 6789,
                         m.T_CLIENT, 4100, m.T_MON, 0)
    good = m.pg_create()
    # content of pg_create_t: epoch, pg, split bits (21 octets)
    content = m.u32(15) + m.pg(1, 0) + m.u32(3)
    longer = struct.pack('<BBI', 1, 1, len(content) + 8) + content + b'\xee' * 8
    shorter = struct.pack('<BBI', 1, 1, 4) + content
    c.s2c(mon.msg(0x59, front=pg_create_msg(good, good)))
    c.s2c(mon.msg(0x59, front=pg_create_msg(longer, good)))
    c.s2c(mon.msg(0x59, front=pg_create_msg(shorter, good)))
    c.c2s(b'\x09' * KEEPALIVES)
    c.fin()

    c, cl, mon = m.setup(cap, '192.0.2.2', 65535, '192.0.2.10', 6789,
                         m.T_CLIENT, 4101, m.T_MON, 0)
    # the server sends a message, so that the node names are known
    c.s2c(mon.msg(0x59, front=pg_create_msg(good, good)))
    c.c2s(b'\x09' * KEEPALIVES)
    c.s2c(b'\x09' * KEEPALIVES)
    c.fin()

    cap.write(os.path.join(out, 'ceph-pdu-state.pcap'))


if __name__ == '__main__':
    main()
