#!/usr/bin/env python3
# Generates test/captures/quic_migration_zero_length_cid.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture of one QUIC connection that migrates to a new client
port (needs the aioquic package, see qsim.py).

The client uses a zero-length Connection ID and the server a 20 byte
Connection ID, so the DCID of a client short header packet has the maximum
length and the server packets on the new path have no DCID (issue 21767).
After the migration the server sends PATH_CHALLENGE to the new client port.
The key log is stored in the pcapng file in a Decryption Secrets Block.
Addresses are 127.0.0.1; the server UDP port is 4420, which is not assigned
to DTLS or QUIC, so the QUIC heuristic finds the connection.

The keys differ on every run; the frames and their dissection do not.

Usage: mkquic_migration.py [outdir]
"""
import gzip
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'shared'))
sys.path.insert(0, here)
from aioquic.quic.connection import QuicConnection
from capgen import pcap_with_secrets
from qsim import Pair, Sim

ALPN = ['quic-test']


class ZeroCidConnection(QuicConnection):
    """An endpoint with a zero-length Connection ID can issue no other
    Connection ID, so it sends no NEW_CONNECTION_ID frame (RFC 9000,
    Section 5.1.1). aioquic does not check this."""

    def _replenish_connection_ids(self):
        if self._configuration.connection_id_length:
            super()._replenish_connection_ids()


def main(out):
    name = 'quic_migration_zero_length_cid'
    keys = os.path.join(out, name + '.keys')
    pcap = os.path.join(out, name + '.pcap')
    pcapng = os.path.join(out, name + '.pcapng')
    sim = Sim(keys)
    caddr, saddr = ('127.0.0.1', 52420), ('127.0.0.1', 4420)
    p = Pair(sim, sim.ccfg(ALPN, connection_id_length=0),
             sim.scfg(ALPN, connection_id_length=20), caddr, saddr, cls=ZeroCidConnection)
    p.pump(timers=True)
    cl = p.client
    sid = cl.get_next_available_stream_id()
    cl.send_stream_data(sid, b'before migration')
    p.pump(timers=True)
    # The client moves to a new port.
    p.caddr = ('127.0.0.1', caddr[1] + 1000)
    cl.send_stream_data(sid, b' after migration', end_stream=True)
    p.pump(timers=True)
    cl.close()
    p.pump()
    sim.write_pcap(pcap)
    sim.keylog.close()
    pcap_with_secrets(pcap, keys, pcapng)
    with open(pcapng, 'rb') as f:
        data = f.read()
    with open(pcapng + '.gz', 'wb') as f:
        f.write(gzip.compress(data, 9, mtime=0))
    for fn in (pcap, keys, pcapng):
        os.unlink(fn)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
