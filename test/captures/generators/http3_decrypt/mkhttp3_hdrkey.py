#!/usr/bin/env python3
# Generates test/captures/http3_hdr_key_collision.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a capture with two HEADERS frames of different streams in one
QUIC packet (needs the aioquic package, see qsim.py).

Stream A carries a reserved (GREASE) frame of PAD bytes followed by a 3 byte
HEADERS frame, stream B a 3 byte HEADERS frame; both are queued before
aioquic builds the packet, so they share one packet. The position of the
frames inside the packet depends on aioquic's STREAM frame header sizes, so
one connection is made for each of PAD = 4..11 and some of them put the two
header blocks at the colliding offsets. The key log is stored in the
pcapng file in a Decryption Secrets Block. Addresses are 127.0.0.1; the
server UDP ports are 4404 to 4411, none of them assigned to DTLS or QUIC, so
the QUIC heuristic finds the connections.

The keys differ on every run; the frames and their dissection do not.

Usage: mkhttp3_hdrkey.py [outdir]
"""
import gzip
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'shared'))
sys.path.insert(0, here)
from aioquic.buffer import encode_uint_var as v  # noqa: E402
from capgen import pcap_with_secrets  # noqa: E402
from qsim import Sim, Pair  # noqa: E402


def frame(ft, payload=b''):
    return v(ft) + v(len(payload)) + payload


def main(out):
    keys = os.path.join(out, 'http3_hdr_key_collision.keys')
    pcap = os.path.join(out, 'http3_hdr_key_collision.pcap')
    pcapng = os.path.join(out, 'http3_hdr_key_collision.pcapng')
    sim = Sim(keys)
    # field section prefix (RIC 0, base 0) + static index 17 (:method GET)
    hdr = frame(0x01, b'\x00\x00\xd1')
    for pad in range(4, 12):
        caddr, saddr = ('127.0.0.1', 52000 + pad), ('127.0.0.1', 4400 + pad)
        p = Pair(sim, sim.ccfg(['h3']), sim.scfg(['h3']), caddr, saddr)
        p.pump(timers=True)
        c = p.client
        a = c.get_next_available_stream_id()
        c.send_stream_data(a, frame(0x21, b'g' * pad) + hdr)
        b = c.get_next_available_stream_id()
        c.send_stream_data(b, hdr)
        p.pump()
        p.client.close(error_code=0x100)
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
