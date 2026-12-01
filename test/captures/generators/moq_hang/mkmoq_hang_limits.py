#!/usr/bin/env python3
# Generates test/captures/moq_hang_limits.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for moq_hang_limits.pcapng: moq-lite-03 over QUIC with the hang
catalog format (needs the aioquic package, see ../http3_decrypt/qsim.py;
run it with the aioquic venv python). aioquic exchanges client and server in
memory, the TLS secrets are stored in a Decryption Secrets Block.

Connection 1 (client port 53001, server port 4470): broadcast "limits.hang", subscription 1 to
the track "timeline.z" and a group with 20 frames, each a raw DEFLATE chunk of
1 MiB of zero octets (sync flushed): the group holds 20 MiB, over the 16 MiB
limit of the dissector.

Connection 2 (client port 53002, server port 4471): broadcast "tracks.hang", subscription 1 to
"catalog.json" and subscription 2 to the track "v". The catalog group has 3
updates whose "renditions" object lists "v" 40 times (duplicate keys), then
two groups of legacy media frames of "v" with a catalog update between them
that changes the codec.

The keys differ on every run; the frames and their dissection do not.

Usage: mkmoq_hang_limits.py [outdir]
"""
import gzip
import os
import sys
import zlib

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'shared'))
sys.path.insert(0, os.path.join(here, '..', 'http3_decrypt'))
from aioquic.buffer import encode_uint_var as v  # noqa: E402
from capgen import pcap_with_secrets  # noqa: E402
from qsim import Sim, Pair  # noqa: E402

CFG = dict(max_stream_data=1 << 26, max_data=1 << 27)
ALPN = ['moq-lite-03']


def s(b):
    return v(len(b)) + b


def msg(body):
    return v(len(body)) + body


def subscribe(sid, path, track):
    return msg(v(sid) + s(path) + s(track) + b'\x00' + b'\x00' + v(0) + v(0) + v(0))


def connect(sim, port):
    # the server UDP port must not be one the test profile hands to DTLS (4433)
    p = Pair(sim, sim.ccfg(ALPN, **CFG), sim.scfg(ALPN, **CFG),
             ('10.0.0.1', port), ('10.0.0.2', port - 53001 + 4470))
    p.pump(timers=True)
    return p


def subscribe_track(p, sid, path, track):
    st = p.client.get_next_available_stream_id()
    p.client.send_stream_data(st, v(2) + subscribe(sid, path, track))
    p.pump()


def group(p, sid, seq, frames):
    gs = p.server.get_next_available_stream_id(is_unidirectional=True)
    p.server.send_stream_data(gs, v(0) + msg(v(sid) + v(seq)) + b''.join(msg(f) for f in frames))
    p.pump(rounds=100000)


def catalog(codec):
    ren = b','.join([b'"v":{"codec":"' + codec + b'"}'] * 40)
    return b'{"video":{"renditions":{' + ren + b'}}}'


def main(out):
    keys = os.path.join(out, 'moq_hang_limits.keys')
    pcap = os.path.join(out, 'moq_hang_limits.pcap')
    pcapng = os.path.join(out, 'moq_hang_limits.pcapng')
    sim = Sim(keys)

    p = connect(sim, 53001)
    subscribe_track(p, 1, b'limits.hang', b'timeline.z')
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    chunks = []
    for _ in range(20):
        c = co.compress(b'\0' * (1 << 20)) + co.flush(zlib.Z_SYNC_FLUSH)
        assert c.endswith(b'\x00\x00\xff\xff')
        chunks.append(c[:-4])
    group(p, 1, 0, chunks)
    p.client.close(error_code=0)
    p.pump()

    p = connect(sim, 53002)
    subscribe_track(p, 1, b'tracks.hang', b'catalog.json')
    subscribe_track(p, 2, b'tracks.hang', b'v')
    group(p, 1, 0, [catalog(b'avc1.64001f')] * 3)
    group(p, 2, 0, [b'\x00\x41'] * 5)
    group(p, 1, 1, [catalog(b'vp09.00.10.08')])
    group(p, 2, 1, [b'\x00\x42'] * 5)
    p.client.close(error_code=0)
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
