#!/usr/bin/env python3
# Generates test/captures/tds_tls.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build a synthetic capture of TDS in TLS with its decryption secrets.

    python3 mktds_tls.py <outdir>

writes tds_tls.pcapng.gz: two TLS sessions run in memory with Python's ssl
module (nothing comes from a network), carrying synthetic TDS messages:

  - TDS 7.4 with encryption: the TLS 1.2 handshake in PRELOGIN packets,
    then TLS records directly on TCP;
  - TDS 8.0 (strict encryption): TLS 1.3 from the first byte with ALPN
    tds/8.0, then PRELOGIN and the rest in TLS.

The session keys are embedded in a Decryption Secrets Block with editcap.
The server key and self-signed certificate are made at run time with
openssl and thrown away. TLS is randomized, so every run gives a
different capture with the same TDS content.
"""
import gzip
import os
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mktds  # noqa: E402
from mktds import (Q_BATCH, Q_LOGIN7, Q_PRELOGIN, Q_RESP, allhdr, colmeta, done, featureextack,  # noqa: E402
                   int_row, login7, loginack, nl, pl_version, prelogin, t_fixed, t_largec, u16, us)

class Session:
    """A client and a server TLS endpoint driven through memory BIOs; the
    records they exchange are recorded in a mktds.Conn."""

    def __init__(self, conn, cctx, sctx):
        self.conn = conn
        self.cin, self.cout = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.sin, self.sout = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = cctx.wrap_bio(self.cin, self.cout, server_side=False)
        self.server = sctx.wrap_bio(self.sin, self.sout, server_side=True)

    def handshake(self, wrap=None):
        """Run the handshake, each flight recorded as one segment, wrapped in
        a TDS packet by wrap() if given."""
        client_done = server_done = False
        while not (client_done and server_done):
            for side, obj, outbio, peer_in, send in ((0, self.client, self.cout, self.sin, self.conn.c),
                                                    (1, self.server, self.sout, self.cin, self.conn.s)):
                try:
                    obj.do_handshake()
                    if side == 0:
                        client_done = True
                    else:
                        server_done = True
                except ssl.SSLWantReadError:
                    pass
                flight = outbio.read()
                if flight:
                    send(wrap(flight) if wrap else flight)
                    peer_in.write(flight)
        self._drain()

    def _drain(self):
        """Deliver what the handshake left (TLS 1.3 session tickets)."""
        for obj, outbio, peer, peer_in, send in ((self.server, self.sout, self.client, self.cin, self.conn.s),
                                                 (self.client, self.cout, self.server, self.sin, self.conn.c)):
            pending = outbio.read()
            if pending:
                send(pending)
                peer_in.write(pending)
                try:
                    peer.read(65536)
                except ssl.SSLWantReadError:
                    pass

    def c(self, data):
        self.client.write(data)
        records = self.cout.read()
        self.conn.c(records)
        self.sin.write(records)
        assert self.server.read(65536) == data

    def s(self, data):
        self.server.write(data)
        records = self.sout.read()
        self.conn.s(records)
        self.cin.write(records)
        assert self.client.read(65536) == data


def contexts(cert, key, keylog, tls13, alpn):
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    cctx.keylog_filename = keylog
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    for ctx in (cctx, sctx):
        if tls13:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        else:
            # TLS in TDS 7 PRELOGIN packets is TLS 1.2 at most
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        if alpn:
            ctx.set_alpn_protocols([alpn])
    return cctx, sctx


def session_messages(s):
    """A login and a query, the same in both sessions."""
    s.c(nl(Q_LOGIN7, login7(0x74000004, user='tlsuser', db='tlsdb')))
    s.s(nl(Q_RESP, loginack(0x74000004) + featureextack([(0x0d, b'\x01')]) + done(0xfd, 0, 0, 0)))
    s.c(nl(Q_BATCH, allhdr() + u16('select id, name from t')))
    s.s(nl(Q_RESP, colmeta([('id', t_fixed(0x38)), ('name', t_largec(0xe7, 40))]) +
           int_row(struct.pack('<i', 7), us(u16('tls'))) + done(0xfd, 0x0010, 0xc1, 1)))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    tmp = tempfile.mkdtemp()
    try:
        cert = os.path.join(tmp, 'cert.pem')
        key = os.path.join(tmp, 'key.pem')
        keylog = os.path.join(tmp, 'keys.txt')
        # valid at the time of the packets (2023); -not_before needs OpenSSL 3.4 or later
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
                        '-not_before', '20230101000000Z', '-not_after', '20330101000000Z',
                        '-subj', '/CN=tds.example', '-sha256'], check=True, capture_output=True)
        cap = mktds.Pcap()

        # TDS 7.4 with encryption: the handshake in PRELOGIN packets
        conn = mktds.Conn(cap, 49100, 1433)
        conn.c(nl(Q_PRELOGIN, prelogin([pl_version(0x10000000), (1, b'\x01')])))
        conn.s(nl(Q_RESP, prelogin([pl_version(0x11000000, 1155), (1, b'\x01')])))
        s = Session(conn, *contexts(cert, key, keylog, tls13=False, alpn=None))
        s.handshake(wrap=lambda flight: nl(Q_PRELOGIN, flight))
        session_messages(s)

        # TDS 8.0: TLS 1.3 first, then PRELOGIN in TLS
        conn = mktds.Conn(cap, 49101, 1433)
        s = Session(conn, *contexts(cert, key, keylog, tls13=True, alpn='tds/8.0'))
        s.handshake()
        s.c(nl(Q_PRELOGIN, prelogin([pl_version(0x10000000), (1, b'\x03')])))
        s.s(nl(Q_RESP, prelogin([pl_version(0x11000000, 1155), (1, b'\x03')])))
        session_messages(s)

        pcap = os.path.join(tmp, 'tds_tls.pcap')
        pcapng = os.path.join(tmp, 'tds_tls.pcapng')
        cap.write(pcap)
        editcap = os.environ.get('EDITCAP', 'editcap')
        subprocess.run([editcap, '--inject-secrets', 'tls,' + keylog, pcap, pcapng], check=True)
        with open(pcapng, 'rb') as f, gzip.GzipFile(os.path.join(out, 'tds_tls.pcapng.gz'), 'wb', mtime=0) as g:
            shutil.copyfileobj(f, g)
    finally:
        shutil.rmtree(tmp)


if __name__ == '__main__':
    main()
