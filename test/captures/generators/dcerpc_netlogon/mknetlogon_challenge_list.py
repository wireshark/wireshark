#!/usr/bin/env python3
# Generates test/captures/netlogon_challenge_list.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""mknetlogon_challenge_list.py <outdir>: one TCP connection (one address
pair) with many NetrServerReqChallenge calls, then an AES
NetrServerAuthenticate2 whose credential is computed from the NT password
SchannelCover and an integrity protected GetCapabilities call, then more
unanswered challenge requests and another protected call.

The dissector keeps one list of challenges per address pair. A later
authenticate must find the challenge it belongs to (the latest one before
it), and the secure channel must find the session key through the
entries that follow the authenticated one.

Writes netlogon_challenge_list.pcap and cfg/ntlmssp_creds.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkdcerpc_netlogon as nl

BEFORE = 40   # challenge calls before the authenticate
AFTER = 20    # unanswered challenge requests after it (less than 32)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    nl.write_ntlmssp_creds(out)
    frames = []
    tcp = nl.TCP(frames, 50201, cip=(192, 0, 2, 100), sip=(192, 0, 2, 101))
    rpc = nl.RPC(tcp, True, False)
    rpc.bind()
    caps = [c for c in nl.CALLS if c[0] == 21][0]
    plain = nl.stubs(caps[1], caps[2], True, False)
    nth = nl.nt_hash()
    digest = bytes(range(0x90, 0x98))
    nonce = bytes(range(0x80, 0x88))

    for i in range(BEFORE):
        client = struct.pack('<Q', 0x0101010100000000 + i)
        server = struct.pack('<Q', 0x0202020200000000 + i)
        nl.do_call(rpc, 4, *nl.challenge_call('CHL%02d' % i, client, server))
    # The last challenge is the one the authenticate belongs to.
    client = struct.pack('<Q', 0x1111111111111111)
    server = struct.pack('<Q', 0x2222222222222222)
    key, cred = nl.session_aes(nth, client, server)
    nl.do_call(rpc, 4, *nl.challenge_call('CHLAST', client, server))
    nl.do_call(rpc, 15, *nl.authenticate_call('CHLAST', nl.FLAGS_AES, cred))
    nl.schannel_exchange(rpc, 1, nl.AUTH_INTEGRITY, True, key, 0x101, digest, nonce, plain)

    # Unanswered challenge requests from the same address pair.
    for i in range(AFTER):
        req, resp = nl.challenge_call('CHX%02d' % i,
                                      struct.pack('<Q', 0x3333000000000000 + i), bytes(8))
        q, _ = nl.stubs(req, resp, True, False)
        rpc.call(4, q, None)
    nl.schannel_exchange(rpc, 1, nl.AUTH_INTEGRITY, True, key, 0x103, digest, nonce, plain)
    tcp.fin()
    nl.write_pcap(os.path.join(out, 'netlogon_challenge_list.pcap'), frames)


if __name__ == '__main__':
    main()
