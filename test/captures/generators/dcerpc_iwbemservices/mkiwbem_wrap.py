#!/usr/bin/env python3
# Generates test/captures/dcerpc_iwbemservices_wrap.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small capture for the byte array length of the OBJREF
elements of IWbemServices (GetObject, ppObject) and IWbemLevel1Login
(NTLMLogin, ppNamespace).

The element callbacks return the offset plus the length of the array
that holds the OBJREF. A length near 2^32 wrapped the offset back, so
the ppCallResult pointer and the WERROR were decoded from octets before
the array. Each of the two requests is sent once with an array of 24
octets (a normal response) and once with a length of 0xfffffff0 (the
array does not fit in the frame).

Usage: mkiwbem_wrap.py <output directory>

Writes:
  dcerpc_iwbemservices-wrap.pcap   GetObject and NTLMLogin responses with
                                   a valid and an overlong array
"""

import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rpcgen import TCP, RPC, pcap  # noqa: E402

UUID_IWBEMSERVICES = '9556dc99-828c-11cf-a37e-00aa003240c7'
UUID_IWBEMLEVEL1LOGIN = 'f309ad18-d86a-11d0-a075-00c04fb68820'


def u32(v):
    return struct.pack('<I', v)


# OBJREF: signature 'MEOW', flags 0 and an IID of zeroes, 24 octets
OBJREF = u32(0x574f454d) + u32(0) + b'\0' * 16


def getobject_resp(count):
    s = u32(0) + u32(0)             # ORPCTHAT: flags, no extensions
    s += u32(0x20000)               # ppObject
    s += u32(0x20004)               # *ppObject
    s += u32(count)                 # max_count of objects[]
    s += u32(24)                    # actual_count
    s += OBJREF
    s += u32(0)                     # ppCallResult
    s += u32(0)                     # WERROR_OK
    return s


def ntlmlogin_resp(count):
    s = u32(0) + u32(0)             # ORPCTHAT
    s += u32(0x20000)               # ppNamespace
    s += u32(count)                 # max_count
    s += u32(24)                    # actual_count
    s += OBJREF
    s += u32(0)                     # WERROR_OK
    return s


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    port = 50001
    for uuid, opnum, mk in ((UUID_IWBEMSERVICES, 6, getobject_resp),
                            (UUID_IWBEMLEVEL1LOGIN, 6, ntlmlogin_resp)):
        for count in (24, 0xfffffff0):
            t = TCP(frames, port)
            r = RPC(t, uuid, (0, 0))
            r.bind()
            r.call(opnum, b'', mk(count))
            t.fin()
            port += 1
    pcap(os.path.join(out, 'dcerpc_iwbemservices-wrap.pcap'), frames)


if __name__ == '__main__':
    main()
