#!/usr/bin/env python3
# Generates test/captures/dcom_bounds.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Small DCOM captures for the bounds that the DCOM fixes added
("DCOM: Fix SAFEARRAYs with elements of size 0", "DCOM: Bound nested
ActivationProperties", "DCOM: Fix offsets and state in several places",
"DCOM: Do not search lists for every interface"):

- IDispatch::Invoke requests with a SAFEARRAY of 3 elements, the first
  with an element size of 0 (an expert info and the end of the SAFEARRAY),
  the second with the element size 4 (the control);
- ISystemActivator::RemoteCreateInstance requests with an activation
  property of size 0, a CustomHeaderSize smaller than the header and a
  valid blob (the control);
- IProvideClassInfo::GetClassInfo responses with several OBJREFs whose
  OXID and OID are 0; they are found by IPID only and must decode the same
  in every pass.

The captures are small; the checks use the expert infos and the decoded
fields, never the time. Connection-oriented DCE/RPC over TCP between
192.0.2.50 and 192.0.2.60 as in mkdcom.py, which supplies the helpers.

Usage: mkdcom_bounds.py <output directory>

Writes:
  dcom-bounds.pcap
"""

import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))

from rpcgen import pcap  # noqa: E402
import dcomlib as d  # noqa: E402
from dcomlib import VT  # noqa: E402
from mkdcom import (Conn, std, actprops, p_location, UUID_DISPATCH, UUID_SYSACT,  # noqa: E402
                    UUID_PROVIDECLASSINFO, IPID_A, IPID_B, IPID_C)


def invoke(c, arg):
    """Invoke request with one rgvarg VARIANT written by arg(n)"""
    def rq(n):
        d.orpcthis(n, [None])
        n.u32(0x3e8)
        n.guid(d.UUID_NULL)
        n.u32(0x409)
        n.u32(1)                                # DISPATCH_METHOD
        n.ptr(True)                             # rgvarg
        n.ptr(False)                            # rgdispidNamedArgs
        n.u32(1)
        n.u32(0)
        n.u32(1)                                # array size
        n.ptr(True)
        arg(n)
        n.u32(0)                                # cVarRef
        n.u32(0)                                # rgVarRefIdx array size
        n.u32(0)                                # rgVarRef array size
    rs = lambda n: (d.orpcthat(n), n.ptr(False), n.u16(0), n.u16(0), n.ptr(False), n.ptr(False),
                    n.ptr(False), n.u32(0), n.u32(0), n.u32(0), n.u32(0), n.u32(0), n.u32(0),
                    n.u32(0))
    c.call(6, rq, rs, obj=IPID_B)


def safearrays(frames):
    c = Conn(frames, 50601, UUID_DISPATCH, sport=49155)
    for size in (0, 4):
        invoke(c, lambda n, size=size: d.variant(
            n, VT['ARRAY'], dict(vt=VT['I4'], elems=[1, 2, 3], size=size),
            vt16=VT['ARRAY'] | VT['I4']))
    c.close()


def sysact(frames):
    c = Conn(frames, 50602, UUID_SYSACT)
    rs = lambda n: (d.orpcthat(n), n.ptr(False), n.u32(0))

    def create(props, hdr_size=None):
        def payload(n):
            start = len(n.b)
            d.activation_blob(n, props)
            if hdr_size is not None:
                d.patch32(n, start + 28, hdr_size)      # CustomHeaderSize

        def f(n):
            d.orpcthis(n)
            n.ptr(False)                        # pUnkOuter
            d.pminterfacepointer(n, **dict(actprops([], le=True),
                                           payload=payload))
        return f
    # a property of size 0
    c.call(4, create([(d.CLSID_SERVER_LOCATION_INFO, None)]), rs)
    # a CustomHeaderSize smaller than the header
    c.call(4, create([(d.CLSID_SERVER_LOCATION_INFO, p_location())], hdr_size=4), rs)
    # the control: a valid property
    c.call(4, create([(d.CLSID_SERVER_LOCATION_INFO, p_location())]), rs)
    c.close()


def oxid_zero(frames):
    c = Conn(frames, 50603, UUID_PROVIDECLASSINFO, sport=49155)
    for ipid in (IPID_A, IPID_B, IPID_C, IPID_A):
        c.call(3, lambda n: d.orpcthis(n),
               lambda n, ipid=ipid: (d.orpcthat(n), d.pminterfacepointer(
                   n, **std(ipid=ipid, iid=d.IID_ITYPEINFO, oxid=0, oid=0)), n.u32(0)),
               obj=IPID_B)
    # the control: a known OXID and OID
    c.call(3, lambda n: d.orpcthis(n),
           lambda n: (d.orpcthat(n), d.pminterfacepointer(
               n, **std(ipid=IPID_C, iid=d.IID_ITYPEINFO)), n.u32(0)), obj=IPID_B)
    c.close()


def main(outdir):
    frames = []
    safearrays(frames)
    sysact(frames)
    oxid_zero(frames)
    pcap(os.path.join(outdir, 'dcom-bounds.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
