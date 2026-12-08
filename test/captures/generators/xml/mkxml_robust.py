#!/usr/bin/env python3
# Generates test/captures/xml_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XML robustness capture.  Usage: mkxml_robust.py <outdir>

Writes xml-robust.pcap: small versions of the documents that made the XML
dissector (and the tvbparse library) quadratic or wrong: unterminated
comment, CDATA and DOCTYPE tags, a BinarySecurityToken with several CDATA
chunks, a CipherValue without keys and a document nested past the depth
limit.  All are UDP datagrams to port 3702.  Nothing comes from a real
network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

WSSE = (b"xmlns:wsse='http://docs.oasis-open.org/wss/2004/01/"
        b"oasis-200401-wss-wssecurity-secext-1.0.xsd'")
XENC = b"xmlns:xenc='http://www.w3.org/2001/04/xmlenc#'"


def docs():
    # 1: unterminated "<!" tags, then well formed elements
    yield b"<root>" + b"<! " * 20 + b"<item id='after-bang'/></root>"
    # 2: unterminated comment, CDATA and DOCTYPE, each followed by elements
    yield (b"<root><!-- not closed <item id='c1'/> <![CDATA[ not closed "
           b"<item id='c2'/> <!DOCTYPE not closed <item id='c3'/> "
           b"<!--x> <!--x> <!--x> <item id='c4'/></root>")
    # 3: BinarySecurityToken with a ValueType and three CDATA chunks
    yield (b"<wsse:Security " + WSSE + b"><wsse:BinarySecurityToken ValueType='#X509v3' "
           b"EncodingType='#Base64Binary'><![CDATA[QUJD]]><![CDATA[REVG]]>"
           b"<![CDATA[R0hJ]]></wsse:BinarySecurityToken></wsse:Security>")
    # 4: CipherValue with several siblings and no keys configured
    yield (b"<xenc:EncryptedData " + XENC + b"><xenc:CipherData>"
           b"<xenc:CipherValue>QUJDREVGR0hJSktMTU5PUA==</xenc:CipherValue>"
           b"<xenc:CipherValue>QUJDREVGR0hJSktMTU5PUA==</xenc:CipherValue>"
           b"</xenc:CipherData></xenc:EncryptedData>")
    # 5: 150 nested elements, all closed
    yield b"".join(b"<e%d>" % i for i in range(150)) + b"x" + \
        b"".join(b"</e%d>" % i for i in reversed(range(150)))
    # 6: the same, closed with a wrong tag at the deepest level
    yield b"<a>" * 120 + b"</b>" + b"</a>" * 120


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = []
    for i, d in enumerate(docs()):
        u = capgen.udp(d, 40000 + i, 3702, capgen.IP4_A, capgen.IP4_B)
        ip = capgen.ipv4(u, 17, capgen.IP4_A, capgen.IP4_B, ident=i + 1)
        frames.append(capgen.eth(ip, 0x0800))
    capgen.write_pcap(os.path.join(outdir, 'xml-robust.pcap'), frames)


if __name__ == '__main__':
    main()
