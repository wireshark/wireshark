#!/usr/bin/env python3
# Generates test/captures/xmpp_robust.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the XMPP robustness capture.  Usage: mkxmpp_robust.py <outdir>

Writes xmpp-robust.pcap: small versions of the inputs that made the XMPP
dissector quadratic or lose data (error and x:event stanzas with many
children, many children of one element, several stanzas in one frame,
a stanza in three segments, iq id reuse, text between stanzas and
XML text at a non-zero offset).  Nothing comes from a real network.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    flow = capgen.TcpFlow(40000, 5222, src='192.0.2.1', dst='192.0.2.2')
    frames = flow.handshake()

    def c(data):
        frames.append(flow.send(data))

    def s(data):
        frames.append(flow.recv(data))

    # 4: error stanza with five text conditions
    c(b"<message to='a@example.com' id='1' type='error'><error type='cancel'>" +
      b"".join(b"<text>t%d</text>" % i for i in range(5)) + b"</error></message>")
    # 5: x:event with four <offline/> children
    c(b"<message to='a@example.com' id='2'><x xmlns='jabber:x:event'>" +
      b"<offline/>" * 4 + b"</x></message>")
    # 6: disco#items with 40 items, all must be displayed
    c(b"<iq type='result' id='3'><query xmlns='http://jabber.org/protocol/disco#items'>" +
      b"".join(b"<item jid='i%d.example.com'/>" % i for i in range(40)) + b"</query></iq>")
    # 7: several stanzas in one frame, the second one is unknown
    c(b"<message to='a@example.com' id='4'><body>one</body></message>"
      b"<unknownstanza xmlns='urn:example:unknown'><child/></unknownstanza>"
      b"<message to='a@example.com' id='5'><body>two</body></message>")
    # 8-10: one message in three segments (none ends with '>')
    msg = b"<message to='a@example.com' id='6'><body>split into three segments</body></message>"
    c(msg[:30])
    c(msg[30:60])
    c(msg[60:])
    # 11-13: an iq request and two responses with the same id
    c(b"<iq type='get' id='dup1' to='example.com'>"
      b"<query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
    s(b"<iq type='result' id='dup1' from='example.com'>"
      b"<query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
    s(b"<iq type='result' id='dup1' from='example.com'>"
      b"<query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
    # 14: text between stanzas
    c(b"<message to='a@example.com' id='7'><body>a</body></message>\n  \n"
      b"<message to='a@example.com' id='8'><body>b</body></message>")
    # 15: a document with an XML declaration: the element texts start at a
    # non-zero offset of the XML document
    c(b"<?xml version='1.0' encoding='UTF-8'?>\n"
      b"<message to='a@example.com' id='9'><body>text at an offset</body></message>")

    capgen.write_pcap(os.path.join(outdir, 'xmpp-robust.pcap'), frames)


if __name__ == '__main__':
    main()
