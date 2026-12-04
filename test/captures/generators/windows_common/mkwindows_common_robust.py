#!/usr/bin/env python3
# Generates windows_common_robust.pcap in test/captures
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a small synthetic capture for the robustness fixes in
packet-windows-common.c: security descriptors in SMB2 CREATE "SecD"
create contexts (TCP 445) and in a CLDAP nTSecurityDescriptor value
(UDP 389) with

- conditional ACEs of nested composite tokens whose innermost token throws
  (the dissection depth must be restored; the next ACL still decodes),
- system resource attribute ACEs whose values all point at one string
  and whose name offset lies outside the ACE,
- conditional ACE tokens with a length that does not fit in the ACE,
- INT8, INT16 and INT32 conditional ACE tokens with negative values.

Usage: mkwindows_common_robust.py <output directory>
Writes windows-common-robust.pcap. Every packet is built with struct;
nothing comes from a real network.
"""
import os
import struct
import sys

from pcaplib import Tcp, pcap, udp_frame


def sid(sub):
    return bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack('<I', sub)


def ace(atype, data, sub=18):
    body = struct.pack('<I', 0x001f01ff) + sid(sub) + data
    return struct.pack('<BBH', atype, 0, 4 + len(body)) + body


def acl(aces):
    b = b''.join(aces)
    return struct.pack('<HHI', 2, 8 + len(b), len(aces)) + b


def sd(sacl, dacl=None):
    """Self-relative descriptor. With no DACL, the SACL and the DACL are
    the same ACL (both offsets 20); otherwise the SACL is last, so that
    its ACE ends at the end of the data, and is dissected before the DACL."""
    if dacl is None:
        return struct.pack('<HHIIII', 1, 0x8014, 0, 0, 20, 20) + sacl
    return struct.pack('<HHIIII', 1, 0x8014, 0, 0, 20 + len(dacl), 20) + dacl + sacl


def secd_contexts(sds):
    out = b''
    for i, s in enumerate(sds):
        ctx_len = 24 + len(s)
        pad = (-ctx_len) % 8
        nxt = ctx_len + pad if i < len(sds) - 1 else 0
        out += (struct.pack('<IHIHI', nxt, 16, 4, 24, len(s)) + b'SecD' + b'\0' * 4 + s +
                b'\0' * (pad if nxt else 0))
    return out


def smb2_create(ctx, msg_id):
    hdr = (b'\xfeSMB' + struct.pack('<HHIHHII', 64, 0, 0, 5, 1, 0, 0) +
           struct.pack('<QIIQ', msg_id, 0, 1, 0x1000) + b'\0' * 16)
    body = struct.pack('<HBBIQQIIIII', 57, 0, 0, 2, 0, 0, 0x80, 0x80, 7, 1, 0)
    body += struct.pack('<HHII', 120, 2, 128, len(ctx))
    msg = hdr + body + b'a\0' + b'\0' * 6 + ctx
    return struct.pack('!I', len(msg)) + msg


def nested_composites(depth):
    """Composite tokens around an INT64 token cut off after 3 octets: the
    innermost token throws a bounds error."""
    inner = b'\x04' + b'\x01\x02\x03'
    for _ in range(depth):
        inner = b'\x50' + struct.pack('<I', len(inner)) + inner
    return b'artx' + inner


def sra_values(count, tail_len, name_off=None, terminated=True):
    """SYSTEM_RESOURCE_ATTRIBUTE data: count value offsets that all point at
    one string; it ends inside the ACE or runs past it to the end of the
    descriptor (not terminated)."""
    str_off = 16 + 4 * count
    data = struct.pack('<IHHII', str_off if name_off is None else name_off, 3, 0, 0, count)
    data += struct.pack('<I', str_off) * count
    data += b'A\0' * 8
    if terminated:
        data += b'\0\0'
    return data, b'A\0' * (tail_len // 2) + b'\0\0'


def cldap_entry(sds):
    def ber_len(n):
        if n < 0x80:
            return bytes([n])
        b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        return bytes([0x80 | len(b)]) + b

    def tlv(tag, val):
        return bytes([tag]) + ber_len(len(val)) + val
    vals = b''.join(tlv(0x04, s) for s in sds)
    attr = tlv(0x30, tlv(0x04, b'nTSecurityDescriptor') + tlv(0x31, vals))
    entry = tlv(0x64, tlv(0x04, b'CN=x') + tlv(0x30, attr))
    return tlv(0x30, tlv(0x02, b'\x01') + entry)


def int_token(tok, value):
    return bytes([tok]) + struct.pack('<q', value) + b'\x01\x10'


def main(outdir):
    frames = []
    tcp = Tcp(49152, 445)
    frames += tcp.handshake()
    msg_id = [10]

    def create(sds):
        msg_id[0] += 1
        frames.extend(tcp.send(smb2_create(secd_contexts(sds), msg_id[0])))

    # Frame 4: 12 descriptors of one throwing conditional ACE (SACL and DACL
    # are the same ACL): the depth leaked up to 32 levels each.
    one = sd(acl([ace(9, nested_composites(32))]))
    create([one] * 12)
    # The SACL (last in the data, dissected first) throws, the DACL has two
    # ordinary ACEs.
    good = acl([ace(0, b'', 18), ace(0, b'', 544)])
    create([sd(acl([ace(9, nested_composites(32))]), good)])
    # Frame 8: system resource attribute values at one long string.
    data, tail = sra_values(300, 1024)
    create([sd(acl([ace(18, data)])) + tail])
    # The same, the string not terminated inside the ACE.
    data, tail = sra_values(300, 1024, terminated=False)
    create([sd(acl([ace(18, data)])) + tail])
    # Frame 10: SRA name offset outside the ACE.
    data, tail = sra_values(2, 64, name_off=0x7000)
    create([sd(acl([ace(18, data)])) + tail])
    # Frame 12: conditional ACE string tokens with length 0xffffffff.
    cond = b'artx' + (b'\x10' + b'\xff' * 4) * 64
    create([sd(acl([ace(9, cond)])) + b'A\0' * 512])
    # Frame 14: INT8, INT16, INT32 and INT64 tokens with negative values.
    cond = b'artx' + int_token(1, -5) + int_token(2, -300) + int_token(3, -70000) + \
        int_token(4, -5000000000)
    create([sd(acl([ace(9, cond)]))])
    # Frame 16: the CLDAP form of frame 4.
    frames.append(udp_frame(cldap_entry([one] * 12), 389, 50000))
    pcap(os.path.join(outdir, 'windows-common-robust.pcap'), frames)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
