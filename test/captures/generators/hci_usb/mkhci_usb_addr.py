#!/usr/bin/env python3
# Generates test/captures/hci_usb_reasm_addr.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""HCI USB: reassembly of a packet that starts after a complete one.

Usage: mkhci_usb_addr.py <outdir>

Writes hci_usb-reasm-addr.pcapng (FreeBSD usbpf, LINKTYPE_USB_FREEBSD 186) with
a USB Bluetooth adapter (class 0xE0/0x01/0x01 in the device descriptor) and
HCI ACL data sent on bulk endpoint 2:

 - frames 4-5: an ACL packet split over two records (control);
 - frames 6-7: the same packet split over two records, the first one
   after a complete packet in the same record;
 - frames 8-9: an HCI event split over two records on the interrupt
   endpoint, the first one after a complete event in the same record.

bthci_acl and bthci_evt replace the packet addresses with "host" and
"controller", which the reassembly keys on, so the second packet used
not to be found by its continuation.  Synthetic data only.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

FB_SUBMIT, FB_COMPLETE = 0, 1
FB_CTRL, FB_BULK, FB_INT = 0, 2, 3
FD = 4


def usbpf(bus, addr, urbtype, xtype, ep, frames, status=0):
    body = []
    for f in frames:
        if f is None:
            body.append(struct.pack('<II', 0, 0))
        else:
            body.append(struct.pack('<II', len(f), 2 | (1 if ep & 0x80 else 0)))
            body.append(f + b'\0' * ((-len(f)) % 4))
    body = b''.join(body)
    hdr = struct.pack('<IIBBBBIIIIIII', 128 + len(body), bus, addr, 0, urbtype, xtype,
                      0, status, 0, 0, len(frames), 0, 0)
    hdr += struct.pack('<B', ep) + b'\0\0\0' + struct.pack('<B', 3)
    hdr += b'\0' * (128 - len(hdr))
    return hdr + body


def evt(code, params=b''):
    return struct.pack('<BB', code, len(params)) + params


def acl(handle, data, pb=2):
    return struct.pack('<HH', handle | (pb << 12), len(data)) + data


def l2cap(cid, payload):
    return struct.pack('<HH', len(payload), cid) + payload


BDADDR = bytes([2, 0, 0, 0, 0, 1])
DEVDESC = struct.pack('<BBHBBBBHHHBBBB', 18, 1, 0x0200, 0xe0, 0x01, 0x01, 64,
                      0x1234, 0x5678, 0x0112, 1, 2, 3, 1)
CONN = evt(0x03, struct.pack('<BH', 0, 0x0001) + BDADDR + bytes([1, 0]))


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    frames = [
        # device descriptor request and reply, then a connection event
        usbpf(1, FD, FB_SUBMIT, FB_CTRL, 0x80, [struct.pack('<BBHHH', 0x80, 6, 0x0100, 0, 18)],
              status=0x80 | 0x100),
        usbpf(1, FD, FB_COMPLETE, FB_CTRL, 0x80, [None, DEVDESC], status=0x80),
        usbpf(1, FD, FB_COMPLETE, FB_INT, 0x81, [CONN]),
    ]
    b = acl(1, l2cap(0x0040, bytes(range(80))))
    c = acl(1, l2cap(0x0040, b'complete'))
    frames.append(usbpf(1, FD, FB_SUBMIT, FB_BULK, 0x02, [b[:20]]))
    frames.append(usbpf(1, FD, FB_SUBMIT, FB_BULK, 0x02, [b[20:]]))
    frames.append(usbpf(1, FD, FB_SUBMIT, FB_BULK, 0x02, [c, b[:20]]))
    frames.append(usbpf(1, FD, FB_SUBMIT, FB_BULK, 0x02, [b[20:]]))
    e = evt(0x0e, bytes([1, 0x03, 0x0c, 0]) + bytes(20))
    frames.append(usbpf(1, FD, FB_COMPLETE, FB_INT, 0x81, [e, e[:10]]))
    frames.append(usbpf(1, FD, FB_COMPLETE, FB_INT, 0x81, [e[10:]]))
    capgen.write_pcapng(os.path.join(outdir, 'hci_usb-reasm-addr.pcapng'), frames, linktype=186)


if __name__ == '__main__':
    main()
