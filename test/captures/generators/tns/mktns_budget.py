#!/usr/bin/env python3
# Generates test/captures/tns_budgets.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build the small TNS budget capture (nothing comes from a network).

    python3 mktns_budget.py <outdir>

writes tns-budgets.pcap with three TCP streams to port 1521 (192.0.2.1 to
192.0.2.2):

- a describe of 500 columns that carry no data, followed by packets of
  one-byte TTI_RXD rows: the number of empty column items is limited per
  packet, so two packets of 100 rows are fine and a packet of 250 rows
  stops at the limit;
- a packet of 300 TTC messages of two bytes (SQLNET_LOB_FILE_DF and an
  empty DALC);
- a describe of two VARCHAR columns and rows whose first byte is the NULL
  marker 0xFF.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen

NCOLS = 500


def tns_data(body):
    """A TNS DATA packet (type 6): header, data flags, TTC body."""
    payload = b'\x00\x00' + body
    return struct.pack('!HHBBH', 8 + len(payload), 0, 6, 0, 0) + payload


def describe(ncols, max_len):
    """TTI_DCB of ncols VARCHAR columns with the given maximum data length."""
    col = bytes([0x01, 0x00, 0x00,                  # type VARCHAR, flag, precision
                 0x00]) + (b'\x01' + bytes([max_len]) if max_len else b'\x00') + bytes([
                 0x00,                              # scale, max length (ub4), max elements
                 0x00, 0x00, 0x00, 0x00,            # cont flags, type OID, version, charset
                 0x01, 0x00,                        # csform, max size
                 0x01, 0x00,                        # nulls ok, v7 name length
                 0x00, 0x00, 0x00,                  # name, schema, type name
                 0x00, 0x00])                       # position, uds flags
    return (bytes([0x10, 0x00, 0x00]) + b'\x04' + struct.pack('!I', ncols) + b'\x00' +
            col * ncols + b'\x00' * 6)


FETCH = bytes([0x03, 0x05, 0x01, 0x01, 0x01, 0x01, 0x0a])   # TTI_FUN TTI_FETCH


def build():
    frames = []
    # 1. empty columns
    f = capgen.TcpFlow(40001, 1521, checksum=True)
    frames.append(f.send(tns_data(FETCH)))
    frames.append(f.recv(tns_data(describe(NCOLS, 0))))
    frames.append(f.recv(tns_data(b'\x07' * 100)))
    frames.append(f.recv(tns_data(b'\x07' * 100)))
    frames.append(f.recv(tns_data(b'\x07' * 250)))
    # 2. many TTC messages in one packet
    f = capgen.TcpFlow(40002, 1521, checksum=True)
    frames.append(f.send(tns_data(FETCH)))
    frames.append(f.recv(tns_data(b'\x0e\x00' * 300)))
    # 3. NULL marker
    f = capgen.TcpFlow(40003, 1521, checksum=True)
    frames.append(f.send(tns_data(FETCH)))
    frames.append(f.recv(tns_data(describe(2, 10))))
    frames.append(f.recv(tns_data(b'\x07\xff\x03abc' + b'\x07\x02hi\xff')))
    return frames


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '.'
    os.makedirs(out, exist_ok=True)
    capgen.write_pcap(os.path.join(out, 'tns-budgets.pcap'), build())


if __name__ == '__main__':
    main()
