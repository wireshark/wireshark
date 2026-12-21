#!/usr/bin/env python3
# Generates test/captures/rdp_audin.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic MS-RDPEAI session on the AUDIO_INPUT channel."""

import struct
import sys
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'shared'))

import dvclib as dvc
from rdplib import Cap, Session


def build_capture():
    cap = Cap()
    session = Session(cap, 50000, ['drdynvc'])
    cid = 7
    session.chan('drdynvc', dvc.caps_req())
    session.chan('drdynvc', dvc.caps_resp(), c2s=True)
    session.chan('drdynvc', dvc.create_req(cid, 'AUDIO_INPUT'))
    session.chan('drdynvc', dvc.create_resp(cid), c2s=True)

    def send(pdu, *, c2s=False):
        session.chan('drdynvc', dvc.data(cid, pdu), c2s=c2s)

    version = struct.pack('<BI', 1, 2)
    send(version)
    session.chan('drdynvc', dvc.data_first(cid, len(version), version), c2s=True)

    # A variable-length GSM format followed by PCM. The server's size is reserved.
    gsm = struct.pack('<HHIIHHHH', 0x31, 1, 8000, 1625, 65, 0, 2, 320)
    pcm = struct.pack('<HHIIHHH', 1, 2, 44100, 176400, 4, 16, 0)
    formats = gsm + pcm
    send(struct.pack('<BII', 2, 2, 0xffffffff) + formats)
    send(b'\x05', c2s=True)
    send(struct.pack('<BII', 2, 2, 9 + len(formats)) + formats + b'\xaa\xbb', c2s=True)

    # Split the recording format across two DRDYNVC packets.
    subtype = UUID('00000001-0000-0010-8000-00aa00389b71').bytes_le
    ext = struct.pack('<HHIIHHHHI', 0xfffe, 2, 44100, 176400, 4, 16, 22, 16, 3) + subtype
    open_pdu = struct.pack('<BII', 3, 2, 1) + ext
    session.chan('drdynvc', dvc.data_first(cid, len(open_pdu), open_pdu[:31]))
    send(open_pdu[31:])
    send(struct.pack('<BI', 7, 1), c2s=True)
    send(struct.pack('<BI', 4, 0), c2s=True)
    send(b'\x05', c2s=True)
    audio = b'\x06' + struct.pack('<4h', 1, -1, 2, -2)
    session.chan('drdynvc', dvc.data(cid, dvc.zsingle(dvc.zseg_literals(audio)), compressed=True), c2s=True)
    send(struct.pack('<BI', 7, 0))
    send(struct.pack('<BI', 7, 0), c2s=True)

    # Failure, unknown message, and malformed lengths.
    send(struct.pack('<BI', 4, 0x80070005), c2s=True)
    send(b'\xfe\x01\x02')
    send(version[:-1])
    send(b'\x02\x00')
    send(struct.pack('<BII', 2, 0xffffffff, 0) + pcm)
    send(struct.pack('<BII', 2, 1, 0) + gsm[:-1])
    send(struct.pack('<BII', 2, 1, 28) + pcm, c2s=True)
    send(open_pdu[:9])
    send(open_pdu[:-1])
    send(open_pdu[:25] + b'\x00\x00')  # Extensible format with cbSize zero
    send(b'\x05\x00', c2s=True)
    send(struct.pack('<BII', 3, 2, 1) + pcm)
    return cap


if __name__ == '__main__':
    outdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    build_capture().write(outdir / 'rdp_audin.pcapng')
