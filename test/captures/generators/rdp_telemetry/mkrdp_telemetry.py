#!/usr/bin/env python3
# Generates test/captures/rdp_telemetry.pcapng.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate a synthetic MS-RDPET session for the RDP Telemetry dissector."""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'shared'))

from dvclib import (
    caps_req,
    caps_resp,
    create_req,
    create_resp,
    data,
    data_first,
    zseg_literals,
    zsingle,
)
from rdplib import Cap, Session


def build_capture():
    cap = Cap()
    session = Session(cap, 50000, ['drdynvc'])
    cid = 7
    session.chan('drdynvc', caps_req())
    session.chan('drdynvc', caps_resp(), c2s=True)
    session.chan('drdynvc', create_req(cid, 'Microsoft::Windows::RDS::Telemetry'))
    session.chan('drdynvc', create_resp(cid), c2s=True)

    def send(pdu):
        session.chan('drdynvc', pdu, c2s=True)

    # Times are measured in milliseconds from the beginning of the connection.
    metrics = struct.pack('<BB4I', 1, 18, 37, 1200, 1450, 1682)
    no_prompt = struct.pack('<BB4I', 1, 18, 0, 0, 260, 312)
    send(data(cid, metrics))
    send(data_first(cid, len(no_prompt), no_prompt))
    send(data_first(cid, len(metrics), metrics[:7]))
    send(data(cid, metrics[7:]))
    send(data(cid, zsingle(zseg_literals(no_prompt)), compressed=True))

    # The same bytes in the reverse direction are not a client report.
    session.chan('drdynvc', data(cid, metrics))
    session.chan('drdynvc', data_first(cid, len(metrics), metrics))

    send(data(cid, metrics[:1]))                  # Incomplete header
    send(data(cid, metrics[:-1]))                 # Short body
    send(data(cid, metrics + b'\x00'))            # Excess data
    send(data(cid, b'\x01\x10' + metrics[2:]))    # Incorrect declared length
    send(data(cid, b'\x01\x10' + metrics[2:16]))  # Matching but nonstandard length
    send(data(cid, b'\x02\x04\xaa\xbb'))          # Unknown message ID
    send(data(cid, struct.pack('<BB4I', 1, 18, 0, 0, 70000, 0xffffffff)))
    return cap


if __name__ == '__main__':
    outdir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    build_capture().write(outdir / 'rdp_telemetry.pcapng')
