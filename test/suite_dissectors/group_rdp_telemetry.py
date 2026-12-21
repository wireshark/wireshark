# Wireshark tests for the RDP Telemetry virtual channel.
# SPDX-License-Identifier: GPL-2.0-or-later

import pytest
from change_select import TSHARK

pytestmark = pytest.mark.affected_by(
    'epan/dissectors/packet-rdp*',
    'test/captures/rdp_telemetry*',
    TSHARK,
)

CAPTURE = 'rdp_telemetry.pcapng.gz'


@pytest.mark.parametrize('two_pass', [False, True])
def test_telemetry_timings(tshark_fields, two_pass):
    """Only complete client reports carry timings, including reassembled and ZGFX data."""
    fields = ('frame.number', '_ws.col.protocol', 'rdp_telemetry.id', 'rdp_telemetry.length',
              'rdp_telemetry.prompt', 'rdp_telemetry.prompt_done', 'rdp_telemetry.graphics_opened',
              'rdp_telemetry.first_graphics')
    rows = tshark_fields(CAPTURE, 'rdp_telemetry.prompt', fields, two_pass=two_pass)
    assert rows.splitlines() == [
        '16\tRDPET\t0x01\t18\t37\t1200\t1450\t1682',
        '17\tRDPET\t0x01\t18\t0\t0\t260\t312',
        '19\tRDPET\t0x01\t18\t37\t1200\t1450\t1682',
        '20\tRDPET\t0x01\t18\t0\t0\t260\t312',
        '29\tRDPET\t0x01\t18\t0\t0\t70000\t4294967295',
    ]


@pytest.mark.parametrize('two_pass', [False, True])
def test_telemetry_direction_and_errors(assert_frames_match, two_pass):
    """Keep reverse traffic and partial fragments out of the Telemetry dissector."""
    assert_frames_match(CAPTURE, [
        (18, 'rdp_drdynvc.data && !rdp_telemetry'),
        (21, 'rdp_drdynvc.data && !rdp_telemetry'),
        (22, 'rdp_drdynvc.data && !rdp_telemetry'),
        (23, 'rdp_telemetry.invalid_length && !rdp_telemetry.length'),
        (24, 'rdp_telemetry.invalid_length && rdp_telemetry.length == 18'),
        (25, 'rdp_telemetry.invalid_length && rdp_telemetry.length == 18'),
        (26, 'rdp_telemetry.invalid_length && rdp_telemetry.length == 16'),
        (27, 'rdp_telemetry.invalid_length && rdp_telemetry.length == 16'),
        (28, 'rdp_telemetry.unknown_id && rdp_telemetry.data == aa:bb'),
    ], two_pass=two_pass)


def test_telemetry_malformed(tshark_fields):
    """An unknown message ID alone is not a malformed packet."""
    assert tshark_fields(CAPTURE, '_ws.malformed').splitlines() == ['23', '24', '25', '26', '27']
