# Wireshark tests for the RDP Audio Input Redirection virtual channel.
# SPDX-License-Identifier: GPL-2.0-or-later

import pytest
from change_select import TSHARK

pytestmark = pytest.mark.affected_by(
    'epan/dissectors/packet-rdp*',
    'test/captures/rdp_audin*',
    TSHARK,
)

CAPTURE = 'rdp_audin.pcapng.gz'


@pytest.mark.parametrize('two_pass', [False, True])
def test_audin_formats(tshark_fields, two_pass):
    """The GSM extension belongs to the first format. Only the client sends a size."""
    fields = ('frame.number', '_ws.col.protocol', 'rdp_audin.num_formats', 'rdp_audin.reserved',
              'rdp_audin.formats_size', 'rdp_audin.format_tag', 'rdp_audin.channels', 'rdp_audin.sample_rate',
              'rdp_audin.extra_size', 'rdp_audin.format_data', 'rdp_audin.extra_data')
    rows = tshark_fields(CAPTURE, 'rdp_audin.id == 2 && !_ws.malformed', fields, two_pass=two_pass)
    assert rows.splitlines() == [
        '18\tRDPEAI\t2\tffffffff\t\t0x0031,0x0001\t1,2\t8000,44100\t2,0\t4001\t',
        '20\tRDPEAI\t2\t\t47\t0x0031,0x0001\t1,2\t8000,44100\t2,0\t4001\taabb',
    ]


@pytest.mark.parametrize('two_pass', [False, True])
def test_audin_capture(assert_frames_match, two_pass):
    """Decode the reassembled Open and ZGFX-compressed audio on the negotiated channel."""
    assert_frames_match(CAPTURE, [
        (16, 'rdp_audin.version == 2'),
        (17, 'rdp_audin.version == 2'),
        (19, 'rdp_audin.id == 5'),
        (21, 'rdp_drdynvc.data && !rdp_audin'),
        (22, 'rdp_audin.frames_per_packet == 2 && rdp_audin.initial_format == 1'),
        (22, 'rdp_audin.format_tag == 0xfffe && rdp_audin.channels == 2 && rdp_audin.sample_rate == 44100'),
        (22, 'rdp_audin.avg_bytes_per_sec == 176400 && rdp_audin.block_align == 4 && rdp_audin.bits_per_sample == 16'),
        (22, 'rdp_audin.valid_bits == 16 && rdp_audin.channel_mask == 3'),
        (22, 'rdp_audin.subformat == 00000001-0000-0010-8000-00aa00389b71'),
        (23, 'rdp_audin.new_format == 1'),
        (24, 'rdp_audin.result == 0'),
        (25, 'rdp_audin.id == 5'),
        (26, 'rdp_audin.audio == 01:00:ff:ff:02:00:fe:ff'),
        (27, 'rdp_audin.new_format == 0'),
        (28, 'rdp_audin.new_format == 0'),
        (29, 'rdp_audin.result == 0x80070005'),
        (40, 'rdp_audin.format_tag == 1 && rdp_audin.extra_size == 0 && !rdp_audin.subformat'),
    ], two_pass=two_pass)


@pytest.mark.parametrize('two_pass', [False, True])
def test_audin_errors(assert_frames_match, two_pass):
    """Stop at incomplete formats and keep unknown messages separate from audio."""
    assert_frames_match(CAPTURE, [
        (30, 'rdp_audin.unknown_id && rdp_audin.data == 01:02 && !rdp_audin.audio'),
        (31, 'rdp_audin.invalid_length && !rdp_audin.version'),
        (32, 'rdp_audin.invalid_length && !rdp_audin.num_formats'),
        (33, 'rdp_audin.invalid_num_formats && !rdp_audin.format_tag'),
        (34, 'rdp_audin.invalid_length && !rdp_audin.format_data'),
        (35, 'rdp_audin.invalid_length && rdp_audin.formats_size == 28'),
        (36, 'rdp_audin.invalid_length && !rdp_audin.format_tag'),
        (37, 'rdp_audin.invalid_length && !rdp_audin.subformat'),
        (38, 'rdp_audin.invalid_length && !rdp_audin.subformat'),
        (39, 'rdp_audin.invalid_length'),
    ], two_pass=two_pass)


def test_audin_malformed(tshark_fields):
    """An unknown ID or unsuccessful Open Reply is not a malformed packet."""
    assert tshark_fields(CAPTURE, '_ws.malformed').splitlines() == [str(n) for n in range(31, 40)]
