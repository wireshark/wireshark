# Wireshark tests for the RDP Display Control virtual channel.
# SPDX-License-Identifier: GPL-2.0-or-later

import pytest
from change_select import TSHARK

pytestmark = pytest.mark.affected_by(
    'epan/dissectors/packet-rdp*',
    'test/captures/rdp_edisp*',
    TSHARK,
)

CAPTURE = 'rdp_edisp.pcapng.gz'


@pytest.mark.parametrize('two_pass', [False, True])
def test_edisp_capabilities(tshark_fields, two_pass):
    """Ordinary DATA and ZGFX-encoded DATA_COMPRESSED carry the same capabilities."""
    rows = tshark_fields(CAPTURE, 'rdp_edisp.type == 5',
                         ('frame.number', '_ws.col.protocol', 'rdp_edisp.length', 'rdp_edisp.max_monitors',
                          'rdp_edisp.area_factor_a', 'rdp_edisp.area_factor_b'), two_pass=two_pass)
    assert rows.splitlines() == [
        '16\tRDPEDISP\t20\t4\t8192\t8192',
        # The length field is visible even when the body is too short.
        '22\tRDPEDISP\t20\t\t\t',
        '23\tRDPEDISP\t12\t\t\t',
        '29\tRDPEDISP\t20\t4\t8192\t8192',
    ]


@pytest.mark.parametrize('two_pass', [False, True])
def test_edisp_layout(tshark_fields, two_pass):
    """A complete DATA_FIRST, a layout split inside a monitor definition and
    ordinary DATA after the malformed messages."""
    fields = ('frame.number', 'rdp_edisp.layout_size', 'rdp_edisp.num_monitors',
              'rdp_edisp.monitor.primary', 'rdp_edisp.monitor.left', 'rdp_edisp.monitor.top',
              'rdp_edisp.monitor.width', 'rdp_edisp.monitor.height',
              'rdp_edisp.monitor.physical_width', 'rdp_edisp.monitor.physical_height',
              'rdp_edisp.monitor.orientation', 'rdp_edisp.monitor.desktop_scale',
              'rdp_edisp.monitor.device_scale')
    rows = tshark_fields(CAPTURE, 'rdp_edisp.type == 2 && rdp_edisp.monitor.width',
                         fields, two_pass=two_pass)
    single = '40\t1\tTrue\t0\t0\t1920\t1080\t510\t287\t0\t125\t100'
    assert rows.splitlines() == [
        '17\t' + single,
        '19\t40\t2\tTrue,False\t0,-1080\t0,-240\t1920,1080\t1080,1920\t510,285\t287,508\t0,90\t125,150\t100,140',
        '28\t' + single,
    ]


def test_edisp_unknown(tshark_fields):
    """Keep the payload of unknown message types visible."""
    rows = tshark_fields(CAPTURE, 'rdp_edisp.type == 0x99', ('frame.number', 'rdp_edisp.data'))
    assert rows.splitlines() == ['20\t03000000']


@pytest.mark.parametrize(('dfilter', 'frames'), [
    ('rdp_edisp.invalid_length', [21, 22, 23, 24]),
    ('rdp_edisp.invalid_layout_size', [25]),
    ('rdp_edisp.invalid_num_monitors', [26, 27]),
    ('_ws.malformed', [21, 22, 23, 24, 25, 26, 27]),
])
def test_edisp_invalid(tshark_fields, dfilter, frames):
    """Check short headers, inconsistent lengths, bad entry size, excessive count and a partial entry."""
    assert [int(n) for n in tshark_fields(CAPTURE, dfilter).splitlines()] == frames
