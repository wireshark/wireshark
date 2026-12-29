#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""NVMe-MI (packet-nvme-mi.c) base tests: which request a response belongs to.
group_nvme_mi_deep.py has the other tests, and describes the captures.
"""

from functools import partial

import dissection_helpers as helpers
import pytest
from dissection_helpers import FRAME_LINKS, column

pytestmark = [pytest.mark.nvme_mctp, pytest.mark.affected_by(*helpers.AFFECTED_BY)]

section = partial(helpers.section, links=FRAME_LINKS)
at = partial(helpers.at, links=FRAME_LINKS)


@pytest.mark.parametrize('capture', ('nvme-mi-transactions.pcapng', 'nvme-mi-types.pcapng'))
def test_no_exceptions_and_passes_match(assert_pass_parity, fields_table, capture):
    t = fields_table(capture, ('_ws.malformed.expert', '_ws.dissector_bug'))
    assert column(t, '_ws.malformed.expert') == column(t, '_ws.dissector_bug') == {}
    assert_pass_parity(capture)


class TestNvmeMiReqResp:
    """MPR handling and concurrent CSI slots."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 2

    def test_links(self, fields_table):
        t = section(fields_table(self.FILE, ('nvme-mi.response_in', 'nvme-mi.response_to',
                                     'nvme-mi.response_is_mpr', 'nvme-mi.response_time'),
                         two_pass=True), self.SPAN)
        # The MPR (F5) links to F3 but does not close it; F7 does.
        assert {n: (r['nvme-mi.response_in'], r['nvme-mi.response_to']) for n, r in t.items()} == {
            1: ('2', ''), 2: ('', '1'), 3: ('7', ''), 4: ('6', ''), 5: ('', '3'),
            6: ('', '4'), 7: ('', '3')}
        assert list(column(t, 'nvme-mi.response_is_mpr')) == [5]
        assert list(column(t, 'nvme-mi.response_time')) == [2, 5, 6, 7]

    def test_decode(self, assert_frames_match):
        # The Admin opcode is carried to both responses.
        assert_frames_match(self.FILE, at(self.SPAN, [
            (3, 'nvme-mi.admin.opcode == 0x06'),
            (5, 'nvme-mi.admin.opcode == 0x06'),
            (7, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.cqe_dw0 == 0xABCD1234'),
        ]))


class TestNvmeMiMctpBridge:
    """Conversation keys over MCTP-over-SMBus carry the physical pair, EIDs and tag."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 3

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # Each response recovers its own endpoint's opcode.
            (3, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.cqe_dw0 == 0xAAAA000A'),
            (4, 'nvme-mi.admin.opcode == 0x02 && nvme-mi.admin.cqe_dw0 == 0xBBBB000B'),
            (8, 'nvme-mi.mi.opcode == 0x01 && !nvme-mi.mi.orphan_response'),
            (10, 'nvme-mi.mi.opcode == 0x04'),
            (11, '!nvme-mi.req_superseded && nvme-mi.mi.opcode == 0x01'),
            (12, 'nvme-mi.response_to == 11 && nvme-mi.mi.opcode == 0x01'),
        ]))

    def test_links(self, fields_table):
        """The null-destination retry drops the device EID only, never the physical pair."""
        t = section(fields_table(self.FILE, (
            'frame.protocols', 'nvme-mi.response_to', 'nvme-mi.response_in',
            'nvme-mi.req_superseded', 'nvme-mi.mi.orphan_response',
            'nvme-mi.admin.orphan_response'), two_pass=True), self.SPAN)
        assert 'mctp.smbus' in t[1]['frame.protocols']
        pairs = {1: 3, 2: 4, 5: 6, 7: 8, 9: 10, 11: 12}
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == {
            rsp: req for req, rsp in pairs.items()}
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == pairs
        for field in ('nvme-mi.req_superseded', 'nvme-mi.mi.orphan_response',
                      'nvme-mi.admin.orphan_response'):
            assert column(t, field) == {}, field
