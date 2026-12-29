#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""NVMe/TCP (packet-nvme-tcp.c) and core NVMe (packet-nvme.c) base tests: PDU
framing across segments, and which command a completion belongs to.
group_nvme_deep.py has the other tests, and describes the captures.
"""

import pytest
from dissection_helpers import AFFECTED_BY, column, frame_in, frames_with, pick, section

pytestmark = [
    pytest.mark.nvme_mctp,
    pytest.mark.affected_by(*AFFECTED_BY, 'epan/dissectors/packet-tcp.c',
                            'epan/dissectors/packet-tls*'),
]

ADMIN = 'nvme-tcp-admin.pcapng'


def test_no_exceptions_and_passes_match(assert_pass_parity, fields_table):
    t = fields_table(ADMIN, ('_ws.malformed.expert', '_ws.dissector_bug'))
    assert frames_with(t, '_ws.dissector_bug') == []
    assert frames_with(t, '_ws.malformed.expert') == []
    assert_pass_parity(ADMIN)


class TestNvmeCoreTcpC2hSuccess:
    """A C2HData with SUCCESS and LAST_PDU completes its command (NVMe/TCP 1.3 Figure 33)."""

    CAPTURE = ADMIN
    SECTION = 17
    FIELDS = ('nvme-tcp.cmd_pkt', 'nvme-tcp.unknown_data', 'nvme.cmd.identify.ctrl.vid',
              'nvme.data.tr0', 'nvme.cqe_pkt', 'nvme.cmd_pkt')

    def test_success_completes_the_command(self, fields_table):
        t = section(fields_table(self.CAPTURE, self.FIELDS, two_pass=True), self.SPAN)
        assert list(column(t, 'nvme-tcp.unknown_data')) == [5, 6]
        assert column(t, 'nvme-tcp.cmd_pkt') == {
            2: str(frame_in(self.SPAN, 1)), 4: str(frame_in(self.SPAN, 3)),
            8: str(frame_in(self.SPAN, 7))}
        assert column(t, 'nvme.cmd.identify.ctrl.vid') == {
            2: '0x1b36', 4: '0x1b36', 8: '0x1b36'}
        assert column(t, 'nvme.cmd_pkt') == {9: str(frame_in(self.SPAN, 7))}
        assert {n: pick(t[n], 'nvme.data.tr0', 'nvme.cqe_pkt') for n in (1, 3, 7)} == {
            n: (str(frame_in(self.SPAN, data)), str(frame_in(self.SPAN, cqe)))
            for n, data, cqe in ((1, 2, 2), (3, 4, 4), (7, 8, 9))}


class TestNvmeCoreTcpMidstreamStart:
    """A capture starting mid-PDU is not framed from a garbage PLEN (NVMe/TCP 1.3 Figures 26-37)."""

    CAPTURE = ADMIN
    SECTION = 19
    FIELDS = ('nvme-tcp.type', 'nvme.cmd_pkt', 'nvme.cqe_pkt',
              'tls.record.content_type')

    def test_resynchronises_on_a_pdu_start(self, fields_table):
        t = section(fields_table(self.CAPTURE, self.FIELDS, two_pass=True), self.SPAN)
        assert column(t, 'nvme-tcp.type') == {2: '4', 3: '5'}
        assert column(t, 'nvme.cmd_pkt') == {3: str(frame_in(self.SPAN, 2))}
        assert column(t, 'tls.record.content_type') == {5: '23'}
        assert column(t, 'nvme.cqe_pkt') == {2: str(frame_in(self.SPAN, 3))}


class TestNvmeCoreTcpSharedCidFrame:
    """A completion and a new command with the same CID in one frame keep their own commands."""

    CAPTURE = ADMIN
    SECTION = 26
    FIELDS = ('nvme-tcp.type', 'nvme.cmd_pkt', 'nvme.cqe_pkt', 'nvme.cmd_latency',
              'nvme-tcp.unknown_data', '_ws.col.info')

    def test_completion_and_command_keep_their_own(self, fields_table):
        t = section(fields_table(self.CAPTURE, self.FIELDS, two_pass=True), self.SPAN)
        assert sorted(t) == [1, 2, 3]
        assert column(t, 'nvme-tcp.unknown_data') == {}
        assert column(t, 'nvme-tcp.type') == {1: '4', 2: '5,4', 3: '5'}
        assert column(t, 'nvme.cmd_pkt') == {
            2: str(frame_in(self.SPAN, 1)), 3: str(frame_in(self.SPAN, 2))}
        assert column(t, 'nvme.cmd_latency') == {2: '1', 3: '1'}
        assert 'CQE for Get Features' in t[2]['_ws.col.info']
        assert column(t, 'nvme.cqe_pkt') == {
            1: str(frame_in(self.SPAN, 2)), 2: str(frame_in(self.SPAN, 3))}


class TestNvmeCoreTcpSplitHeader:
    """A CapsuleResp header split after a C2HData is joined to the next segment."""

    CAPTURE = 'nvme-tcp-data-ends.pcapng'
    SECTION = 3
    LINKS = ('nvme.cmd_pkt', 'nvme.cqe_pkt')
    FIELDS = ('nvme-tcp.type', 'nvme.cmd_pkt', 'nvme.cqe_pkt',
              '_ws.malformed.expert', '_ws.dissector_bug')

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_split_header_after_reassembly(self, fields_table, two_pass):
        t = section(fields_table(self.CAPTURE, self.FIELDS, two_pass=two_pass),
                    self.SPAN, self.LINKS)
        assert sorted(t) == list(range(1, 6))
        assert column(t, '_ws.dissector_bug') == {}
        assert column(t, '_ws.malformed.expert') == {}
        assert column(t, 'nvme-tcp.type') == {1: '4', 4: '7', 5: '5'}
        assert column(t, 'nvme.cmd_pkt') == {5: '1'}
        if two_pass:
            assert column(t, 'nvme.cqe_pkt') == {1: '5'}
