#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""MCTP transport (packet-mctp.c) base tests: message assembly (DSP0236 8.6-8.9)
and its ingress scope.  group_mctp_deep.py has the other tests, and describes
the capture.
"""

import pytest
from dissection_helpers import AFFECTED_BY, at, column, frames_with, section

pytestmark = [pytest.mark.nvme_mctp, pytest.mark.affected_by(*AFFECTED_BY)]

CAPTURE = 'mctp-transport.pcapng'
# The sections of mctp-transport.pcapng, as (first, last) frame numbers.
REASSEMBLY = (1, 33)
INGRESS_SCOPE = (168, 179)


def test_no_exceptions_and_passes_match(assert_pass_parity, fields_table):
    errors = ('_ws.malformed.expert', '_ws.dissector_bug')
    assert frames_with(fields_table(CAPTURE, errors), *errors) == []
    assert_pass_parity(CAPTURE)


def test_live_revisits_match_file(assert_live_parity):
    assert_live_parity(CAPTURE)


class TestMctpReassembly:
    """Message assembly against DSP0236 8.6-8.9, with Null EID termini told apart by address."""

    EXPERTS = ('mctp.assembly.orphan', 'mctp.assembly.restarted', 'mctp.assembly.seq_gap',
               'mctp.tu.mismatch')
    FIELDS = EXPERTS + ('_ws.expert', 'frame.protocols', 'mctp.msg.type',
                        'mctp.reassembled.length', 'data.data', 'data.len', '_ws.col.info')

    def test_ordinary_message_reassembles(self, fields_table, assert_frames_match):
        t = section(fields_table(CAPTURE, ('mctp',)), REASSEMBLY)
        assert frames_with(t, 'mctp') == list(range(1, 34))
        assert_frames_match(CAPTURE, [
            (1, 'mctp.flags.som == 1 && mctp.flags.eom == 0'),
            (2, ('mctp.reassembled.length == 7'
                 ' && mctp.reassembled.data == 04:11:22:33:44:55:66'
                 ' && mctp.msg.type == 0x04 && nvme-mi')),
        ])

    def test_orphan_packets_are_dropped(self, assert_frames_match):
        """8.7: a continuation packet with no assembly in progress is dropped
        and starts nothing; its header is still shown, with the reason."""
        assert_frames_match(CAPTURE, [
            (3, ('mctp.flags.som == 0 && mctp.flags.eom == 1'
                 ' && mctp.assembly.orphan && mctp.tag == 0x0a && mctp.src == 65'
                 ' && !mctp.msg.type && !mctp.reassembled.length'
                 ' && !nvme-mi && !nvme-mi.admin.prohibited_opcode')),
            (4, ('mctp.flags.som == 0 && mctp.flags.eom == 0'
                 ' && mctp.assembly.orphan && mctp.tag == 0x0b && mctp.src == 66'
                 ' && !mctp.msg.type && !nvme-mi')),
            (11, '!mctp.reassembled.length && !mctp.msg.type && !nvme-mi'),
        ])

    def test_new_start_terminates_the_assembly(self, assert_frames_match):
        """8.9: a start packet on a terminus with an assembly in progress drops
        that assembly and begins a new one, even as a single-packet message."""
        assert_frames_match(CAPTURE, [
            (5, 'mctp.flags.som == 1 && !mctp.assembly.restarted'),
            (6, 'mctp.flags.som == 1 && mctp.assembly.restarted'),
            (7, ('mctp.reassembled.length == 5 && mctp.reassembled.data == 04:22:22:33:33'
                 ' && !nvme-mi.admin.prohibited_opcode')),
            (8, 'mctp.flags.som == 1 && !mctp.assembly.restarted'),
            (9, ('mctp.flags.som == 1 && mctp.flags.eom == 1 && mctp.assembly.restarted'
                 ' && mctpc.command == 0x02 && mctpc.rq == 1')),
            (10, '!mctp.reassembled.length && !mctp.msg.type && !nvme-mi'),
        ])

    def test_sequence_numbers(self, assert_frames_match):
        """8.9: a non-start packet whose sequence number is not a modulo-4
        increment drops the assembly; the 3 -> 0 wrap is in sequence."""
        assert_frames_match(CAPTURE, [
            (12, 'mctp.flags.som == 1 && mctp.seq == 0 && !mctp.assembly.seq_gap'),
            (13, ('mctp.seq == 3 && mctp.assembly.seq_gap'
                  ' && !mctp.reassembled.length && !mctp.msg.type'
                  ' && !nvme-mi && !nvme-mi.admin.prohibited_opcode')),
            (15, ('mctp.flags.som == 0 && mctp.flags.eom == 0'
                  ' && mctp.assembly.seq_gap')),
            (16, ('mctp.assembly.orphan && !mctp.assembly.seq_gap'
                  ' && !mctp.reassembled.length && !mctp.msg.type')),
            (17, 'mctp.seq == 3 && !mctp.assembly.seq_gap'),
            (18, 'mctp.seq == 0 && !mctp.assembly.seq_gap'),
            (19, ('mctp.seq == 1 && !mctp.assembly.seq_gap'
                  ' && mctp.reassembled.length == 7'
                  ' && mctp.reassembled.data == 0a:77:77:88:88:99:99'
                  ' && mctp.msg.type == 0x0a')),
            (20, 'mctp.seq == 2 && !mctp.assembly.seq_gap'),
            (21, ('mctp.seq == 2 && mctp.assembly.seq_gap'
                  ' && !mctp.reassembled.length && !mctp.msg.type && !nvme-mi')),
        ])

    def test_null_eid_termini(self, assert_frames_match):
        """Endpoints without an EID are told apart by physical address (8.3 Table 2)."""
        assert_frames_match(CAPTURE, [
            (22, 'mctp.flags.som == 1 && !mctp.assembly.restarted'),
            (23, 'mctp.flags.som == 1 && !mctp.assembly.restarted'),
            (24, ('mctp.smbus.src_addr == 0x40 && mctp.src == 0 && mctp.dst == 0'
                  ' && mctp.tag == 0x0d && mctp.reassembled.length == 5'
                  ' && mctp.reassembled.data == 0a:aa:aa:a1:a1')),
            (25, ('mctp.smbus.src_addr == 0x41 && mctp.src == 0 && mctp.dst == 0'
                  ' && mctp.tag == 0x0d && mctp.reassembled.length == 5'
                  ' && mctp.reassembled.data == 0a:bb:bb:b1:b1'
                  ' && mctp.flags.eom == 1 && !mctp.assembly.orphan')),
            (28, ('mctp.smbus.dst_addr == 0x40 && mctp.src == 8 && mctp.dst == 0'
                  ' && mctp.tag == 0x0c && mctp.reassembled.data == 0a:c0:c0:c1:c1')),
            (29, ('mctp.smbus.dst_addr == 0x41 && mctp.src == 8 && mctp.dst == 0'
                  ' && mctp.tag == 0x0c && mctp.reassembled.data == 0a:d0:d0:d1:d1')),
            (30, '!mctp.smbus && mctp.src == 0 && !mctp.assembly.restarted'),
            (31, '!mctp.smbus && mctp.src == 72 && !mctp.assembly.restarted'),
            (32, ('mctp.src == 0 && mctp.reassembled.length == 5'
                  ' && mctp.reassembled.data == 0a:e0:e0:e1:e1')),
            (33, ('mctp.src == 72 && mctp.reassembled.length == 5'
                  ' && mctp.reassembled.data == 0a:f0:f0:f1:f1')),
        ])

    def test_payload_dispatch(self, fields_table):
        """Bytes after the type byte of a complete message nobody claims (0Ah)
        go to the data dissector; a claimed message (F2) is not rendered
        twice; a dropped packet's bytes are shown as data and nothing more."""
        t = section(fields_table(CAPTURE, self.FIELDS), REASSEMBLY)
        assert (t[19]['mctp.msg.type'], t[19]['data.data'], t[19]['data.len']) == (
            '0x0a', '777788889999', '6')
        complete = [n for n, row in t.items()
                    if row['mctp.reassembled.length'] and row['mctp.msg.type'] == '0x0a']
        assert complete
        assert [n for n, row in t.items()
                if row['data.data'] and row['mctp.msg.type'] == '0x0a'] == complete
        assert ',' not in t[2]['data.data']
        dropped = {n: row['data.data'] for n, row in t.items()
                   if row['mctp.assembly.orphan'] or row['mctp.assembly.seq_gap']}
        assert dropped == {3: '041111042222', 4: '04aabb', 10: '8888', 11: 'ccdd',
                           13: '2222', 15: '5555', 16: '6666', 21: 'bbbb'}
        for n in dropped:
            assert t[n]['frame.protocols'] == 'sll:mctp:data', n
            assert not t[n]['mctp.msg.type'] and not t[n]['mctp.reassembled.length'], n


class TestMctpIngressScope:
    """The assembly key carries the ingress scope (DSP0236 3)."""

    FILE = CAPTURE
    FIELDS = ('frame.interface_id', 'i2c.bus', 'mctp', 'mctp.reassembled.length')

    def test_scope_separates_assemblies(self, fields_table, assert_frames_match):
        t = section(fields_table(self.FILE, self.FIELDS), INGRESS_SCOPE)
        assert [row['frame.interface_id'] for row in t.values()] == [
            '0', '1', '1', '0', '2', '3', '2', '3', '0', '0', '1', '0']
        assert list(column(t, 'i2c.bus').values()) == ['0', '4', '4', '0', '0', '0', '4', '0']
        assert {n: row['frame.interface_id'] for n, row in t.items()
                if row['mctp'] and int(row['frame.interface_id']) >= 2} == {
            5: '2', 6: '3', 7: '2', 8: '3'}
        assert {n: (row['mctp.reassembled.length'], row['frame.interface_id'])
                for n, row in t.items() if row['mctp.reassembled.length']} == {
            7: ('20', '2'), 8: ('20', '3')}
        assert_frames_match(self.FILE, at(INGRESS_SCOPE, [
            (7, 'mctp.fragment == 5 && mctp.fragment == 7 && mctp.fragment.count == 2'),
            (8, 'mctp.fragment == 6 && mctp.fragment == 8 && mctp.fragment.count == 2'),
        ], ('mctp.fragment',)))
