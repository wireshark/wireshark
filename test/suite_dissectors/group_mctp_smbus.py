#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""MCTP over SMBus/I2C (packet-mctp-smbus.c) base tests: message assembly with
bad PECs and timeouts.  group_mctp_smbus_deep.py has the other tests.
"""

import pytest
from dissection_helpers import AFFECTED_BY, column, frame_in, frames_with, section

pytestmark = [pytest.mark.nvme_mctp, pytest.mark.affected_by(*AFFECTED_BY)]

CAPTURE = 'mctp-smbus.pcapng'


def test_no_exceptions_and_passes_match(assert_pass_parity, fields_table):
    t = fields_table(CAPTURE, ('_ws.malformed.expert', '_ws.dissector_bug'))
    assert frames_with(t, '_ws.dissector_bug') == []
    # A Table 25 list that is cut short.
    assert frames_with(t, '_ws.malformed.expert') == [33]
    assert_pass_parity(CAPTURE)


class TestMctpSmbusReassembly:
    FILE = CAPTURE
    SECTION = 10
    FIELDS = ('mctp.smbus.pec_bad', 'mctp.physical_layer_drop',
              'mctp.assembly.restarted', 'mctp.assembly.seq_gap',
              'mctp.assembly.timeout',
              'mctp.reassembled.length', 'mctp.reassembled.data',
              'mctp.msg.type', 'mctpc', '_ws.expert.message')

    def test_bad_pec_does_not_mutate_reassembly(self, fields_table):
        t = section(fields_table(self.FILE, self.FIELDS), self.SPAN)
        assert list(column(t, 'mctp.smbus.pec_bad')) == [2, 5, 9]
        assert list(column(t, 'mctp.physical_layer_drop')) == [2, 5, 9]
        assert t[4]['mctp.reassembled.length'] == '132'
        assert not t[6]['mctp.assembly.restarted']
        assert t[7]['mctp.reassembled.length'] == '68'
        assert t[9]['mctp.msg.type'] and not t[9]['mctpc']
        assert not t[9]['mctp.reassembled.length']
        assert t[10]['mctp.reassembled.length'] == '68'
        assert not t[16]['mctp.physical_layer_drop']
        assert t[17]['mctp.reassembled.length'] == '68'

    def test_bad_pec_preference_can_restore_legacy_assembly(self, fields_table):
        t = section(fields_table(self.FILE, self.FIELDS,
                                 prefs={'mctp.smbus.drop_bad_pec': 'FALSE'}), self.SPAN)
        assert not column(t, 'mctp.physical_layer_drop')
        assert list(column(t, 'mctp.assembly.seq_gap')) == [3, 10]
        assert not t[4]['mctp.reassembled.length']
        assert t[6]['mctp.assembly.restarted']
        assert t[9]['mctp.assembly.restarted']
        assert t[7]['mctp.reassembled.length'] == '68'

    def test_timeout_diagnosis_and_optional_drop(self, fields_table):
        """Only capture timestamps are available, so the gap is reduced by
        the larger packet's worst-case bus time, 250 us per byte (DSP0237
        Table 8 PT1a/PT1b), before it is compared with DSP0237 Table 9's
        MT3a: F12's 119 ms gap leaves about 100.75 ms, F19's 118.25 ms
        exactly 100 ms, F21's 160 ms after a 254-byte packet about 95.25 ms
        and F22's 170 ms about 105.25 ms."""
        t = section(fields_table(self.FILE, self.FIELDS), self.SPAN)
        assert sorted(t) == list(range(1, 23))
        assert list(column(t, 'mctp.assembly.timeout')) == [12, 14, 22]
        assert t[12]['mctp.reassembled.length'] == '68'
        assert ('Capture-timestamp gap of 119 ms (about 101 ms after an estimated'
                ' 19 ms of worst-case DSP0237 PT1a/PT1b bus time) exceeds the 100 ms'
                ' inter-packet limit (DSP0237 MT3a') in t[12]['_ws.expert.message']
        assert 'gap of 170 ms (about 106 ms after an estimated 65 ms' in \
            t[22]['_ws.expert.message']
        assert not t[21]['mctp.assembly.timeout']
        assert t[22]['mctp.reassembled.length'] == '504'
        assert t[14]['mctp.assembly.timeout']
        assert not t[14]['mctp.assembly.restarted']
        # DSP0236 8.9: the SOM's timeout belongs to the abandoned assembly.
        assert (
            'Previous message assembly on this terminus timed out and was dropped'
            f' (DSP0236 8.9): gap of 200 ms since frame {frame_in(self.SPAN, 13)},'
            ' about 182 ms after an'
            ' estimated 19 ms of bus time, exceeds the 100 ms limit (DSP0237'
            ' MT3a)'
        ) in t[14]['_ws.expert.message']
        assert 'Previous message assembly' not in t[12]['_ws.expert.message']
        assert t[15]['mctp.reassembled.length'] == '68'
        two = section(fields_table(self.FILE, self.FIELDS, two_pass=True), self.SPAN)
        assert two[14]['_ws.expert.message'] == t[14]['_ws.expert.message']
        assert not t[19]['mctp.assembly.timeout']
        assert t[19]['mctp.reassembled.length'] == '68'

        dropped = section(fields_table(
            self.FILE, self.FIELDS,
            prefs={'mctp.drop_timed_out_assembly': 'TRUE'}), self.SPAN)
        assert dropped[12]['mctp.assembly.timeout']
        assert not dropped[12]['mctp.reassembled.length']
        assert dropped[14]['mctp.assembly.timeout']
        assert not dropped[14]['mctp.assembly.restarted']
        assert dropped[15]['mctp.reassembled.length'] == '68'
        assert not dropped[19]['mctp.assembly.timeout']
        assert dropped[19]['mctp.reassembled.length'] == '68'
        assert list(column(dropped, 'mctp.assembly.timeout')) == [12, 14, 22]
        assert not dropped[21]['mctp.assembly.timeout']
        assert not dropped[22]['mctp.reassembled.length']
