#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""MCTP transport (packet-mctp.c) tests: packet size rules (DSP0236 8.4.2, 11.6)
and header-only continuation packets.  group_mctp.py has the base tests.

Captures: mctp-transport.pcapng and mctp-version-state.pcapng
(tools/gen-mctp-test-capture.py).  mctp-transport.pcapng is eleven pcapng
sections whose generator maps number their frames from 1; the classes that
read a section use those numbers, and frame_in() converts them for tshark.

assert_frames_match ORs its cases, so each frame appears once per call with
its conditions AND'd together.
"""

from typing import ClassVar

import pytest
from dissection_helpers import (
    AFFECTED_BY,
    at,
    column,
    frame_in,
    frames_with,
    pick,
    section,
)

pytestmark = [pytest.mark.nvme_mctp, pytest.mark.deep, pytest.mark.affected_by(*AFFECTED_BY)]

CAPTURE = 'mctp-transport.pcapng'
# The sections of mctp-transport.pcapng, as (first, last) frame numbers.
SIZE = (34, 81)
EMPTY = (82, 87)
LIMITS = (88, 95)
MALFORMED = (96, 103)
SLL2 = (104, 107)
ASSEMBLY_LIMIT = (108, 137)
VDM = (138, 145)
SLL2_IFINDEX = (146, 157)
CUT = (158, 167)


SIZE_EXPERT_FRAMES = {
    'mctp.tu.mismatch': {7, 8, 11, 24, 27, 35},
    'mctp.assembly.orphan': set(),
    'mctp.assembly.restarted': {43},
    # A control message must not carry IC (DSP0236 11.1).
    'mctpc.ic_set': {6},
    # A control message fits in one 64-byte packet (DSP0236 11.6).
    'mctp.control.fragmented': {3, 5, 21, 23, 34, 38, 42, 47},
    'mctpc.oversized': {2, 4, 6, 22, 25, 35, 40, 46},
}
# F27 breaks both the minimum and the same-size rule.
SIZE_EXPERT_TWICE = {(27, 'mctp.tu.mismatch')}
SIZE_CONTROL_FRAMES = {1, 2, 4, 6, 20, 22, 25, 35, 40, 46}


class TestMctpSizeRules:
    """Packet and message sizes against DSP0236 8.4.2."""

    def test_exact_expert_census_and_multiplicity(self, fields_table):
        """One diagnostic per violated rule, including overlaps."""
        names = tuple(SIZE_EXPERT_FRAMES)
        t = section(fields_table(CAPTURE, (*names, '_ws.expert', '_ws.malformed')), SIZE)
        assert len(t) == 48
        for frame, row in t.items():
            assert pick(row, *names) == tuple(
                ('1,1' if (frame, name) in SIZE_EXPERT_TWICE else '1')
                if frame in SIZE_EXPERT_FRAMES[name] else '' for name in names), frame
        assert set(frames_with(t, '_ws.expert')) == set().union(*SIZE_EXPERT_FRAMES.values())
        assert frames_with(t, '_ws.malformed') == []

    def test_control_messages_of_every_size_decode(
            self, assert_frames_match, fields_table):
        assert_frames_match(CAPTURE, at(SIZE, [
            (1, 'frame.len == 84 && mctpc && !_ws.expert'),
            (2, 'frame.len == 90 && mctpc && mctpc.oversized && !mctp.control.fragmented'),
            (3, 'mctp.msg.type == 0 && !mctpc && mctp.control.fragmented && !mctpc.oversized'),
            (4, ('mctp.reassembled.length == 70 && mctpc && mctpc.oversized'
                ' && !mctp.control.fragmented')),
            (5, 'mctp.msg.ic == 1 && !mctpc && mctp.control.fragmented'),
            (6, 'mctp.msg.ic == 1 && mctpc'),
            (20, 'mctpc.command == 2 && !_ws.expert'),
            (21, 'mctp.control.fragmented && !mctpc'),
            (22, 'mctpc && mctpc.oversized && !mctp.control.fragmented'),
            (24, 'mctp.tu.mismatch && !mctp.msg.type'),
            (35, 'mctp.reassembled.length == 134'),
        ]))
        t = section(fields_table(CAPTURE, ('mctpc',)), SIZE)
        assert set(frames_with(t, 'mctpc')) == SIZE_CONTROL_FRAMES

    def test_size_warnings_do_not_suppress_or_change_reassembly(
            self, fields_table):
        def opaque(size):
            return bytes([0x0a]) + bytes(range(1, size))

        def control(size, ic=False):
            return bytes([0x80 if ic else 0, 0x80, 0xff]) + bytes(size - 3)

        expected = {
            4: control(70), 6: control(70, ic=True), 9: opaque(10),
            12: opaque(148), 15: opaque(132), 18: opaque(164),
            22: control(84), 25: control(138), 28: opaque(72),
            35: control(134), 37: b'\x0a' + bytes(79) + b'\x80' + bytes(69),
            40: control(70), 41: opaque(80) + bytes(70), 45: opaque(164),
        }
        t = section(fields_table(CAPTURE, (
            'mctp.reassembled.length', 'mctp.reassembled.data', 'data.data', 'data.len')), SIZE)
        assert column(t, 'mctp.reassembled.length') == {
            frame: str(len(payload)) for frame, payload in expected.items()}
        assert column(t, 'mctp.reassembled.data') == {
            frame: payload.hex(' ') for frame, payload in expected.items()}
        # The raw fallback gets every byte after the message type.
        assert pick(t[9], 'data.data', 'data.len') == ('010203040506070809', '9')

    def test_uncaptured_fragments_drop_the_assembly(
            self, assert_frames_match):
        """A fragment cut by the capture drops the assembly; reported sizes still decide 8.4.2.
        The endpoint has the whole packet, so the rest of the message is not an orphan."""
        assert_frames_match(CAPTURE, at(SIZE, [
            (30, 'frame.cap_len < frame.len && !mctp.tu.mismatch && _ws.short'),
            (31, ('!_ws.expert && !mctp.reassembled.length && !mctp.msg.type && data'
                  ' && _ws.col.info contains "not reassembled"')),
            (32, '!mctp.msg.type && _ws.short'),
            (33, '!_ws.expert && !mctp.msg.type && !mctpc && data'),
            (46, 'frame.cap_len == 84 && frame.len == 90 && mctpc'),
            (47, 'mctp.msg.type == 0 && !mctp.tu.mismatch && _ws.short'),
            (48, '!_ws.expert && !mctpc && !mctp.reassembled.length && data'),
        ]))

    def test_ingress_scope_and_restart_do_not_leak_start_metadata(
            self, assert_frames_match):
        def fragments(*frames):
            return ' && '.join(f'mctp.fragment == {frame_in(SIZE, n)}' for n in frames)

        assert_frames_match(CAPTURE, at(SIZE, [
            (38, 'frame.interface_id == 0 && mctp.msg.type == 0'),
            (39, ('frame.interface_id == 1 && mctp.msg.type == 0x0a'
                 ' && !_ws.expert')),
            (40, f'mctpc && mctp.reassembled.length == 70 && {fragments(38, 40)}'),
            (41, ('mctp.msg.type == 0x0a && mctp.reassembled.length == 150'
                 f' && {fragments(39, 41)} && !_ws.expert')),
            (43, 'mctp.assembly.restarted && mctp.msg.type == 0x0a'),
            (44, '!mctp.tu.mismatch'),
            (45, ('mctp.reassembled.length == 164 && mctp.fragment.count == 3'
                 f' && {fragments(43, 44, 45)} && !_ws.expert')),
        ]))

    def test_arbitrary_selected_frame_redissection(self, sharkd_revisits):
        """Out-of-order selections after the first pass, then repeats."""
        selected = [48, 24, 8, 40, 11, 41, 5, 6, 43, 44, 47, 32, 33,
                    31, 2, 3, 4, 27, 30, 25, 45]
        order = selected + selected[::-1]
        trees = sharkd_revisits(CAPTURE, [frame_in(SIZE, n) for n in order],
                                keys=('fn', 'f', 'l'))
        prior = {}
        for frame, nodes in zip(order, trees):
            names = [n[0] for n in nodes]
            for name, frames in SIZE_EXPERT_FRAMES.items():
                assert names.count(name) == (
                    (frame in frames) + ((frame, name) in SIZE_EXPERT_TWICE)), (frame, name)
            assert ('mctpc' in names) == (frame in SIZE_CONTROL_FRAMES)
            snapshot = sorted(n for n in nodes if n[0].startswith(('mctp', 'data')))
            if frame in prior:
                assert snapshot == prior[frame]
            prior[frame] = snapshot


class TestMctpHeaderOnlyContinuation:
    """DSP0236 Table 1 carries the message type byte in a message's first
    packet only, so a continuation packet may be the transport header alone;
    a start packet still needs the type byte.  The EMPTY section's F1-F6."""

    def test_header_only_packets(self, fields_table, assert_frames_match):
        t = section(fields_table(CAPTURE, ('mctp.too_short', '_ws.col.info',
                                           '_ws.expert.message')), EMPTY)
        assert list(column(t, 'mctp.too_short')) == [3]
        assert t[3]['_ws.col.info'] == 'Bogus length 4, minimum 5'
        # NVMe-MI 3.2.1 asks at least 1 payload byte of every NVMe-MI packet;
        # DSP0236 does not, so F2's 0Ah message stays silent.
        assert t[6]['_ws.expert.message'] == (
            'Final packet of an NVMe-MI message has an empty payload; each NVMe-MI packet'
            ' payload holds at least 1 byte (NVMe-MI 3.2.1)')
        assert_frames_match(CAPTURE, at(EMPTY, [
            (2, ('mctp && !mctp.too_short && mctp.reassembled.length == 64'
                 ' && mctp.msg.type == 0x0a && !mctp.tu.mismatch')),
            (4, 'mctp.assembly.orphan && !mctp.too_short'),
            (6, ('nvme-mi.mi.opcode == 6 && mctp.reassembled.length == 64'
                 ' && mctp.tu.mismatch')),
        ]))


class TestMctpTransportLimits:
    """A sliced fragment drops its assembly; messages at DSP0235 7.6's 4,224-byte limit."""

    FILE = CAPTURE
    FIELDS = ('mctp', 'nvme-mi', 'frame.len', 'frame.cap_len',
              'mctp.assembly.orphan', 'mctp.reassembled.length')

    def test_capture_incomplete_assemblies(self, fields_table, assert_frames_match):
        t = section(fields_table(self.FILE, self.FIELDS), LIMITS)
        assert not column(t, 'mctp.assembly.orphan')
        assert list(column(t, 'mctp.reassembled.length')) == [2]
        assert [n for n, row in t.items()
                if row['mctp'] and int(row['frame.cap_len']) < int(row['frame.len'])] == [3, 8]
        assert not t[4]['nvme-mi'] and not t[8]['nvme-mi']
        assert (t[5]['frame.len'], t[6]['frame.len']) == ('4244', '4245')
        assert_frames_match(self.FILE, at(LIMITS, [
            (2, 'mctp.reassembled.length == 20 && nvme-mi.mi.opcode == 0x01'),
            (3, '_ws.short && !mctp.reassembled.in'),
            (4, '!_ws.expert && !mctp.reassembled.length && data'),
            (5, 'nvme-mi.mi.opcode == 0x01 && mctp.tag.value == 5'),
            (6, 'nvme-mi.mi.opcode == 0x01 && mctp.tag.value == 6'),
            (8, '_ws.short && !mctp.reassembled.length && !nvme-mi'),
        ]))


class TestMctpSll2Parity:
    """SLL v1 and SLL v2 twins decode the same above the link layer."""

    FILE = CAPTURE
    #: Compared between twins: everything but sll.* (the difference under
    #: test) and frame.*; pos is dropped because a v2 header is 4 bytes longer.
    PREFIXES = ('mctp.', 'nvme-mi.', 'data.', '_ws.expert')

    @staticmethod
    def layer_fields(pdml, frame, prefixes):
        return [tuple(f.get(k, '') for k in ('name', 'showname', 'size', 'value', 'show',
                                             'unmaskedvalue'))
                for f in pdml[frame].iter('field') if (f.get('name') or '').startswith(prefixes)]

    def test_upper_layers_match_their_twins(self, dissect_pdml, fields_table):
        t = section(fields_table(self.FILE, ('nvme-mi', 'frame.interface_id', 'sll.pkttype',
                                             'nvme-mi.req_superseded', 'nvme-mi.response_to')),
                    SLL2)
        assert list(column(t, 'nvme-mi')) == [1, 2, 3, 4]
        assert [row['frame.interface_id'] for row in t.values()] == ['0', '1', '0', '1']
        assert [row['sll.pkttype'] for row in t.values()] == ['0', '0', '4', '4']
        assert column(t, 'nvme-mi.req_superseded') == column(t, 'nvme-mi.response_to') == {}
        pdml = dissect_pdml(self.FILE)
        for a, b, minimum in ((1, 2, 20), (3, 4, 10)):
            v1 = self.layer_fields(pdml, frame_in(SLL2, a), self.PREFIXES)
            v2 = self.layer_fields(pdml, frame_in(SLL2, b), self.PREFIXES)
            assert len(v1) > minimum, f'only {len(v1)} fields collected'
            assert v1 == v2, ([x for x in v1 if x not in v2], [x for x in v2 if x not in v1])
        assert any(f[0] == 'nvme-mi.reserved_type' for f in self.layer_fields(
            pdml, frame_in(SLL2, 3), self.PREFIXES))


class TestMctpHeaderMalformed:
    """Dropped packets (DSP0236 8.7) render their header, one reason and their bytes."""

    FILE = CAPTURE
    FIELDS = ('mctp.version.unsupported', 'mctp.too_short', '_ws.expert', '_ws.short',
              'data', 'data.data', 'mctp.msg.type', 'mctp.msg.ic', 'mctp.rsvd',
              'mctp.version', 'frame.protocols',
              'frame.cap_len', 'frame.len', '_ws.col.info')

    def test_dropped_packets_render_their_header(self, assert_frames_match):
        assert_frames_match(self.FILE, at(MALFORMED, [
            (1, ('mctp && mctp.version == 2 && mctp.version != 1'
                 ' && mctp.dst == 0x30 && mctp.src == 0x0a && mctp.flags.som == 1'
                 ' && mctp.flags.eom == 1 && mctp.tag.to == 1 && mctp.tag.value == 0')),
            (2, ('mctp && mctp.version == 1 && mctp.rsvd == 0 && mctp.dst == 0x30'
                 ' && mctp.src == 0x0a && mctp.tag.to == 1')),
            (6, 'mctp && mctp.version == 1'),
            (7, ('mctp.too_short && !mctp.version && !mctp.rsvd && !mctp.dst && !mctp.src'
                 ' && !mctp.flags')),
            (8, ('mctp && _ws.short && !mctp.too_short && !mctp.version.unsupported'
                 ' && !_ws.malformed && !_ws.expert && !data && !mctp.version'
                 ' && !mctp.rsvd && !mctp.dst && !mctp.src && !mctp.flags && !mctp.seq'
                 ' && !mctp.tag')),
        ]))

    def test_reasons_and_payloads(self, fields_table):
        t = section(fields_table(self.FILE, self.FIELDS), MALFORMED)
        assert list(column(t, 'mctp.version.unsupported')) == [1]
        assert list(column(t, 'mctp.too_short')) == [2, 7]
        assert list(column(t, '_ws.expert')) == [1, 2, 7]
        assert list(column(t, '_ws.short')) == [8]
        # A bad header version says nothing about byte 4, so it is all data.
        assert (t[1]['data.data'], t[1]['mctp.msg.type']) == ('0ab1b2b3', '')
        # Only a start packet needs the type byte, so with no flags byte the
        # provable minimum is the header.
        assert t[7]['_ws.col.info'] == 'Bogus length 0, minimum 4'
        assert (t[3]['mctp.msg.type'], t[3]['frame.protocols']) == ('0x0a', 'sll:mctp')
        # DSP0236 5.3: the reserved nibble is shown and ignored.
        assert (t[4]['mctp.rsvd'], t[4]['mctp.version']) == ('0x0f', '1')
        assert [(t[n]['frame.cap_len'], t[n]['frame.len'], t[n]['mctp.too_short'],
                 t[n]['_ws.col.info']) for n in (7, 8)] == [
            ('16', '16', '1', 'Bogus length 0, minimum 4'),
            ('16', '24', '', '[Packet size limited during capture]')]
        assert t[8]['frame.protocols'] == 'sll:mctp'
        # An unclaimed complete message (type 0Ah) hands its payload to data,
        # IC set or not; an empty payload adds no layer.
        assert (t[6]['mctp.msg.type'], t[6]['data.data'], t[6]['frame.protocols']) == (
            '0x0a', 'b1b2b3', 'sll:mctp:data')
        assert (t[5]['mctp.msg.ic'], t[5]['mctp.msg.type'], t[5]['data.data']) == (
            'True', '0x0a', 'b1b2b3')
        assert list(column(t, 'data')) == [1, 4, 5, 6]


class TestMctpCutMessages:
    """The CUT section (cut_messages_section): after a packet that the capture
    cut, the rest of the message is neither reassembled nor an orphan."""

    def test_rest_of_the_message(self, fields_table):
        t = section(fields_table(CAPTURE, (
            'mctp.assembly.orphan', 'mctp.assembly.seq_gap', '_ws.expert', 'data.len',
            'mctp.reassembled.length', '_ws.col.info'), two_pass=True), CUT)
        assert list(column(t, 'mctp.assembly.orphan')) == [4, 7]
        assert list(column(t, 'mctp.assembly.seq_gap')) == [6]
        assert list(column(t, '_ws.expert')) == [4, 6, 7]
        assert {n: (t[n]['data.len'], t[n]['_ws.col.info']) for n in (2, 3)} == {
            2: ('64', 'MCTP message fragment, seq 1, not reassembled'),
            3: ('64', 'MCTP message fragment, seq 2, not reassembled')}
        assert column(t, 'mctp.reassembled.length') == {10: '128'}


class TestMctpAssemblyPacketLimit:
    """The ASSEMBLY_LIMIT section (assembly_limit_section): the packet that
    would take an assembly past mctp.max_assembly_packets ends it."""

    FILE = CAPTURE
    CAP: ClassVar = {'mctp.max_assembly_packets': 8}
    FIELDS = ('mctp.assembly.packet_limit', 'mctp.assembly.orphan', '_ws.expert',
              '_ws.expert.message', 'mctp.reassembled.length', 'mctp.fragment.count',
              'data.len', 'frame.protocols', '_ws.col.info')

    def test_cap_ends_the_assembly_at_the_packet_past_it(self, fields_table):
        t = section(fields_table(self.FILE, self.FIELDS, prefs=self.CAP), ASSEMBLY_LIMIT)
        assert list(column(t, 'mctp.assembly.packet_limit')) == [17, 30]
        # The message goes on for the endpoint, so its rest is not an orphan.
        assert not column(t, 'mctp.assembly.orphan')
        assert list(column(t, '_ws.expert')) == [17, 30]
        for n in (18, 19):
            assert t[n]['data.len'] == '64', n
            assert t[n]['_ws.col.info'].endswith(', not reassembled'), n
        assert column(t, 'mctp.reassembled.length') == {8: '512', 21: '128'}
        assert column(t, 'mctp.fragment.count') == {8: '8', 21: '2'}
        for n in (17, 30):
            assert (t[n]['frame.protocols'], t[n]['data.len']) == ('sll:mctp:data', '64'), n
            assert t[n]['_ws.col.info'].endswith(' dropped, assembly packet limit reached'), n
            assert 'past 8 packets' in t[n]['_ws.expert.message'], n

    def test_second_pass_replays_the_cap(self, fields_table):
        one = section(fields_table(self.FILE, self.FIELDS, prefs=self.CAP), ASSEMBLY_LIMIT)
        assert one == section(fields_table(self.FILE, self.FIELDS, prefs=self.CAP,
                                           two_pass=True), ASSEMBLY_LIMIT)

    def test_zero_is_a_cap_of_one_not_unbounded(self, fields_table):
        # An unbounded assembly makes each packet walk an ever-longer
        # fragment list, so 0 counts as 1: the second packet of each message
        # hits the limit and the rest of that message is not reassembled.
        for cap in (0, 1):
            t = section(fields_table(self.FILE, self.FIELDS,
                                     prefs={'mctp.max_assembly_packets': cap}),
                        ASSEMBLY_LIMIT)
            assert list(column(t, 'mctp.assembly.packet_limit')) == [2, 10, 21, 23], cap
            assert not column(t, 'mctp.reassembled.length'), cap
            assert 'past 1 packets' in t[2]['_ws.expert.message'], cap


class TestMctpVendorDefined:
    """DSP0236 13.1 Table 40 (Vendor Defined - PCI, 7Eh) and 13.2 Table 41
    (Vendor Defined - IANA, 7Fh): the vendor ID, MSB first, then a body the
    vendor defines (vdm_section holds the map)."""

    FIELDS = ('mctp.vdm', 'mctp.vdm.pci_vid', 'mctp.vdm.iana', 'data.data',
              'mctp.vdm.too_short', '_ws.expert', '_ws.col.protocol', '_ws.col.info')

    def test_vendor_ids_and_bodies(self, fields_table):
        t = section(fields_table(CAPTURE, self.FIELDS), VDM)
        assert {n: (r['mctp.vdm.pci_vid'], r['mctp.vdm.iana'], r['data.data'])
                for n, r in t.items()} == {
            1: ('0x8086', '', '010203'),
            2: ('', '343', 'aabb'),
            3: ('0x1ab4', '', ''),
            4: ('', '', '80'),
            5: ('', '', '000001'),
            6: ('', '', ''),
            # IC set: the MIC is the vendor's, so it stays in the body.
            7: ('0x8086', '', '01deadbeef'),
            8: ('', '0', ''),
        }
        assert all(r['_ws.col.protocol'] == 'MCTP VDM' for r in t.values())
        assert [t[n]['_ws.col.info'] for n in (1, 2, 4)] == [
            'Vendor Defined - PCI, Vendor ID 0x8086',
            'Vendor Defined - IANA, Enterprise 343',
            'Vendor Defined - PCI']

    def test_short_vendor_id(self, fields_table):
        """Only a message too short for its vendor ID is flagged."""
        t = section(fields_table(CAPTURE, self.FIELDS), VDM)
        assert list(column(t, '_ws.expert')) == [4, 5, 6]
        assert list(column(t, 'mctp.vdm.too_short')) == [4, 5, 6]


class TestMctpSll2Ifindex:
    """A Linux "any" capture has one capture interface for all its MCTP
    networks; the SLL2 interface index keeps them apart (DSP0236 3.2)."""

    LINKS = ('mctp.fragment', 'mctpc.response_to', 'mctpc.response_in',
             'nvme-mi.response_to', 'nvme-mi.response_in')
    FIELDS = LINKS + ('frame.interface_id', 'sll.ifindex', 'mctp.reassembled.data',
                      'nvme-mi.mi.opcode', '_ws.expert')

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_networks_stay_apart(self, fields_table, two_pass):
        t = section(fields_table(CAPTURE, self.FIELDS, two_pass=two_pass),
                    SLL2_IFINDEX, self.LINKS)
        assert [(r['frame.interface_id'], r['sll.ifindex']) for r in t.values()] == [
            ('0', '2'), ('0', '3')] * 6
        assert column(t, '_ws.expert') == {}
        assert {n: row['mctp.fragment'] for n, row in t.items()
                if row['mctp.reassembled.data']} == {3: '1,3', 4: '2,4'}
        assert column(t, 'mctp.reassembled.data') == {
            3: '0a' + ' a1' * 63 + ' a2' * 8, 4: '0a' + ' b1' * 63 + ' b2' * 8}
        assert column(t, 'mctpc.response_to') == {7: '5', 8: '6'}
        assert column(t, 'nvme-mi.response_to') == {11: '9', 12: '10'}
        assert column(t, 'nvme-mi.mi.opcode') == {
            9: '0x01', 10: '0x04', 11: '0x01', 12: '0x04'}
        if two_pass:
            assert column(t, 'mctpc.response_in') == {5: '7', 6: '8'}
            assert column(t, 'nvme-mi.response_in') == {9: '11', 10: '12'}
