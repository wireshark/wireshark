#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""NVMe-MI dissector tests.

The captures come from tools/gen-nvme-mi-test-capture.py, which holds each
section's frame map.  Most captures hold several builders' output, one pcapng
section per builder; a class names its SECTION and the section_span fixture
sets SPAN from frame.section_number.

Ordinary fixtures set IC and carry a real CRC-32C MIC (MI 2.2 3.1.1); the
IC = 0 vectors are in the MIC integrity section of nvme-mi-types.pcapng.
nvme-mi.mic shows the canonical CRC-32C value, as Appendix B prints it.

group_nvme_mi.py has the base tests.
"""

import re
import runpy
import struct
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from functools import partial
from pathlib import Path
from typing import ClassVar

import dissection_helpers as helpers
import pytest
from dissection_helpers import FRAME_LINKS, column, frame_in, frames_with
from dissection_helpers import field as pdml_field

pytestmark = [pytest.mark.nvme_mctp, pytest.mark.deep,
              pytest.mark.affected_by(*helpers.AFFECTED_BY)]

section = partial(helpers.section, links=FRAME_LINKS)
pdml_section = partial(helpers.pdml_section, links=FRAME_LINKS)
to_capture = partial(helpers.to_capture, links=FRAME_LINKS)
at = partial(helpers.at, links=FRAME_LINKS)
in_section = partial(helpers.in_section, links=FRAME_LINKS)


def decimal_forms(text):
    '''text with '.' and with ',' as the decimal separator: tshark prints
    computed decimals with the separator of the locale.'''
    return text, re.sub(r'(?<=\d)\.(?=\d)', ',', text)


# The NVMe-MI captures that group_nvme_mi.py does not check.
CAPTURES = (
    'nvme-mi-admin-features.pcapng', 'nvme-mi-admin-identify.pcapng',
    'nvme-mi-admin-logpage.pcapng', 'nvme-mi-mi-commands.pcapng',
    'nvme-mi-csi-candidate.pcapng', 'nvme-mi-tcg-cross-layer.pcapng',
    'nvme-mi-tcg-failed-send.pcapng', 'nvme-tcp-tcg-failed-send.pcapng',
    'nvme-tcp-tcg-failed-recv.pcapng',
)


@pytest.mark.parametrize('capture', CAPTURES)
def test_no_exceptions_and_passes_match(assert_pass_parity, fields_table, capture):
    t = fields_table(capture, ('_ws.malformed.expert', '_ws.dissector_bug'))
    assert column(t, '_ws.malformed.expert') == column(t, '_ws.dissector_bug') == {}
    assert_pass_parity(capture)


# With nvme-mi-tcg in the TCG Storage suite, the captures that hold the most
# kinds of expert.  mctp-transport is the control: it has no NVMe-MI.
@pytest.mark.parametrize('capture', (
    'nvme-mi-admin-identify.pcapng', 'nvme-mi-admin-logpage.pcapng',
    'nvme-mi-mi-commands.pcapng', 'nvme-mi-types.pcapng', 'mctp-transport.pcapng'))
def test_null_tree_experts(dissect_pdml, expert_tap_counts, capture):
    """The expert tap, which builds no tree, sees exactly the tree's experts."""
    p = dissect_pdml(capture)
    assert expert_tap_counts(capture) == Counter(m for n in p.packets for m in p.experts(n))


# Only standard columns: plain summary requests no protocol tree.  In
# mctp-version-state, an invalid v2 SOM|EOM cannot replace F1 on this path.
@pytest.mark.parametrize('capture', ('nvme-mi-csi-candidate.pcapng', 'mctp-version-state.pcapng',
                                     'nvme-mi-tcg-cross-layer.pcapng'))
def test_null_tree_summary_matches_full_tree(cmd_tshark, capture_file, test_env, capture):
    command = [cmd_tshark, '-n', '-r', capture_file(capture),
               '-o', 'gui.column.format:"Protocol","%p","Info","%i"']
    tree = subprocess.check_output(
        command + ['-Tfields', '-e', '_ws.col.protocol', '-e', '_ws.col.info'],
        encoding='utf-8', env=test_env)
    for extra in ([], ['-2']):
        summary = subprocess.check_output(command + extra, encoding='utf-8', env=test_env)
        assert summary.split() == tree.split()


class TestNvmeMiPersistentEventHeader:
    """Header: Base 2.3 Fig 230, timestamp Base 2.4 Fig 480."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 11
    PREFIX = 'nvme.cmd.get_logpage.pel.'

    #: {field: (offset in the log, size, value)}; bytes values are compared raw.
    HEADER: ClassVar = {
        'lid': (0, 1, 0x0d), 'tnev': (4, 4, 0x01020304),
        'tll': (8, 8, 0x0102030405060708), 'lrev': (16, 1, 3),
        'lhl': (18, 2, 492), 'timestamp': (20, 6, 0x010203040506),
        'synch': (26, 1, True), 'origin': (26, 1, 1),
        'poh': (28, 16, bytes.fromhex('1032547698badcfe0123456789abcdef')),
        'pwrcc': (44, 8, 0x1122334455667788),
        'vid': (52, 2, 0x1234), 'ssvid': (54, 2, 0x5678),
        'sn': (56, 20, b'PEL-SERIAL-012345678'),
        'mn': (76, 40, b'PEL MODEL'.ljust(40)),
        'gnum': (372, 2, 0xabcd), 'rcpid': (374, 4, 0x5a),
        'rcpit': (374, 4, 2), 'rce': (374, 4, True),
        'seb': (480, 32, b'\xfe\xff' + bytes(25) + b'\xc0' + bytes(4)),
    }

    def test_header_fields(self, dissect_pdml):
        def decoded(suffix, value):
            node = pdml_section(dissect_pdml(self.FILE), self.SPAN).field(2, self.PREFIX + suffix)
            shown = node['show']
            if isinstance(value, bytes):
                shown = bytes.fromhex(node['value'])
            elif isinstance(value, bool):
                shown = shown == 'True' and int(node['value'], 16) == 1
            else:
                shown = int(shown, 0)
            return int(node['pos']) - 40, int(node['size']), shown
        assert {f: decoded(f, row[2]) for f, row in self.HEADER.items()} == self.HEADER

    def test_seb_event_types(self, dissect_pdml):
        # Base 2.4 Figure 233: bit n is event type n; 0xfe 0xff set 1-15,
        # 0xc0 in byte 27 sets 222 and 223 (Vendor Specific, TCG Defined).
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        got = [int(n.rsplit('(', 1)[1].rstrip(')'), 16)
               for n in p.shownames(2, self.PREFIX + 'seb.event')]
        assert got == [*range(1, 16), 0xde, 0xdf]
        assert p.label(2, self.PREFIX + 'seb').endswith('(17 supported)')

    def test_nqn(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        node = p.field(2, self.PREFIX + 'subnqn')
        assert node['show'] == 'nqn.2026-11.org.example:pel'
        assert (node['pos'], node['size']) == ('156', '256')
        assert p.field(54, self.PREFIX + 'subnqn')['show'] == 'nqn.2026-11.org.example:caf\u00e9'

    def test_window_values(self, assert_frames_match):
        p = self.PREFIX
        assert_frames_match(self.FILE, at(self.SPAN, [
            (4, f'{p}lhl == 492 && !{p}timestamp && !{p}invalid_header'),
            (6, f'{p}timestamp == 0x010203040506 && {p}origin == 1'),
            (8, f'{p}pwrcc == 0x1122334455667788 && {p}sn == "PEL-SERIAL-012345678"'),
            (10, f'{p}gnum == 0xabcd && {p}rce == 1 && {p}rcpit == 2 && {p}rcpid == 0x5a'),
            (12, f'{p}seb && !{p}gnum'),
            (14, f'!{p}poh && {p}vid == 0x1234 && {p}ssvid == 0x5678'),
            (16, f'!{p}timestamp && {p}origin == 1 && {p}synch == 1'),
            (18, f'{p}gnum == 0xabcd && {p}rcpid == 0x5a'),
            (20, f'{p}rce == 0 && {p}rcpit == 0 && {p}rcpid == 0'),
            (22, f'{p}rce == 1 && {p}rcpit == 1 && {p}rcpid == 0x1234'),
            (24, f'{p}rce == 1 && {p}rcpit == 3 && {p}rcpid == 0xab'),
            (26, f'{p}synch == 0 && {p}origin == 0'),
            (28, f'{p}synch == 1 && {p}origin == 0'),
            (30, f'{p}synch == 0 && {p}origin == 1'),
            (32, f'{p}synch == 0 && {p}origin == 6'),
            (34, f'{p}invalid_header && !{p}timestamp'),
            (36, f'{p}invalid_header && !{p}timestamp'),
            (38, f'{p}invalid_header && !{p}timestamp'),
            (40, f'{p}lrev == 4 && nvme.window_decode_skipped && !{p}timestamp'),
            (42, f'{p}tnev == 0 && {p}tll == 512 && !{p}events && !_ws.expert'),
            # A 4-byte event cannot hold its 24-byte header (Figure 231).
            (44, f'{p}extension == de:ad:be:ef && {p}event && {p}invalid_event'),
            (46, f'{p}tll == 512 && !{p}events && !_ws.expert'),
            # Same endpoint, no new context: frame 46's TLL of 512 still holds.
            (48, f'{p}past_tll == 01:02:03:04 && !_ws.expert'),
            (50, f'!{p}lid && !{p}timestamp && nvme.window_decode_skipped'),
            (52, f'!{p}lid && !{p}timestamp && nvme.window_decode_skipped'),
            (56, f'!{p}subnqn && !_ws.expert'),
            (58, f'{p}tll == 512 && {p}seb && !{p}events && !_ws.expert'),
        ]))


class TestNvmeMiPersistentEvents:
    """Events: Base 2.3 Figures 229-256, Base 2.4 Figure 257.

    Frames 20-50 read one log in windows over one endpoint, whose reporting
    context carries event boundaries from one read to the next; frames 58-60
    do the same for a Set Feature event, whose SFEL lays out the rest.
    """

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 12
    P = 'nvme.cmd.get_logpage.pel.'
    E = 'nvme.cmd.get_logpage.pel.event.'

    def test_events(self, assert_frames_match):
        p, e = self.P, self.E
        aer_tlp = ':'.join(f'{b:02x}' for b in range(0x40, 0x50))
        cqe = ':'.join(f'{b:02x}' for b in range(0xa0, 0xb0))
        skipped = f'{p}events && nvme.window_decode_skipped && !{p}event'
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, (f'count({p}event) == 5 && {e}et == 0x01 && {e}etr == 1 && {e}ehl == 21'
                f' && {e}etstp == 0x030405060708 && {e}synch == 1 && {e}pelpid == 0x0010'
                f' && nvme.cmd.get_logpage.smart.cw == 0x01 && nvme.cmd.get_logpage.smart.ct == 310'
                f' && {e}fwc.ofr == "OLDFW001" && {e}fwc.nfr == "NEWFW002" && {e}fwc.fslt == 2'
                f' && {e}fwc.vafcrc == 0x1234 && {e}tsc.ptstp == 0x010203040506'
                f' && {e}tsc.origin == 1 && {e}tsc.msr == 0x1122334455667788'
                f' && {e}por.frev == "FREV0003" && count({e}por.desc) == 2 && {e}por.fa == 2'
                f' && {e}por.rdnf == 1 && {e}por.cpwrc == 7 && {e}por.pom == 0x99'
                f' && {e}por.ctstp == 0x060504030201 && {e}hwe.code == 1 && {e}hwe.pciedsr == 0x10'
                f' && {e}hwe.pcieas.aers == 1 && {e}hwe.pcieatplr == {aer_tlp} && !_ws.expert')),
            (4, (f'count({e}hwe.code) == 10 && {e}hwe.pcieas.aers == 0 && !{e}hwe.pcieaes'
                f' && {e}hwe.lnksta == 0x1043 && nvme.cmd.get_logpage.smart.cw == 0x05'
                f' && nvme.cmd.get_logpage.egroup.egcw == 0x0c && {e}hwe.egid == 3'
                f' && {e}hwe.upl && {e}hwe.upli.uploa == 1 && {e}hwe.cqe == {cqe}'
                f' && {e}hwe.cst.cnr == 1 && {e}hwe.cst.acmnr == 1 && {e}hwe.cst.nnr == 0'
                f' && {e}hwe.cst.crime == 1 && {e}hwe.ahei == ca:fe:f0:0d && !_ws.expert')),
            (6, (f'count({p}event) == 4 && {e}et == 0xdf && {e}et == 0x11 && {e}pit == 2'
                f' && {e}data == 01:02:03:04:05 && {e}hdr_ext == e0:e1:e2:e3'
                f' && {e}vsi == 11:22:33:44 && {e}tsc.msr == 5 && !_ws.expert')),
            (8, f'count({p}event) == 5 && {p}tnev_mismatch'),
            (10, f'count({p}event) == 2 && {p}invalid_event && {p}events'),
            (12, f'{p}invalid_event && !{e}data && !{p}tnev_mismatch'),
            (14, f'{p}invalid_event && {p}events'),
            (16, (f'count({p}event_revision) == 2 && !{e}hwe.code'
                 f' && !nvme.cmd.get_logpage.smart.cw')),
            (18, f'count({p}event_length) == 2 && !{e}fwc.ofr && !{e}por.frev'),
            (20, f'{p}tll == 666 && !{p}event && !_ws.expert'),
            (22, skipped),
            (24, f'{e}et == 3 && {e}tsc.msr == 5 && !_ws.expert'),
            (26, f'{e}et == 4 && {e}cntlid == 1 && !{e}etstp && !_ws.expert'),
            (28, f'{e}el == 44 && {e}data && !{e}por.frev && !_ws.expert'),
            (30, (f'count({p}event) == 2 && count({e}et) == 1 && {e}et == 2'
                 f' && {e}por.pom == 4 && {e}fwc.vafcrc == 0x1234 && !_ws.expert')),
            (32, f'{e}et == 3 && {e}tsc.msr == 5 && !_ws.expert'),
            (34, (f'{p}event && !{e}et && !{e}fwc.nfr && {e}fwc.vafcrc == 0x1234'
                 f' && {p}past_tll == de:ad:be:ef:01:02 && !_ws.expert')),
            (36, f'{p}tll == 666 && {p}rce == 1 && !{p}event'),
            (38, f'{e}fwc.nfr == "NEWFW002" && !_ws.expert'),
            (40, f'{p}rce == 0 && !{p}event'),
            (42, skipped),
            (44, f'{e}et == 3 && !_ws.expert'),
            (46, f'{p}gnum == 2'),
            (48, skipped),
            (50, f'nvme.window_decode_skipped && !{p}lid'),
            # Base 2.3 Figures 244-256, Base 2.4 Figure 257.
            (52, (f'count({p}event) == 10 && {e}cns.nmcdw10.sel == 1 && {e}cns.nsze == 4096'
                 f' && {e}cns.ncap == 2048 && nvme.cmd.identify.ns.flbas == 2'
                 f' && nvme.cmd.identify.ns.dps == 1 && nvme.cmd.identify.ns.nmic == 1'
                 f' && {e}cns.anagrpid == 5 && {e}cns.nvmsetid == 1 && {e}cns.endgid == 2'
                 f' && {e}nsid == 0xffffffff && nvme.cmd.identify.ctrl.fna == 0x05'
                 f' && nvme.cmd.format_nvm.dword10 == 0x203 && {e}fmc.fnvms.fnvme == 1'
                 f' && {e}fmc.fnvms.incpltf == 1 && {e}cinfo == 0xbeef && {e}fmc.info.p == 1'
                 f' && {e}fmc.info.sc == 0x81 && {e}fmc.info.sct == 2'
                 f' && nvme.cmd.identify.ctrl.sanicap == 0x60000007'
                 f' && nvme.cmd.sanitize.dword10.sanact == 2 && nvme.cmd.sanitize.ovrpat == 0xa5a5a5a5'
                 f' && nvme.cmd.get_logpage.sanitize.sprog == 0xffff'
                 f' && nvme.cmd.get_logpage.sanitize.sstat == 0x0101 && {e}cinfo == 0x42'
                 f' && {e}te.otmp == 7 && {e}te.thresh == 2 && {e}et == 0x0e'
                 f' && {e}cdp.ps.cdprfs == 1 && {e}cdp.ps.cdpce == 0 && {e}cdp.perid == 3'
                 f' && {e}cdp.ped == c0:c1:c2 && {e}ensc.esubid == 7 && {e}ensc.otyp == 2'
                 f' && {e}ensc.eeid.nsid == 0x11 && {e}ensc.ueid.nsid == 0x22'
                 f' && {e}ensc.otyp == 5 && {e}ensc.eeid.cntlid == 0x33'
                 f' && {e}ensc.ueid.cntlid == 0x44 && !_ws.expert')),
            (54, (f'count({p}event) == 4 && {e}sfe.sfel.dwc == 2 && {e}sfe.sfel.lccdw0 == 1'
                 f' && {e}sfe.sfel.mbc == 4 && count({e}sfe.cdw) == 2 && {e}sfe.cdw == 4'
                 f' && {e}sfe.cdw == 0x15e && {e}sfe.mbuf == "MBUF" && {e}sfe.ccdw0 == 0x12345678'
                 f' && nvme.cmd.get_logpage.telemetry.li == 7 && nvme.cmd.get_logpage.telemetry.da1lb == 3'
                 f' && count({e}vse.desc) == 3 && {e}vse.vsedt == 1 && {e}vse.vsed.str == "THERMAL"'
                 f' && {e}vse.vsed.int == -5 && {e}vse.uidx == 1 && {e}vse.vsed == 0a:0b'
                 f' && {e}et == 0xdf && {e}data == d0:d1 && !_ws.expert')),
            (56, (f'count({p}event_length) == 4 && count({p}event_revision) == 1'
                 f' && !{e}sfe.cdw && count({e}vse.desc) == 1 && !{e}vse.vsed'
                 f' && !{e}nsid && !{e}te.otmp && !{p}invalid_event')),
            (58, f'{e}sfe.sfel.dwc == 2 && !{e}sfe.cdw && !_ws.expert'),
            (60, (f'count({e}sfe.cdw) == 2 && {e}sfe.mbuf == "MBUF"'
                 f' && {e}sfe.ccdw0 == 0x12345678 && !{e}sfe.sfel && !_ws.expert')),
        ]), two_pass=True)

    def test_out_of_order(self, sharkd_revisits):
        """A window keeps the event context it had in capture order."""
        first, last = self.SPAN
        frames = list(range(first, last + 1))
        trees = sharkd_revisits(self.FILE, frames + frames[::-1])
        assert trees[:len(frames)] == trees[:len(frames) - 1:-1]


class TestNvmeMiMessageFraming:
    """NVMe-MI message header and Control Primitive framing (MI 2.2 Figures 20, 29-47)."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 9
    EXPERTS = (
        # Body length reasons; frames cut by the capture are short instead.
        ('nvme-mi.control.truncated', [110, 365]),
        ('nvme-mi.control.excess_body', [106, 109, 353, 359, 373, 375, 377, 379, 381]),
        ('nvme-mi.oob_response_ic', [4, 7]),
        ('nvme-mi.message_too_large', [117, 250]),
        ('nvme-mi.duplicate_mpr', [323, 329, 342, 347]),
        ('nvme-mi.mic_bad', [345]),
        ('mctp.tu.mismatch', [113, *range(251, 320), 394]),
        ('mctp.assembly.orphan', []),
        # Figure 20 header rules and section 4.1.2's MPR prohibition.
        ('nvme-mi.aem_header', [9, 10, 11, 11]),
        ('nvme-mi.control.mpr', [83, 367]),
        ('nvme-mi.unable_to_abort_not_abort', [377]),
        ('nvme-mi.reserved_status', [383, 385, 387, 389]),
        ('nvme-mi.control.orphan_response', [410, 411]),
    )
    UNVERIFIED_MIC: ClassVar = [111, 112, 351, 355, 357, 361, 363, 367, 369, 371, 413]
    # frame -> (field, captured position, byte extent, extracted value)
    RUNS = (
        (13, ('nvme-mi.header.reserved1', 20, 4, 3)),
        (15, ('nvme-mi.header.reserved2', 20, 4, 63)),
        (17, ('nvme-mi.header.reserved3', 20, 4, 255)),
        (20, ('nvme-mi.control.cpsp.reserved', 26, 2, 65535)),
        (24, ('nvme-mi.control.cpsp.reserved', 26, 2, 65535)),
        (28, ('nvme-mi.control.cpsp.reserved', 26, 2, 65535)),
        (32, ('nvme-mi.control.cpsp.get_state_reserved', 26, 2, 32767)),
        (36, ('nvme-mi.control.cpsp.replay_reserved', 26, 2, 255)),
        (41, ('nvme-mi.control.cpsr.high_reserved', 26, 2, 16383)),
        (45, ('nvme-mi.control.cpsr.reserved', 26, 2, 65535)),
        (49, ('nvme-mi.control.cpsr.high_reserved', 26, 2, 16383)),
        (53, ('nvme-mi.control.mes.reserved', 26, 2, 1)),
        (57, ('nvme-mi.control.cpsr.replay_reserved', 26, 2, 32767)),
        (63, ('nvme-mi.control.cpas', 26, 2, 3)),
        (69, ('nvme-mi.pel.reserved', 25, 1, 31)),
        (73, ('nvme-mi.resp_reserved', 25, 3, 1)),
        (77, ('nvme-mi.mpr.reserved', 25, 1, 165)),
        (81, ('nvme-mi.mpr.reserved', 25, 1, 165)),
        (86, ('nvme-mi.admin.flags.reserved', 25, 1, 31)),
        (90, ('nvme-mi.admin.mptr', 40, 8, 165)),
        (94, ('nvme-mi.admin.reserved', 56, 8, 165)),
        (98, ('nvme-mi.admin.reserved', 56, 8, 165 << 32)),
        (103, ('nvme-mi.admin.resp_reserved', 25, 3, 165)),
        (349, ('nvme-mi.admin.reserved', 56, 8, (165 << 32) | 165)),
    )

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # IC is shown as sent, request or response.
            (1, 'nvme-mi.mctp-ic == 0 && !(_ws.expert.message contains "IC bit")'),
            (4, ('nvme-mi.mctp-ic == 0 &&'
                 ' _ws.expert.message contains "IC bit shall be set"')),
            (7, ('nvme-mi.mctp-ic == 0 &&'
                 ' _ws.expert.message contains "IC bit shall be set"')),
            (65, 'nvme-mi.control.mes.obsolete'),
            (10, ('_ws.expert.message == "CSI shall be cleared to 0 in an'
                  ' Asynchronous Event Message (NVMe-MI \'NVMe-MI Message Fields\')"')),
            # Pause's obsolete bits 0 and 1 are shown, not folded into CPSP.
            (19, 'nvme-mi.control.pause.obsolete0 == 1 && nvme-mi.control.pause.obsolete1 == 1'),
            (59, 'nvme-mi.control.pause.obsolete0 == 0 && nvme-mi.control.pause.obsolete1 == 1'),
            (61, 'nvme-mi.control.pause.obsolete0 == 1 && nvme-mi.control.pause.obsolete1 == 0'),
            # A CP MPR is prohibited: its bytes are raw, not an MPRT layout.
            (83, ('nvme-mi.control.data == a5:0a:00'
                  ' && !nvme-mi.mprt && !nvme-mi.mpr.reserved && !nvme-mi.response_is_mpr'
                  ' && !nvme-mi.control.cpsr')),
            (104, ('nvme-mi.control.opcode == 3 && !(_ws.expert.message contains "expected exactly 4")'
                   ' && !nvme-mi.control.excess_body && !nvme-mi.control.truncated')),
            (106, ('nvme-mi.control.opcode == 3 && nvme-mi.control.excess == a5'
                   ' && nvme-mi.control.excess_body && !nvme-mi.control.truncated'
                   ' && (_ws.expert.message contains "expected exactly 4") && !(_ws.expert.message contains "payload truncated")')),
            (109, ('nvme-mi.control.mes.ssta == 2 && nvme-mi.control.excess == a5'
                   ' && nvme-mi.control.excess_body && !nvme-mi.control.truncated')),
            (110, ('(_ws.expert.message contains "payload truncated") && nvme-mi.mic.status == 1 && !_ws.short'
                   ' && nvme-mi.control.truncated && !nvme-mi.control.excess_body')),
            (111, ('nvme-mi.control.opcode == 3 && nvme-mi.mic_unverified && _ws.short'
                   ' && !nvme-mi.control.truncated')),
            (112, 'nvme-mi.mic_unverified && _ws.short && !nvme-mi.control.truncated'),
            (114, ('mctp.fragment.count == 2'
                   ' && nvme-mi.control.opcode == 3 && nvme-mi.mic.status == 1')),
            (115, 'nvme-mi.response_to == 114'),
            # 4,224 bytes is the largest NVMe-MI Message; 4,225 is too large.
            (116, 'nvme-mi && nvme-mi.mic.status == 1 && !nvme-mi.message_too_large'),
            (117, 'nvme-mi.message_too_large && nvme-mi.mic.status == 1'),
            (183, ('mctp.fragment.count == 66 && mctp.reassembled.length == 4224'
                   ' && nvme-mi.mic.status == 1 && !nvme-mi.message_too_large')),
            (250, ('mctp.fragment.count == 67 && mctp.reassembled.length == 4225'
                   ' && nvme-mi.message_too_large && nvme-mi.mic.status == 1')),
            (320, ('mctp.fragment.count == 70 && mctp.reassembled.length == 70'
                   ' && nvme-mi.mic.status == 1 && !nvme-mi.message_too_large')),
            # MPR, replay and duplicate-MPR admission.
            (323, 'nvme-mi.response_to == 321 && nvme-mi.response_is_mpr'),
            (328, 'nvme-mi.response_to == 326 && !nvme-mi.duplicate_mpr'),
            (329, 'nvme-mi.response_to == 325 && nvme-mi.duplicate_mpr'),
            (336, ('nvme-mi.response_to == 332 && nvme-mi.replay_of == 333 && nvme-mi.replay_mpr'
                   ' && !nvme-mi.response_is_mpr && !nvme-mi.duplicate_mpr')),
            (342, 'nvme-mi.response_to == 338 && nvme-mi.duplicate_mpr'),
            (345, 'nvme-mi.mic_bad && !nvme-mi.response_to && !nvme-mi.duplicate_mpr'),
            (346, 'nvme-mi.response_to == 344 && !nvme-mi.duplicate_mpr'),
            (347, 'nvme-mi.response_to == 344 && nvme-mi.duplicate_mpr'),
            (349, 'nvme-mi.admin.reserved0 == 0xa5 && nvme-mi.admin.reserved1 == 0xa5'),
            (351, 'nvme-mi.mic_unverified && !nvme-mi.control.truncated && _ws.short'),
            (395, '!mctp.assembly.orphan && !mctp.reassembled.length && !nvme-mi && data'),
            (396, 'nvme-mi.control.opcode == 3 && !_ws.expert'),
            (397, 'nvme-mi.response_to == 396 && !_ws.expert'),
        ]))

    def test_control_vendor_status(self, assert_frames_match):
        """Figure 29: a Vendor Specific status keeps its body, of any
        length, opaque, and still takes the request's opcode."""
        none = ('!nvme-mi.control.truncated && !nvme-mi.control.excess_body'
                ' && !nvme-mi.control.excess && !nvme-mi.resp_vendor'
                ' && !nvme-mi.control.tag && !nvme-mi.control.cpsr')
        frames = []
        for frame, status, data in ((399, 0xe0, None), (401, 0xe0, '01'),
                                    (403, 0xe0, '01:02'), (405, 0xe0, '01:02:03'),
                                    (407, 0xe0, '01:02:03:04:05'), (409, 0xff, '01')):
            frames.append((frame, ' && '.join((
                f'nvme-mi.control.status == {status:#x}',
                f'nvme-mi.response_to == {frame - 1}', 'nvme-mi.control.opcode == 0x03',
                '_ws.col.info contains "(Get State)"', '!nvme-mi.control.orphan_response',
                none, '!_ws.expert',
                f'nvme-mi.control.data == {data}' if data else '!nvme-mi.control.data'))))
        for frame, data in ((410, None), (411, '01:02:03')):
            frames.append((frame, ' && '.join((
                'nvme-mi.control.status == 0xe0', 'nvme-mi.control.orphan_response',
                '!nvme-mi.control.opcode', '!nvme-mi.response_to', none,
                f'nvme-mi.control.data == {data}' if data else '!nvme-mi.control.data'))))
        frames.append((413, ('_ws.short && nvme-mi.response_to == 412'
                             ' && nvme-mi.control.opcode == 0x03'
                             ' && !nvme-mi.control.truncated && !nvme-mi.control.excess_body')))
        assert_frames_match(self.FILE, at(self.SPAN, frames), two_pass=True)

    def test_expert_censuses(self, fields_table, dissect_pdml):
        t = section(fields_table(self.FILE, (
            *(field for field, _ in self.EXPERTS), 'nvme-mi.mic_unverified',
            '_ws.col.info', 'nvme-mi.response_to',
            'nvme-mi.response_in', 'nvme-mi.response_is_mpr', 'nvme-mi.mprt',
            'nvme-mi.mpr.reserved', 'nvme-mi.resp_reserved', 'nvme-mi.mi.nmresp',
            'nvme-mi.admin.resp_reserved', 'nvme-mi.admin.cqe_dw0'), two_pass=True), self.SPAN)
        for field, frames in self.EXPERTS:
            assert list(column(t, field)) == sorted(set(frames)), field
        assert list(column(t, 'nvme-mi.mic_unverified')) == self.UNVERIFIED_MIC
        # An AEM is neither a request nor a response.
        assert {t[n]['_ws.col.info'] for n in (8, 9, 10, 11)} == {t[8]['_ws.col.info']}
        assert all(t[n][f] == '' for n in (8, 9, 10, 11) for f in (
            'nvme-mi.response_to', 'nvme-mi.response_in', 'nvme-mi.response_is_mpr'))
        assert not any(w in t[8]['_ws.col.info'].lower() for w in ('request', 'response'))
        # MPR, Generic Error, NMRESP and Admin layouts are disjoint (202).
        assert [[t[n][f] for f in ('nvme-mi.mpr.reserved', 'nvme-mi.resp_reserved',
                                   'nvme-mi.mi.nmresp', 'nvme-mi.admin.resp_reserved',
                                   'nvme-mi.admin.cqe_dw0')] for n in (75, 77, 79, 81)] == [
            [reserved, '', '', '', ''] for reserved in ('0x00', '0xa5', '0x00', '0xa5')]
        assert {req: t[req]['nvme-mi.response_in'] for req in (321, 325, 326, 332, 338, 344)} == {
            321: '324', 325: '330', 326: '331', 332: '337', 338: '343', 344: '348'}
        # Every expert accounted for.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert len(p.packets) == 413
        assert {n: len(p.experts(n)) for n in p.packets if p.experts(n)} == dict(
            Counter(n for _, frames in self.EXPERTS for n in frames))

    def test_reserved_values_and_anchors(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        for frame, (field, pos, size, value) in self.RUNS:
            node, = p.fields(frame, field)[:1]
            assert (int(node.get('pos')), int(node.get('size'))) == (pos, size), frame
            assert int(node.get('show'), 0) == value, frame
            # The zero twin keeps a real zero-valued item (CPAS 3h is an enum).
            if frame != 63:
                twin = 84 if frame == 349 else frame - (1 if frame in (13, 15, 17) else 2)
                zero, = p.fields(twin, field)[:1]
                assert int(zero.get('show'), 0) == 0, twin

    def test_control_excess_and_truncation_anchors(self, dissect_pdml):
        """The length expert sits on the excess; a short MPR's status carries its own."""
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for frame in (106, 109, 353, 359, 373, 375, 377, 379, 381):
            node = p.fields(frame, 'nvme-mi.control.excess')[0]
            assert (node.get('pos'), node.get('size'), node.get('value')) == ('28', '1', 'a5'), frame
            length = ('Control Primitive body is 5 bytes; expected exactly 4'
                      " (NVMe-MI 'Control Primitive Fields', 'Control Primitive Success"
                      " Response Fields')")
            assert [m.get('show') for m in node.findall(
                ".//field[@name='_ws.expert.message']")].count(length) == 1
            assert [m.get('show') for m in p.fields(frame, '_ws.expert.message')].count(
                length) == 1
            assert len(node.findall(".//field[@name='nvme-mi.control.excess_body']")) == 1
            assert [int(e.get('show')) for e in node.findall(
                ".//field[@name='_ws.expert.severity']")] == [0x600000]
            assert node.findall(".//field[@name='nvme-mi.control.truncated']") == []
            assert p.fields(frame, 'data.data') == []
        ctl = p[365].find(".//proto[@name='nvme-mi.control']")
        status = p.fields(365, 'nvme-mi.control.status')
        assert len(ctl.findall(".//field[@name='nvme-mi.control.truncated']")) == 1
        messages = [f.get('show') for f in ctl.findall(".//field[@name='_ws.expert.message']")]
        assert [(s.get('pos'), s.get('size'), s.get('show')) for s in status] == [
            ('24', '1', '0x01')]
        raw = ctl.find(".//field[@name='nvme-mi.control.data']")
        assert (raw.get('pos'), raw.get('size'), raw.get('value')) == ('24', '1', '01')
        assert 'Control Primitive payload truncated (less than 4 bytes)' in messages

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_no_mctp_dispatch_is_exempt_from_out_of_band_limits(
            self, cmd_tshark, capture_file, test_env, features, result_file, two_pass):
        """The named decoder's transport guard exempts frames with no MCTP dispatch."""
        if not features.have_lua:
            pytest.skip('The in-band exemption shim requires Lua')
        script = result_file('inband_exemption.lua')
        with open(script, 'w', encoding='utf-8') as output:
            output.write('''
local shim = Proto("inbandshim", "In-band exemption shim")
local mi = Dissector.get("nvme-mi")
function shim.dissector(tvb, pinfo, tree)
    mi:call(tvb, pinfo, tree)
end
DissectorTable.get("wtap_encap"):add(wtap.USER0, shim)
''')
        # The in-band frames are build_inband_pcapng's section, F616-F619.
        command = [
            cmd_tshark, '-X', f'lua_script:{script}', '-r',
            capture_file(self.FILE), '-Tfields',
            '-e', 'frame.number', '-e', 'nvme-mi.type',
            '-e', 'nvme-mi.message_too_large',
            *(['-2'] if two_pass else []),
        ]
        output = subprocess.check_output(command + ['-Y', 'frame.number in {616..619}'],
                                         encoding='utf-8', env=test_env)
        rows = [line.split('\t') for line in output.splitlines()]
        assert rows == [[str(frame), kind, '']
                        for frame, kind in ((616, '0x00000001'), (617, '0x00000001'),
                                            (618, '0x00000000'), (619, '0x00000000'))]
        selected = subprocess.check_output(command + ['-Y', 'frame.number in {618, 619}'],
                                           encoding='utf-8', env=test_env)
        assert [line.split('\t') for line in selected.splitlines()] == rows[2:]

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_mctp_dispatch_context_does_not_leak_to_a_later_named_decode(
            self, cmd_tshark, capture_file, test_env, features, result_file, two_pass):
        """The same frame can call NVMe-MI again after MCTP has returned;
        the later named decode stands on its own bytes."""
        if not features.have_lua:
            pytest.skip('The dispatch-context shim requires Lua')
        script = result_file('dispatch_context.lua')
        with open(script, 'w', encoding='utf-8') as output:
            output.write('''
local shim = Proto("postshim", "Post-dispatch context shim")
local called = ProtoField.bool("m5post.called", "Named decoder called after MCTP")
shim.fields = { called }
local mi = Dissector.get("nvme-mi")
function shim.dissector(tvb, pinfo, tree)
    if pinfo.number == FIRST or pinfo.number == SECOND or pinfo.number == THIRD then
        tree:add(shim, tvb()):add(called, true)
        local message = ByteArray.new("04 00 00 00 03 00 00 00"):tvb("Later Control request")
        mi:call(message, pinfo, tree)
    end
end
register_postdissector(shim)
'''.replace('FIRST', str(frame_in(self.SPAN, 114))).replace(
                'SECOND', str(frame_in(self.SPAN, 395))).replace(
                'THIRD', str(frame_in(self.SPAN, 396))))
        command = [cmd_tshark, '-X', f'lua_script:{script}', '-r', capture_file(self.FILE),
                   *(['-2'] if two_pass else [])]
        fields = ['-Tfields', '-e', 'frame.number', '-e', 'm5post.called',
                  '-e', 'nvme-mi.control.opcode']
        rows = [line.split('\t') for line in subprocess.check_output(
            command + fields, encoding='utf-8', env=test_env).splitlines()]
        expected = [[str(frame_in(self.SPAN, frame)), 'True', opcodes]
                    for frame, opcodes in ((114, '0x03,0x03'), (395, '0x03'),
                                           (396, '0x03,0x03'))]
        assert [rows[int(r[0]) - 1] for r in expected] == expected
        selected = subprocess.check_output(
            command + fields + ['-Y', to_capture(self.SPAN, 'frame.number in {114, 395, 396}')],
            encoding='utf-8', env=test_env)
        assert [line.split('\t') for line in selected.splitlines()] == expected


class TestNvmeMiTypes:
    """Every message type and opcode, MPR, EIDs, MCTP tags, IC, MEB and CP fields."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 1
    RESPONSE_IN = (
        (2, 3), (4, 5), (6, 7), (8, 9), (10, 11), (12, 13), (14, 15), (16, 17),
        (18, 21),       # MPR: the final, not the interim
        (22, 23), (24, 25), (28, 29),
        (30, 33), (31, 32),     # two conversations interleaved
        (34, 38),       # tag 0 Admin survives tag 1 traffic
        (35, 36), (39, 40), (41, 42), (43, 44), (45, 46), (47, 48), (49, 50), (51, 52),
        (53, 54), (55, 56), (57, 58), (59, 60),
        (61, 64), (62, 63),     # a CP does not displace the Admin command (4.2.1)
        (65, 66), (67, 68),
        (70, 72),       # a 1-byte MPR does not close the slot
        (73, 74), (75, 76), (77, 78), (79, 80), (81, 82), (83, 84), (85, 86), (87, 88),
        (89, 90), (91, 92), (93, 94), (95, 96), (97, 98), (99, 100),
        (101, 103),     # nor does a sliced MPR
        (104, 105), (106, 107))
    MPR_TO = ((19, 18), (20, 18), (37, 34), (71, 70), (102, 101))

    def test_decode(self, assert_frames_match):
        status_ok = 'nvme-mi.admin.status == 0x00'
        assert_frames_match(self.FILE, at(self.SPAN, [
            # An orphan is still an Admin response.
            (1, 'nvme-mi.type == 0x2 && nvme-mi.ror == 1 && ' + status_ok),
            *[(req, f'nvme-mi.mi.opcode == {op}') for op, req in enumerate((2, 4, 6, 8, 10))],
            *[(rsp, f'nvme-mi.mi.opcode == {op} && nvme-mi.mi.status == 0x00')
              for op, rsp in enumerate((3, 5, 7, 9, 11))],
            (12, 'nvme-mi.admin.opcode == 0x02 && nvme-mi.admin.ctrl-id == 0x0002'),
            (13, ('nvme-mi.admin.opcode == 0x02 && nvme-mi.admin.cqe_dw0 == 0xDEAD0002'
                  ' && nvme-mi.admin.cqe_dw1 == 0 && nvme-mi.admin.cqe_dw3 == 0 && ' + status_ok)),
            (14, ('nvme-mi.admin.opcode == 0x09 && nvme-mi.admin.ctrl-id == 0x0001'
                  ' && nvme-mi.admin.flags.dlenv == 1 && nvme-mi.admin.flags.dofstv == 0'
                  ' && nvme-mi.admin.flags.ish == 0')),
            (15, 'nvme-mi.admin.opcode == 0x09 && ' + status_ok),
            (16, ('nvme-mi.admin.opcode == 0x0a && nvme-mi.admin.ctrl-id == 0x0003'
                  ' && nvme-mi.admin.flags.dlenv == 1 && nvme-mi.admin.flags.dofstv == 1'
                  ' && nvme-mi.admin.dlen == 0x1000')),
            # Inline data goes through the shared NVMe decoder.
            (17, 'nvme-mi.admin.opcode == 0x0a && nvme.data && ' + status_ok),
            # A PCIe command and its response: the body is left as data.
            (24, 'nvme-mi.type == 4 && data'),
            (25, 'nvme-mi.response_to == 24 && data && !_ws.expert'),
            (26, 'nvme-mi.csi == 1 && nvme-mi.admin.opcode == 0x06'),
            (28, 'nvme-mi.admin.opcode == 0x06 && nvme.cmd.identify.dword10.cns == 0x01'),
            *[(n, status_ok) for n in (29, 32, 33)],
            (37, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.status == 0x01'),
            (38, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.cqe_dw0 == 0x12345678 && '
                 + status_ok),
            (40, 'nvme-mi.admin.cqe_dw0 == 0xCAFEBABE && ' + status_ok),
            # The MIC reads little-endian, as Appendix B prints its examples.
            (41, 'nvme-mi.mic == 0x3677d4d2'),
            (43, 'nvme-mi.mi.nmd0 == 0x12345678 && nvme-mi.mi.nmd1 == 0x9ABCDEF0'),
            # RENT 0 selects no entries.
            (46, 'nvme-mi.mi.response_data_length && !nvme-mi.mi.chds.ctlid'),
            (47, ('nvme-mi.admin.flags.dofstv == 1 && nvme-mi.admin.flags.dlenv == 0'
                  ' && nvme-mi.admin.doff == 0x2000')),
            (48, status_ok),
            # A 4-byte Admin response decodes, without CQE dwords.
            (50, (status_ok + ' && !nvme-mi.admin.cqe_dw0 && !nvme-mi.admin.cqe_dw1'
                  ' && !nvme-mi.admin.cqe_dw3')),
            (52, 'nvme-mi.admin.status == 0x03'),
            (54, 'nvme-mi.mi.status == 0x06'),
            (64, ('nvme-mi.admin.opcode == 0x02 && nvme-mi.admin.cqe_dw0 == 0xFEED0009 && '
                  + status_ok)),
            # F95's Reset is answered with an error; F99's Reserved one is
            # answered with Success, which section 5 does not forbid.
            (96, 'nvme-mi.mi.status == 0x02'),
            (100, 'nvme-mi.mi.status == 0x00'),
            (102, 'nvme-mi.mctp-ic == true && _ws.short && nvme-mi.mic_unverified'),
        ]))

    def test_censuses(self, fields_table, dissect_pdml):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.type', 'nvme-mi.response_to', 'nvme-mi.response_is_mpr',
            'nvme-mi.response_time', 'nvme-mi.req_superseded', 'nvme-mi.mi.nmresp',
            'nvme-mi.mi.nmresp_reserved', 'nvme-mi.resp_reserved',
            'nvme-mi.mctp-ic', 'nvme-mi.mic',
            'nvme-mi.mic.status', 'frame.cap_len', 'frame.len',
            'nvme-mi.mprt', 'nvme-mi.duplicate_mpr', 'nvme-mi.mpr.reserved',
            'nvme-mi.admin.short_cqe', 'nvme-mi.meb', 'nvme-mi.ciap')), self.SPAN)

        def frames(field, value=None):
            return [n for n, v in column(t, field).items() if value is None or v == value]

        def where_int(field, value):
            return [n for n, v in column(t, field).items() if int(v, 0) == value]

        assert frames('nvme-mi') == list(range(1, 108))
        assert frames('nvme-mi.mctp-ic', 'True') == list(range(1, 108))
        assert where_int('nvme-mi.type', 0) == [22, 23, 35, 36, 57, 58, 59, 60, 62, 63, 65, 66]
        assert where_int('nvme-mi.type', 4) == [24, 25]
        # F1 is an orphan; every MPR and final links back (F102 is sliced
        # before the status byte, so it is not claimed as an MPR).
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == dict(
            sorted([(rsp, req) for req, rsp in self.RESPONSE_IN] + list(self.MPR_TO)))
        assert frames('nvme-mi.response_is_mpr') == [19, 20, 37, 71]
        assert frames('nvme-mi.response_time') == frames('nvme-mi.response_to')
        # A request finding its slot occupied by an unanswered one.
        assert frames('nvme-mi.req_superseded') == [30, 70, 73]
        # NMRESP exists on Success responses only (Figures 30/32/34); it is
        # Reserved where the command's section says so.  An error response
        # without PEL or MPRT has Reserved bytes 3:1.
        assert sorted(frames('nvme-mi.mi.nmresp') + frames('nvme-mi.mi.nmresp_reserved')) == [
            3, 5, 7, 9, 11, 21, 42, 44, 46, 56, 72, 74, 76, 78, 80, 82, 84, 86, 90, 92, 94,
            98, 100, 103, 105, 107]
        assert frames('nvme-mi.mi.nmresp_reserved') == [
            5, 9, 21, 42, 86, 92, 94, 98, 100, 103, 105]
        assert frames('nvme-mi.resp_reserved') == [52, 54, 96]
        # F69 has no room for a MIC; sliced F102 reports it Not present (3).
        with_mic = [n for n in range(1, 108) if n != 69]
        assert frames('nvme-mi.mic') == frames('nvme-mi.mic.status') == with_mic
        assert where_int('nvme-mi.mic.status', 1) == [n for n in with_mic if n != 102]
        assert where_int('nvme-mi.mic.status', 3) == [102]
        assert [n for n, r in t.items() if int(r['frame.cap_len']) < int(r['frame.len'])] == [102]
        # DOFSTV/DLENV are not used (Figure 139): a note, not an expert.
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for n in (14, 16, 47):
            assert p.field(n, 'nvme-mi.admin.flags')['showname'].endswith(
                '(DOFSTV/DLENV are not used; ignored by the Management Endpoint'
                ' in implementations compliant with NVMe-MI later than 1.1)'), n
        # MPRT is message bytes 7:6 on every MPR (Figure 34).
        assert frames('nvme-mi.mprt') == where_int('nvme-mi.mpr.reserved', 0) == [19, 20, 37]
        assert frames('nvme-mi.duplicate_mpr') == [20]
        assert frames('nvme-mi.admin.short_cqe') == [50]
        # MEB and CIAP share message byte 2 (Figure 20).
        assert frames('nvme-mi.meb', 'True') == [55]
        assert frames('nvme-mi.ciap', 'True') == [104]

    def test_response_in(self, fields_table):
        """Unanswered F26/F27/F69 and the orphan F1 have no response_in."""
        t = section(fields_table(self.FILE, ('nvme-mi.response_in',), two_pass=True), self.SPAN)
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == dict(
            self.RESPONSE_IN)


class TestNvmeMiControlPrimitives:
    """Control Primitive request and response bodies."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 1

    def test_decode(self, assert_frames_match):
        # The response carries the request's opcode and its own tag.
        exchanges = ((0x00, 0, 22, 23), (0x03, 1, 35, 36), (0x02, 2, 57, 58),
                     (0x04, 3, 59, 60), (0x03, 5, 62, 63))
        extra = {
            # Pause CPSR is 0003h (the obsolete must-be-1 bits).
            23: ' && nvme-mi.control.cpsr == 0x0003',
            35: ' && nvme-mi.control.cesf == 1',
            36: ' && nvme-mi.control.mes.nssro == 1 && nvme-mi.control.mes.ssta == 1',
            58: ' && nvme-mi.control.cpas == 2',
            59: ' && nvme-mi.control.rro == 5',
            60: ' && nvme-mi.control.rr == 1',
            # SSTA 2h (Process): the slot is busy with the Admin command.
            63: ' && nvme-mi.control.mes.ssta == 2',
        }
        frames = []
        for opcode, tag, req, rsp in exchanges:
            frames.append((req, f'nvme-mi.control.opcode == {opcode}'
                                f' && nvme-mi.control.tag == {tag}' + extra.get(req, '')))
            frames.append((rsp, f'nvme-mi.control.opcode == {opcode}'
                                f' && nvme-mi.control.tag == {tag}'
                                ' && nvme-mi.control.status == 0x00' + extra.get(rsp, '')))
        assert_frames_match(self.FILE, at(self.SPAN, frames))

    def test_nssro_value(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.values(36, 'nvme-mi.control.mes.nssro') == [1]
        assert p.shownames(36, 'nvme-mi.control.mes.nssro')[0].endswith(
            'NVM Subsystem Reset Occurred (NSSRO): Set')


class TestNvmeMiMiCommands:
    """MI command request dwords, NMRESP subfields and response data structures."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 1

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, 'nvme-mi.mi.rds.dtyp == 0x01 && nvme-mi.mi.rds.portid == 0'),
            (3, ('nvme-mi.mi.rds.rdl == 32'
                 ' && nvme-mi.mi.port.prttyp == 1 && nvme-mi.mi.port.aems == 1'
                 ' && nvme-mi.mi.port.ciaps == 1 && nvme-mi.mi.port.mmtus == 64'
                 ' && nvme-mi.mi.port.mebs == 0x1000'
                 ' && nvme-mi.mi.port.pcie.mps == 0x1 && nvme-mi.mi.port.pcie.cls == 0x4'
                 ' && nvme-mi.mi.port.pcie.mlw == 8 && nvme-mi.mi.port.pcie.nlw == 4')),
            (4, 'nvme-mi.mi.nshsp.ccf == 1'),
            # CCSF 0211h: CTEMP | NSSRO | RDY.
            (5, ('nvme-mi.mi.nshds.nss.df == 1 && nvme-mi.mi.nshds.nss.rnr == 1'
                 ' && nvme-mi.mi.nshds.nss.p0la == 1 && nvme-mi.mi.nshds.nss.atf == 0'
                 ' && nvme-mi.mi.nshds.sw == 0xFF && nvme-mi.mi.nshds.ctemp == 45'
                 ' && nvme-mi.mi.nshds.pdlu == 5'
                 ' && nvme-mi.mi.hsf.ctemp == 1 && nvme-mi.mi.hsf.nssro == 1'
                 ' && nvme-mi.mi.hsf.rdy == 1 && nvme-mi.mi.hsf.cwarn == 0'
                 ' && nvme-mi.mi.nshds.sw_reserved == 1')),
            (6, ('nvme-mi.mi.chsp.all == 1 && nvme-mi.mi.chsp.maxrent == 1'
                 ' && nvme-mi.mi.chsp.sctlid == 0 && nvme-mi.mi.chsp.ccf == 1'
                 ' && nvme-mi.mi.chsp.csc == 1 && nvme-mi.mi.chsp.cwarn == 0')),
            # Two CHDS entries: CTLID 1 ready; CTLID 2 with FA|CFS|RDY and TAUT.
            (7, ('nvme-mi.mi.chsp.rent == 2'
                 ' && (nvme-mi.mi.chds.ctlid == 1 && nvme-mi.mi.chds.cs.rdy == 1'
                 ' && nvme-mi.mi.chds.ctemp == 310 && nvme-mi.mi.chds.pdlu == 3'
                 ' && nvme-mi.mi.chds.spare == 100)'
                 ' && (nvme-mi.mi.chds.ctlid == 2 && nvme-mi.mi.chds.cs.fa == 1'
                 ' && nvme-mi.mi.chds.cs.cfs == 1 && nvme-mi.mi.chds.cwarn.taut == 1)'
                 ' && (nvme-mi.mi.chds.chscf == 0x1002 && nvme-mi.mi.hsf.cwarn == 1'
                 ' && nvme-mi.mi.hsf.cfs == 1)'
                 ' && count(nvme-mi.mi.chds.cwarn_reserved) == 2'
                 ' && all nvme-mi.mi.chds.cwarn_reserved == 0')),
            (8, ('nvme-mi.mi.config.cid == 0x03 && nvme-mi.mi.config.portid == 1'
                 ' && nvme-mi.mi.config.mtus == 128')),
            (10, 'nvme-mi.mi.config.cid == 0x03 && nvme-mi.mi.config.portid == 1'),
            (11, 'nvme-mi.mi.config.mtus_cur == 64'),
            (73, 'nvme-mi.mi.rds.dtyp == 0x00'),
            (74, ('nvme-mi.mi.rds.rdl == 32'
                  ' && nvme-mi.mi.subsys.nump == 1 && nvme-mi.mi.subsys.mjr == 2'
                  ' && nvme-mi.mi.subsys.mnr == 1 && nvme-mi.mi.subsys.sre == 1')),
            (75, 'nvme-mi.mi.rds.dtyp == 0x02 && nvme-mi.mi.rds.ctrlid == 0'),
            (76, 'nvme-mi.mi.rds.rdl == 8 && nvme-mi.mi.ctrllist.numids == 3'),
            (77, ('nvme-mi.mi.rds.dtyp == 0x04 && nvme-mi.mi.rds.ctrlid == 1'
                  ' && nvme-mi.mi.rds.iocsi == 0')),
            # MI VPD Read (NMIMT 1, 05h) and Admin Device Self-test (2, 14h).
            (78, ('nvme-mi.mi.rds.rdl == 6 && nvme-mi.mi.cmdlist.numcmd == 2'
                  ' && (nvme-mi.mi.cmdlist.nmimt == 1 && nvme-mi.mi.cmdlist.opc == 0x05)'
                  ' && (nvme-mi.mi.cmdlist.nmimt == 2 && nvme-mi.mi.cmdlist.opc == 0x14)')),
            (79, 'nvme-mi.mi.rds.dtyp == 0x01 && nvme-mi.mi.rds.portid == 1'),
            (80, ('nvme-mi.mi.rds.rdl == 32'
                  ' && nvme-mi.mi.port.prttyp == 2 && nvme-mi.mi.port.cvpdaddr == 0x53'
                  ' && nvme-mi.mi.port.mvpdfreq == 0x2 && nvme-mi.mi.port.cmeaddr == 0x1D'
                  ' && nvme-mi.mi.port.i3csprt == 1 && nvme-mi.mi.port.msmbfreq == 0x2'
                  ' && nvme-mi.mi.port.nvmebms == 0')),
            (81, 'nvme-mi.mi.config.cid == 0x01 && nvme-mi.mi.config.portid == 0'),
            (82, 'nvme-mi.mi.config.sfreq_cur == 0x2'),
            (83, ('nvme-mi.mi.config.cid == 0x02 && nvme-mi.mi.config.hsc.cwarn == 1'
                  ' && nvme-mi.mi.config.hsc.ctemp == 1 && nvme-mi.mi.config.hsc.rdy == 1'
                  ' && nvme-mi.mi.config.hsc.spare == 0')),
            (85, 'nvme-mi.mi.config.cid == 0x01 && nvme-mi.mi.config.sfreq == 0x3'),
            # An error response has no NMRESP: bytes 3:1 are only the PEL.
            (88, ('nvme-mi.mi.status == 0x04 && nvme-mi.pel.bit'
                  ' && !nvme-mi.mi.nmresp && !nvme-mi.mi.config.sfreq_cur')),
            (89, 'nvme-mi.mi.rds.dtyp == 0x03 && nvme-mi.mi.rds.ctrlid == 1'),
            (90, ('nvme-mi.mi.rds.rdl == 32'
                  ' && nvme-mi.mi.ctrlinfo.portid == 0 && nvme-mi.mi.ctrlinfo.riv == 1'
                  ' && nvme-mi.mi.ctrlinfo.pri.bus == 0x12'
                  ' && nvme-mi.mi.ctrlinfo.pri.dev == 0x03'
                  ' && nvme-mi.mi.ctrlinfo.pri.fn == 0x01'
                  ' && nvme-mi.mi.ctrlinfo.pcivid == 0x144D'
                  ' && nvme-mi.mi.ctrlinfo.pcidid == 0xA808')),
            (91, ('nvme-mi.mi.opcode == 0x05 && nvme-mi.mi.vpd.dofst == 0'
                  ' && nvme-mi.mi.vpd.dlen == 8')),
            (92, 'nvme-mi.mi.vpd.data == 4e:56:4d:65:01:02:03:04'),
            (93, ('nvme-mi.mi.opcode == 0x06 && nvme-mi.mi.vpd.dofst == 0x10'
                  ' && nvme-mi.mi.vpd.dlen == 4 && nvme-mi.mi.vpd.data == de:ad:be:ef')),
            (95, 'nvme-mi.mi.opcode == 0x07 && nvme-mi.mi.reset.rsttyp == 0x00'),
            (97, 'nvme-mi.mi.opcode == 0x0c && nvme-mi.mi.shutdown.shdntyp == 0x01'),
            # Asynchronous Event Configuration Set: the AE Enable List (Figures
            # 91/92) and the Set-only NMD0 fields (Figure 90) replace the blob.
            (104, ('nvme-mi.mi.config.cid == 0x04'
                   ' && nvme-mi.mi.ae.numaee == 2 && nvme-mi.mi.ae.aeelhl == 5'
                   ' && (nvme-mi.mi.ae.aee == 1 && nvme-mi.mi.ae.id == 0x06)'
                   ' && (nvme-mi.mi.ae.aee == 0 && nvme-mi.mi.ae.id == 0x09)'
                   ' && !nvme-mi.mi.data'
                   ' && nvme-mi.mi.config.ae.encfa == 1 && nvme-mi.mi.config.ae.enpfa == 0'
                   ' && nvme-mi.mi.config.ae.envfa == 0 && nvme-mi.mi.config.ae.aemd == 5'
                   ' && nvme-mi.mi.config.ae.aerd == 10')),
            # The Get returns AEELVER (shall be 0h, Figure 81) and the AE
            # Supported List (Figures 82/83).
            (107, ('nvme-mi.mi.config.aeelver == 0'
                   ' && nvme-mi.mi.aes.numaes == 2 && nvme-mi.mi.aes.aeslhl == 5'
                   ' && (nvme-mi.mi.aes.aese == 1 && nvme-mi.mi.aes.id == 0x06)'
                   ' && (nvme-mi.mi.aes.aese == 0 && nvme-mi.mi.aes.id == 0x0b)'
                   ' && !nvme-mi.mi.data')),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            '_ws.col.info', 'nvme-mi.mi.ctrllist.ctrlid', 'nvme-mi.mi.reserved_dtyp',
            'nvme-mi.mi.reserved_configid', 'nvme-mi.mi.reserved_value',
            'nvme-mi.mi.config.ae.aemd', 'nvme-mi.pel.bit', 'nvme-mi.pel.byte')), self.SPAN)
        assert t[76]['nvme-mi.mi.ctrllist.ctrlid'] == '0x0001,0x0002,0x0005'
        # Only the reserved selectors are flagged.
        assert list(column(t, 'nvme-mi.mi.reserved_dtyp')) == [43]
        assert list(column(t, 'nvme-mi.mi.reserved_configid')) == [87]
        assert list(column(t, 'nvme-mi.mi.reserved_value')) == [99]
        # The Set-only NMD0 fields are reserved on a Get (Figure 80).
        assert list(column(t, 'nvme-mi.mi.config.ae.aemd')) == [104]
        # F88 points at bit 2 of message byte 8, the reserved CONFIGID.
        assert (column(t, 'nvme-mi.pel.bit'), column(t, 'nvme-mi.pel.byte')) == (
            {88: '2'}, {88: '8'})
        for frame, text in (
                (2, 'Read NVMe-MI Data Structure: Port Information'),
                (3, 'Read NVMe-MI Data Structure: Port Information'),
                (10, 'Configuration Get: MCTP Transmission Unit Size'),
                (11, 'Configuration Get: MCTP Transmission Unit Size'),
                (91, 'VPD Read'), (93, 'VPD Write'), (95, 'Reset: Reset NVM Subsystem'),
                (97, 'Shutdown: Abrupt NVM Subsystem Shutdown')):
            assert text in t[frame]['_ws.col.info'], frame

    def test_mi22_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert p.field(6, 'nvme-mi.mi.chsp.ctemp')['showname'].split(' = ', 1)[-1].startswith(
            'Select on Composite Temperature Change (CTEMP)')
        assert all(name.startswith('Controller Status (CS): ')
                   for name in p.shownames(7, 'nvme-mi.mi.chds.cs'))

    def test_reserved_structure_spans(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for frame, sizes in ((3, [18]), (74, [28]), (80, [14]), (90, [4, 15])):
            assert [int(field.get('size')) for field in
                    p.fields(frame, 'nvme-mi.mi.ds_reserved')] == sizes, frame


class TestNvmeMiMalformed:
    """Malformed frames are flagged, the rest still decodes and slots stay intact."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 1

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # No opcode is invented for an orphan.
            (1, 'nvme-mi.admin.orphan_response && !nvme-mi.admin.opcode'),
            (65, 'nvme-mi.control.truncated'),
            (66, 'nvme-mi.control.orphan_response && !nvme-mi.control.opcode'),
            # Truncated, but its opcode decodes and reaches the response.
            (67, 'nvme-mi.admin.truncated && nvme-mi.admin.opcode == 0x06'),
            (68, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.cqe_dw0 == 0x0BAD0001'),
            (69, 'nvme-mi.mic_truncated && nvme-mi.mi.opcode == 0x01 && !nvme-mi.mic'),
            (71, 'nvme-mi.mi.truncated && nvme-mi.mi.status == 0x01'),
            # Its MPR status is not captured, so it is not claimed.
            (102, '!nvme-mi.response_is_mpr'),
        ]))


class TestNvmeMiAdminCommands:
    """Admin request CDW10-15 decoded by the shared NVMe SQE decoder."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 2

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, ('nvme.cmd.identify.dword10.cns == 0x01 && nvme.cmd.identify.dword10.cntid == 0x0000'
                 ' && nvme-mi.admin.ctrl-id == 0x0001 && nvme-mi.admin.nsid == 0'
                 ' && nvme-mi.admin.mptr == 0')),
            (2, 'nvme.cmd.get_logpage.dword10.id == 0x02'),
            (3, 'nvme.cmd.set_features.dword10.fid == 0x02'),
            (4, 'nvme.cmd.get_features.dword10.fid == 0x04 && nvme-mi.admin.ctrl-id == 0x0004'),
            (5, ('nvme-mi.admin.opcode == 0x80 && nvme.cmd.format_nvm.dword10.lbafl == 1'
                 ' && nvme.cmd.format_nvm.dword10.mset == 1 && nvme.cmd.format_nvm.dword10.pi == 2'
                 ' && nvme.cmd.format_nvm.dword10.pil == 1 && nvme.cmd.format_nvm.dword10.ses == 1')),
            (6, ('nvme-mi.admin.opcode == 0x10 && nvme.cmd.fw_commit.dword10.fs == 1'
                 ' && nvme.cmd.fw_commit.dword10.ca == 3')),
            (7, ('nvme-mi.admin.opcode == 0x11 && nvme.cmd.fw_download.numd == 0xff'
                 ' && nvme.cmd.fw_download.ofst == 0x100')),
            (8, 'nvme-mi.admin.opcode == 0x14 && nvme.cmd.self_test.dword10.stc == 2'),
            (9, ('nvme-mi.admin.opcode == 0x24 && nvme.cmd.lockdown.dword10.scp == 0'
                 ' && nvme.cmd.lockdown.dword10.prhbt == 1 && nvme.cmd.lockdown.dword10.ifc == 2'
                 ' && nvme.cmd.lockdown.dword10.ofi == 9 && nvme.cmd.lockdown.dword14.uidx == 1')),
            (10, ('nvme-mi.admin.opcode == 0x84 && nvme.cmd.sanitize.dword10.sanact == 2'
                  ' && nvme.cmd.sanitize.dword10.ause == 1 && nvme.cmd.sanitize.dword10.ndas == 1'
                  ' && nvme.cmd.sanitize.ovrpat == 0xdeadbeef')),
            # No per-opcode decoder: the DW-labelled raw dword.
            (11, 'nvme-mi.admin.opcode == 0x08 && nvme.cmd.dword10 == 0x00000000'),
            (13, 'nvme-mi.admin.opcode == 0x1c'),
        ]))


class TestNvmeMiAdminResponse:
    """Admin responses decoded by the shared CQE Dword 0 and status decoders."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 3

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, ('nvme.cmd.get_features.dword11.tt.tmpsel == 0'
                 ' && nvme.cmd.get_features.dword11.tt.thsel == 0')),
            (2, ('nvme-mi.response_to == 1 && nvme.cqe.dword0.get_features.tt == 0x0000014b'
                 ' && nvme.cqe.dword0.get_features.tt.tmpth == 0x14b'
                 # The Phase Tag pins the status word's offset.
                 ' && nvme.cqe.status.sct == 0 && nvme.cqe.status.sc == 0 && nvme.cqe.status.p == 1')),
            (4, ('nvme-mi.response_to == 3 && nvme.cqe.dword0.set_features.nq.nsqa == 3'
                 ' && nvme.cqe.dword0.set_features.nq.ncqa == 7'
                 ' && nvme.cqe.status.sct == 0 && nvme.cqe.status.sc == 0 && nvme.cqe.status.p == 0')),
            # A failed completion's Dword 0 stays raw (SC 0Eh is a Dword 3
            # value, not a Dword 0 encoding).
            (6, ('nvme-mi.response_to == 5 && nvme.cqe.dword0 == 0x0000000e'
                 ' && !nvme.cqe.dword0.set_features.nq.nsqa && !nvme.cqe.dword0.set_features.nq.ncqa'
                 ' && nvme.cqe.status.sct == 1 && nvme.cqe.status.sc == 0x0e'
                 ' && nvme.cqe.status.dnr == 1')),
            (8, ('nvme-mi.response_to == 7 && nvme.cqe.status.m == 1 && nvme.cqe.status.dnr == 1'
                 ' && nvme.cqe.dword0 == 0xcafebabe && nvme-mi.admin.cqe_dw0 == 0xcafebabe')),
            # SC 23h is what a locked-down drive returns (Figure 102).
            (10, ('nvme-mi.response_to == 9 && nvme.cqe.status.sct == 0'
                  ' && nvme.cqe.status.sc == 0x23 && nvme.cqe.status.dnr == 1')),
        ]))


class TestNvmeMiTypeMismatch:
    """A response whose NMIMT differs from its slot's request is not its answer (Figure 28)."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 4

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, ('nvme-mi.mi.orphan_response && !nvme-mi.mi.opcode'
                 ' && !nvme-mi.response_to && !nvme-mi.response_time')),
            (4, ('nvme-mi.admin.orphan_response && !nvme-mi.admin.opcode'
                 ' && !nvme-mi.response_to && !nvme-mi.response_time')),
            (5, ('nvme-mi.response_to == 1 && !nvme-mi.admin.orphan_response'
                 ' && nvme-mi.admin.opcode == 0x06')),
            (6, 'nvme-mi.response_to == 3 && !nvme-mi.mi.orphan_response'),
        ]))

    def test_links(self, fields_table):
        """The commit decision is stored per frame, so both passes agree."""
        t = section(fields_table(self.FILE, ('nvme-mi', 'nvme-mi.response_to', 'nvme-mi.response_in',
                                     'nvme-mi.status_absent'), two_pass=True), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 7))
        assert column(t, 'nvme-mi.response_to') == {5: '1', 6: '3'}
        assert column(t, 'nvme-mi.response_in') == {1: '5', 3: '6'}
        # Every response carries its STATUS; only the type is wrong.
        assert column(t, 'nvme-mi.status_absent') == {}


class TestNvmeMiAdminLogpageWindowed:
    """Get Log Page responses windowed by LPO and DOFST together (MI 2.2 Figures 142/143)."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 2

    def test_windowed_fields(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # SMART Data Units at DOFST 32 alone, then at LPO 16 + DOFST 16.
            (4, ('nvme.cmd.get_logpage.smart.dur == 10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f'
                 ' && nvme.cmd.get_logpage.smart.duw == 20:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f')),
            (6, ('nvme.cmd.get_logpage.smart.dur == 40:41:42:43:44:45:46:47:48:49:4a:4b:4c:4d:4e:4f'
                 ' && nvme.cmd.get_logpage.smart.duw == 50:51:52:53:54:55:56:57:58:59:5a:5b:5c:5d:5e:5f')),
            (8, 'nvme.cmd.get_logpage.errinf.csi == 0x5756555453525150'),
            (10, 'nvme.cmd.get_logpage.fw_slot.frs.s1.ascii == "WIRESHK1"'),
            (14, 'nvme.cmd.get_logpage.changed_nslist == 0x00000042'),
            (16, 'nvme.cmd.get_logpage.egroup.dur == 60:61:62:63:64:65:66:67:68:69:6a:6b:6c:6d:6e:6f'),
            (18, 'nvme.cmd.get_logpage.egroup.rsvd2[0:4] == 00:01:02:03'),
            (20, 'nvme.cmd.get_logpage.pred_lat.dtwin_rt == 8608196880778817904'),
            (22, 'nvme.cmd.get_logpage.reserv_notif.lpt == 7'),
            # An ordinary Sanitize Status page: the trailing field renders, and
            # bytes 47:32 and SSTAT 10:9 are fields, not Reserved (Figure 302).
            (24, ('nvme.cmd.get_logpage.sanitize.rsvd == 90:91:92:93:94:95:96:97:98:99:9a:9b:9c:9d:9e:9f'
                  ' && nvme.cmd.get_logpage.sanitize.sstat.mvcncld == 1 && nvme.cmd.get_logpage.sanitize.sstat.nde == 1'
                  ' && nvme.cmd.get_logpage.sanitize.sstat.gde == 0 && nvme.cmd.get_logpage.sanitize.sstat.sos == 2'
                  ' && nvme.cmd.get_logpage.sanitize.etpvds == 90 && nvme.cmd.get_logpage.sanitize.ssi.sans == 5'
                  ' && nvme.cmd.get_logpage.sanitize.ssi.fails == 2 && nvme.cmd.get_logpage.sanitize.mnsoip == 4'
                  ' && nvme.cmd.get_logpage.sanitize.stnsid == 0x2a')),
            # IOCS0 sits at byte 1024 (Figure 213), not 1028.
            (34, 'nvme.cmd.get_logpage.cmd_and_eff.cseds == 0x5a5a0002'),
            (36, 'nvme.cmd.get_logpage.smart.ts.s1 == 300'),
            (46, 'nvme.cmd.get_logpage.selftest.res.poh == 3735928559'),
            (48, 'nvme.cmd.get_logpage.fw_slot.rsvd1[0:8] == 46:57:52:53:56:44:30:31'),
            (62, 'nvme.cmd.get_logpage.pred_lat_aggreg.nset == 0xbeef'),
            (68, 'nvme.cmd.get_logpage.fw_slot.afi == 0x02'),
            (70, 'nvme.cmd.get_logpage.ana.grp.id == 0x2a'),
            (72, ('nvme.cmd.get_logpage.cmd_and_eff.cseds == 0x1111ff01 && nvme.cmd.get_logpage.cmd_and_eff.cseds == 0x22220001'
                  ' && nvme.cmd.get_logpage.cmd_and_eff.cseds == 0x33330002'
                  ' && nvme.cmd.get_logpage.cmd_and_eff.cseds == 0x44440003')),
            (74, ('nvme.cmd.get_logpage.lba_status.nel.ne.neid == 0x2a && nvme.cmd.get_logpage.lba_status.nel.ne.nlrd == 2'
                  ' && nvme.cmd.get_logpage.lba_status.nel.ne.ratype == 0x10'
                  ' && nvme.cmd.get_logpage.lba_status.nel.ne.rd.rslba == 0x1111222233334444'
                  ' && nvme.cmd.get_logpage.lba_status.nel.ne.rd.rnlb == 0x55556666'
                  ' && nvme.cmd.get_logpage.lba_status.nel.ne.rd.rslba == 0x0123456789abcdef'
                  ' && nvme.cmd.get_logpage.lba_status.nel.ne.rd.rnlb == 0xbeef')),
            # NLSLNE ends the walk on F92, LSLPLEN on F94 (NVM CS 1.2 Figure 109).
            (92, 'nvme.cmd.get_logpage.lba_status.lslplen == 80 && nvme.cmd.get_logpage.lba_status.nlslne == 1'),
            (94, 'nvme.cmd.get_logpage.lba_status.lslplen == 48 && nvme.cmd.get_logpage.lba_status.nlslne == 2'),
            # LPO 10 decodes as if bits 1:0 were cleared (Figure 203).
            (128, 'nvme.cmd.get_logpage.fw_slot.frs.s1.ascii == "MASKED08"'),
        ]))

    def test_field_values_and_censuses(self, fields_table):
        ana = ('nvme.cmd.get_logpage.ana.grp.id', 'nvme.cmd.get_logpage.ana.grp.nsid', 'nvme.cmd.get_logpage.ana.grp.anasa')
        cseds = ('nvme.cmd.get_logpage.cmd_and_eff.cseds.csupp',
                 'nvme.cmd.get_logpage.cmd_and_eff.cseds.rsvd0',
                 'nvme.cmd.get_logpage.cmd_and_eff.cseds.cser',
                 'nvme.cmd.get_logpage.cmd_and_eff.cseds.cse',
                 'nvme.cmd.get_logpage.cmd_and_eff.cseds.uss',
                 'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp')
        fsp = ('nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.nscpe',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.cscpe',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.nsetscpe',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.egscpe',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.dscpe',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.nsscpe',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.cdqscp',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.ruhs',
               'nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.rsvd')
        mi_csp = ('nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.nscpe',
                  'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.cscpe',
                  'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.nsetscpe',
                  'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.egscpe',
                  'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.dscpe',
                  'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.nsscpe',
                  'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cseds.csp.rsvd')
        csp = ('nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.nscpe',
               'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.cscpe',
               'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.nsetscpe',
               'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.egscpe',
               'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.dscpe',
               'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.nsscpe',
               'nvme.cmd.get_logpage.cmd_and_eff.cseds.csp.rsvd')
        lba = ('nvme.cmd.get_logpage.lba_status.nel.ne.neid',
               'nvme.cmd.get_logpage.lba_status.nel.ne.nlrd',
               'nvme.cmd.get_logpage.lba_status.nel.ne.ratype',
               'nvme.cmd.get_logpage.lba_status.nel.ne.rd.rslba',
               'nvme.cmd.get_logpage.lba_status.nel.ne.rd.rnlb')
        telemetry = ('nvme.cmd.get_logpage.telemetry.li', 'nvme.cmd.get_logpage.telemetry.ieee',
                     'nvme.cmd.get_logpage.telemetry.da1lb',
                     'nvme.cmd.get_logpage.telemetry.da4lb',
                     'nvme.cmd.get_logpage.telemetry.scope',
                     'nvme.cmd.get_logpage.telemetry.dgn', 'nvme.cmd.get_logpage.telemetry.ri')
        lockdown = ('nvme.cmd.get_logpage.cmd_feat_lockdown.cfila',
                    'nvme.cmd.get_logpage.cmd_feat_lockdown.cfila.ss',
                    'nvme.cmd.get_logpage.cmd_feat_lockdown.lngth',
                    'nvme.cmd.get_logpage.cmd_feat_lockdown.cfil',
                    'nvme.cmd.get_logpage.cmd_feat_lockdown.rsvd1')
        fields = (('nvme-mi', '_ws.malformed', '_ws.malformed.expert', '_ws.expert',
                   '_ws.expert.message', 'nvme.window_decode_skipped',
                   'nvme.cmd.get_logpage.window_misaligned',
                   'nvme.cmd.get_logpage.lpo_misaligned', 'nvme.cmd.get_logpage.lpo', 'nvme.cmd.get_logpage.dword14.ot',
                   'nvme.cmd.get_logpage.sanitize.rsvd', 'nvme.cmd.get_logpage.egroup.rsvd2', 'nvme.cmd.get_logpage.pred_lat.rsvd3',
                   'nvme.cmd.get_logpage.telemetry.db', 'nvme.cmd.get_logpage.supported.lids', 'nvme.cmd.get_logpage.changed_nslist',
                   'nvme.cmd.get_logpage.lba_status.lslplen', 'nvme.cmd.get_logpage.pred_lat_aggreg.ne',
                   'nvme.cmd.get_logpage.pred_lat_aggreg.nset',
                   'nvme.cmd.get_logpage.pred_lat_aggreg.fill', 'nvme.cmd.get_logpage.egroup_agreg.eg',
                   'nvme.cmd.get_logpage.egroup_agreg.fill')
                  + ana + cseds + fsp + mi_csp + csp + lba + telemetry + lockdown)
        t = section(fields_table(self.FILE, fields), self.SPAN)

        def row(frame, names):
            return [t[frame][n] for n in names]

        assert list(column(t, 'nvme-mi')) == list(range(1, 129))
        assert column(t, '_ws.malformed.expert') == {}
        # Short transfers that used to underflow `len` decode cleanly.
        assert not any(t[n]['_ws.malformed'] for n in (12, 18, 34, 38, 40, 42, 44))
        # Trailing fields stop at the 512-byte page end, never past it.
        for frame, name, size in ((50, 'nvme.cmd.get_logpage.sanitize.rsvd', 464), (52, 'nvme.cmd.get_logpage.egroup.rsvd2', 312),
                                  (54, 'nvme.cmd.get_logpage.pred_lat.rsvd3', 312)):
            value = t[frame][name]
            assert len(value) == 2 * size and value.endswith('cafebabe'), (frame, len(value))
        assert t[60]['nvme.cmd.get_logpage.telemetry.db'] == '5a' * 512
        # Windows that start mid-record place nothing and say so.
        assert list(column(t, 'nvme.cmd.get_logpage.window_misaligned')) == [64, 66, 98, 102, 104]
        assert (t[64]['nvme.cmd.get_logpage.supported.lids'], t[66]['nvme.cmd.get_logpage.changed_nslist']) == ('', '')
        assert [row(n, ('nvme.cmd.get_logpage.pred_lat_aggreg.nset', 'nvme.cmd.get_logpage.egroup_agreg.eg')) for n in
                (102, 104, 106, 108)] == [
            ['', ''], ['', ''], ['0xdead,0xbeef,0xf00d', ''], ['', '0xdead,0xbeef,0xf00d']]
        # An ANA window past the header has no NAGD: the count is inferred.
        assert note_frames(t, SKIP_ANA_COUNT) == [70, 76, 78]
        assert expert_frames(t, SKIP_ANA_COUNT) == []
        assert row(76, ana) == row(78, ana) == [
            '0x00000011,0x00000022', '0x00000101,0x00000202', '0x31,0x31']
        # A saturated offset cannot be placed in the LBA Status page (an
        # undecoded note, not a malformed one); DOFST 16 can.
        assert row(80, (lba[0], 'nvme.cmd.get_logpage.lba_status.lslplen', 'nvme.cmd.get_logpage.window_misaligned')) == [
            '', '', '']
        assert t[80]['nvme.window_decode_skipped'] == SKIP_RAW
        assert t[80]['_ws.expert.message'] == ''
        assert row(82, lba) == ['0x0000005b', '1', '0x10', '0x00000000deadbeef', '4660']
        # LPO 2**32 must not narrow to a first window.
        assert row(84, telemetry) == [''] * len(telemetry)
        # Event Aggregate pages: a 0000h inside NUMENT is an entry (F118);
        # without NUMENT the first 0000h ends the walk and the rest is fill.
        assert row(118, ('nvme.cmd.get_logpage.pred_lat_aggreg.ne', 'nvme.cmd.get_logpage.pred_lat_aggreg.nset')) == [
            '2', '0x0005,0x0000']
        assert [row(n, ('nvme.cmd.get_logpage.pred_lat_aggreg.ne', 'nvme.cmd.get_logpage.pred_lat_aggreg.nset',
                        'nvme.cmd.get_logpage.egroup_agreg.eg', '_ws.expert')) for n in (114, 116, 120)] == [
            ['1', '0x0005', '', ''], ['', '0x0005', '', ''], ['', '', '0x0007', '']]
        assert (t[116]['nvme.cmd.get_logpage.pred_lat_aggreg.fill'], t[120]['nvme.cmd.get_logpage.egroup_agreg.fill']) == (
            '000000000000', '000000000000')
        assert row(62, ('nvme.cmd.get_logpage.pred_lat_aggreg.nset', '_ws.expert',
                        'nvme.cmd.get_logpage.pred_lat_aggreg.fill')) == ['0xbeef', '', '000000adde']
        # Scope bits: Base 2.4 Figure 271 (FSP) has CDQSCP at bit 6 and RUHS
        # at bit 7, Figures 214/269 (CSP) reserve 11:6.
        assert row(110, fsp) == ['False,True,False'] * 6 + [
            'True,False,False', 'False,False,True', '0x00000000,0x00000000,0x0000000f']
        assert row(112, mi_csp) == ['False,True,False'] * 6 + [
            '0x00000001,0x00000000,0x0000003f']
        assert row(96, csp) == ['True,False'] * 6 + ['0x00000000,0x0000003f']
        # Figure 214: CSER 15:14 and CSP 31:20 are fields, Reserved is 13:05.
        assert row(96, cseds) == ['True,True', '0x00000000,0x00000155',
                                  '0x00000001,0x00000002', '0x00000002,0x00000000',
                                  'True,False', '0x0000003f,0x00000fc0']
        # Command and Feature Lockdown (Figure 271): a window past LNGTH is
        # not walked and says so (F126); the Reserved run stops at byte 511.
        # The ANA (F70-F78) and LBA Status (F80, and F82 without NLSLNE) notes
        # above share the field.
        assert list(column(t, 'nvme.window_decode_skipped')) == [
            26, 56, 58, 70, 76, 78, 80, 82, 126]
        assert list(column(t, 'nvme.cmd.get_logpage.cmd_feat_lockdown.cfil')) == [122, 124]
        assert row(122, lockdown[1:4]) == ['0x00', '8', '0x00,0x01,0x02,0x04,0x05,0x06,0x08,0x09']
        assert not t[124]['nvme.cmd.get_logpage.cmd_feat_lockdown.rsvd1'].endswith('deadbeefdeadbeef')
        assert row(126, (lockdown[0], lockdown[2], lockdown[3], lockdown[4],
                         'nvme.window_decode_skipped', 'nvme.cmd.get_logpage.window_misaligned',
                         '_ws.expert.message')) == [
            '', '', '', '', SKIP_RAW, '', '']
        # A misaligned LPO is flagged on the request (Figure 203).
        assert list(column(t, 'nvme.cmd.get_logpage.lpo_misaligned')) == [127]
        assert row(127, ('nvme.cmd.get_logpage.lpo', 'nvme.cmd.get_logpage.dword14.ot', '_ws.expert.message')) == [
            '10', 'False',
            ('Log Page Offset 10 is not dword aligned (bits 1:0 shall be cleared to 00b):'
            ' the controller may abort with Invalid Field in Command or operate as if the'
            ' offset were 8, which is how a response is decoded here')]

    def test_labels_extents_and_nesting(self, dissect_pdml):
        """Labels and item extents, visible only in PDML."""
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        def depths(frame, name):
            return field_depths(p[frame], name)

        entries = p.fields(100, 'nvme.cmd.get_logpage.errinf.entry')
        assert [f.get('showname') for f in entries] == [
            f'Error Information Log Entry {n}' for n in (2, 3, 4)]
        assert [f.get('size') for f in entries] == ['64', '64', '8']
        assert len(set(depths(100, 'nvme.cmd.get_logpage.errinf.entry'))) == 1
        assert p.shows(100, 'nvme.cmd.get_logpage.errinf.errcnt') == ['47874', '47875', '47876']
        assert p.shows(100, 'nvme.cmd.get_logpage.errinf.opc') == ['0x31', '0x32']
        assert p.field(24, 'nvme.cmd.get_logpage.sanitize.sstat.sos')['showname'].endswith(
            'Sanitize Operation Status (SOS): Sanitizing (0x2)')
        for frame, name, label in (
                (28, 'nvme.cmd.get_logpage.feat_sup_and_eff.fidx', 'FID 01h Supported and Effects'),
                (30, 'nvme.cmd.get_logpage.mi_cmd_sup_and_eff.cs', 'MI Command Opcode 01h Supported and Effects'),
                (32, 'nvme.cmd.get_logpage.supported.lids', 'Log Page Identifier Supported 2 (LIDS2), LID 02h')):
            first = p.field(frame, name)
            assert (first['showname'], first['show']) == (label, '01:00:00:00'), frame
        assert p.shownames(72, 'nvme.cmd.get_logpage.cmd_and_eff.cs') == [
            'Admin Command Supported 255 (ACS255)', 'I/O Command Supported 0 (IOCS0)',
            'I/O Command Supported 1 (IOCS1)', 'I/O Command Supported 2 (IOCS2)']
        assert len(set(depths(72, 'nvme.cmd.get_logpage.cmd_and_eff.cs')[1:])) == 1
        assert p.shownames(88, 'nvme.cmd.get_logpage.cmd_and_eff.cs') == [
            'I/O Command Supported 254 (IOCS254)', 'I/O Command Supported 255 (IOCS255)']
        assert p.shownames(90, 'nvme.cmd.get_logpage.cmd_and_eff.cs') == p.shownames(98, 'nvme.cmd.get_logpage.cmd_and_eff.cs') == []
        assert len(p.fields(74, 'nvme.cmd.get_logpage.lba_status.nel.ne.rd')) == 2
        assert len(set(depths(74, 'nvme.cmd.get_logpage.lba_status.nel.ne.rd'))) == 1
        assert p.field(74, 'nvme.cmd.get_logpage.lba_status.nel.ne')['size'] == '48'
        assert len(p.fields(74, 'nvme.cmd.get_logpage.lba_status.nel')) == 1
        assert len(p.fields(92, 'nvme.cmd.get_logpage.lba_status.nel.ne')) == 1
        assert p.shows(92, 'nvme.cmd.get_logpage.lba_status.nel.ne.neid') == ['0x0000005b']
        assert len(p.fields(94, 'nvme.cmd.get_logpage.lba_status.nel.ne')) == 1
        assert p.field(94, 'nvme.cmd.get_logpage.lba_status.nel')['size'] == '32'
        assert p.field(46, 'nvme.cmd.get_logpage.selftest.res')['size'] == '28'
        assert p.field(46, 'nvme.cmd.get_logpage.selftest.res.status.type')['showname'].endswith(
            'Self-test Code (DSTC): Entry is empty (0x0)')
        for frame in (84, 86):
            assert p.shownames(frame, 'nvme.cmd.get_logpage.telemetry.db') == [
                'Telemetry Data Block: Telemetry Host-Initiated data block 8388608',
                'Telemetry Data Block: Telemetry Host-Initiated data block 8388609'], frame
        assert p.field(96, 'nvme.cmd.get_logpage.cmd_and_eff.cseds.cser')['showname'].endswith(
            'Command Submission and Execution Relaxations (CSER): '
            'No other outstanding Admin command affecting any namespace (0x1)')
        assert 'UUID Selection Supported (USS)' in p.field(
            34, 'nvme.cmd.get_logpage.cmd_and_eff.cseds.uss')['showname']
        for frame in (122, 124):
            rsvd = p.field(frame, 'nvme.cmd.get_logpage.cmd_feat_lockdown.rsvd1')
            assert (rsvd['pos'], rsvd['size']) == ('52', '500'), frame

    def test_index_offsets_are_not_misaligned(self, tshark_fields):
        """Under Offset Type the LPO is an index, so no alignment applies."""
        assert tshark_fields(self.FILE, 'nvme.cmd.get_logpage.lpo & 3 && '
                                        'nvme.cmd.get_logpage.dword14.ot == 1').split() == [
            '27', '241', '243', '245', '247', '249', '251', '459', '461', '463']
        assert tshark_fields(self.FILE, 'nvme.cmd.get_logpage.lpo_misaligned').split() == [
            str(frame_in(self.SPAN, 127))]


class TestNvmeMiFeaturesWindowed:
    """Set/Get Features transfer decoders under a Data Offset."""

    FILE = 'nvme-mi-admin-features.pcapng'
    SECTION = 2

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, 'nvme.set_features.apst == 0x9796959493929190'),
            (4, 'nvme.get_features.tst == 0xa7a6a5a4a3a2a1a0'),
            (6, 'nvme.set_features.plmc.dtwinrt == 0xd7d6d5d4d3d2d1d0'),
            (10, 'nvme.set_features.plmc.rsvd1 == 11:22:33:44:55:66:77:88'),
            (12, 'nvme.set_features.hbs.rsvd == aa:bb:cc'),
            (18, ('nvme.set_features.hbs.acre == 0x01'
                  ' && nvme.set_features.hbs.etdas == 0x01'
                  ' && nvme.set_features.hbs.lbafee == 0x01'
                  ' && nvme.set_features.hbs.hdisns == 0x00'
                  ' && nvme.set_features.hbs.cdfe.cdf2e == 1'
                  ' && nvme.set_features.hbs.cdfe.cdf3e == 1'
                  ' && nvme.set_features.hbs.cdfe.cdf4e == 0')),
            (20, ('nvme.set_features.lbart.type == 0x02'
                  ' && nvme.set_features.lbart.slba == 0x1000'
                  ' && nvme.set_features.lbart.nlb == 0xff'
                  ' && nvme.set_features.lbart.type == 0x03'
                  ' && nvme.set_features.lbart.slba == 0x2000'
                  ' && nvme.set_features.lbart.nlb == 0x1ff')),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.malformed', '_ws.expert.message', 'nvme.set_features.plmc.rsvd1',
            'nvme.set_features.hbs.rsvd', 'nvme.set_features.hmd.nmed', 'nvme.data')), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 23))
        # The short PLMC/HBS transfers and the rest decode without throwing.
        assert column(t, '_ws.malformed') == {}
        # The trailing run stops at the structure's 512-byte end (sentinel).
        for frame, name in ((14, 'nvme.set_features.plmc.rsvd1'), (16, 'nvme.set_features.hbs.rsvd')):
            assert len(t[frame][name]) == 32 * 2 and t[frame][name].endswith('cafebabe'), frame
        # NMED and the descriptor list start at byte 0, so a later window
        # cannot be realigned: raw bytes, no NMED.
        assert [t[22][n] for n in ('nvme.set_features.hmd.nmed', 'nvme.data')] == [
            '', '7562756e74752d32342e303400000000']
        assert t[22]['_ws.expert.message'] == ''


class TestNvmeMiNmimtError:
    """Error responses that echo a Reserved NMIMT (MI 2.2 Figures 28-32)."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 6
    PAIRS = ((1, 9), (15, 17))
    # frame: (status, PEL byte, PEL bit)
    COMMON = ((5, (4, 1, 3)), (6, (4, 1, 3)), (8, (4, 1, 3)), (11, (4, 2, 1)),
              (13, (4, 1, 3)), (16, (4, 1, 3)), (19, (2, None, None)), (20, (2, None, None)))
    OPAQUE = frozenset({2, 3, 4, 7, 10, 12, 14, 18})
    EXPERTS = (('nvme-mi.reserved_type', OPAQUE), ('nvme-mi.mic_bad', {6, 12}))

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_common_errors_and_bounded_links(self, dissect_pdml, two_pass):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=two_pass), self.SPAN)
        assert len(p.packets) == 20
        pairs, common = dict(self.PAIRS), dict(self.COMMON)
        replies = {response: request for request, response in self.PAIRS}
        for number, packet in p.packets.items():
            fields = {field.get('name'): field for field in packet.iter('field')}

            def value(name, fields=fields):
                if name not in fields:
                    return None
                show = fields[name].get('show')
                return str(int(show) - self.SPAN[0] + 1) if name in FRAME_LINKS else show

            expected_to = replies.get(number)
            expected_in = pairs.get(number) if two_pass else None
            assert value('nvme-mi.response_to') == (
                str(expected_to) if expected_to is not None else None), number
            assert value('nvme-mi.response_in') == (
                str(expected_in) if expected_in is not None else None), number
            assert value('nvme-mi.response_time') == (
                f'{number - expected_to}.000000000' if expected_to else None), number
            assert 'nvme-mi.req_superseded' not in fields, number
            assert 'nvme-mi.response_is_mpr' not in fields, number
            for name, frames in self.EXPERTS:
                assert (name in fields) == (number in frames), (number, name)
            assert ('nvme-mi.mic_unverified' in fields) == (number in {7, 19}), number
            assert len(packet.findall(".//field[@name='_ws.expert']")) == sum(
                number in frames for _, frames in self.EXPERTS), number
            assert ('nvme-mi.mic_unverified' in fields) == (number in {7, 19}), number
            if number not in (1, 9, 15, 17):
                for proto in ('nvme-mi.admin', 'nvme-mi.mi', 'nvme-mi.control'):
                    assert packet.find(f".//proto[@name='{proto}']") is None, number
            if number in common:
                status, byte, bit = common[number]
                assert int(value('nvme-mi.status'), 0) == status, number
                assert (fields['nvme-mi.status'].get('pos'),
                        fields['nvme-mi.status'].get('size')) == ('24', '1'), number
                assert value('nvme-mi.pel.byte') == (str(byte) if byte is not None else None)
                assert value('nvme-mi.pel.bit') == (str(bit) if bit is not None else None)
                assert 'nvme-mi.reserved_type' not in fields, number
                assert 'data.data' not in fields, number
                assert ('nvme-mi.resp_reserved' in fields) == (status == 2), number
                if status == 4:
                    assert (fields['nvme-mi.pel.bit'].get('pos'),
                            fields['nvme-mi.pel.bit'].get('size')) == ('25', '1'), number
                    assert (fields['nvme-mi.pel.byte'].get('pos'),
                            fields['nvme-mi.pel.byte'].get('size')) == ('26', '2'), number
            else:
                for name in ('nvme-mi.status', 'nvme-mi.pel.byte', 'nvme-mi.pel.bit'):
                    assert name not in fields, (number, name)
            if number in self.OPAQUE:
                assert 'nvme-mi.reserved_type' in fields and 'data.data' in fields, number
            if number in (8, 11, 20):
                assert '_ws.expert' not in fields, number
        assert p.field(9, 'nvme-mi.admin.opcode')['show'] == '0x06'

    def test_expert_frames(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert set(p.frames_with('_ws.expert')) == self.OPAQUE | {6}


class TestNvmeMiReservedType:
    """Message types that own no Command Slot (Figure 20)."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 3

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, ('nvme-mi.reserved_type && data.data && !nvme-mi.admin && !nvme-mi.mi'
                ' && !nvme-mi.control')),
            (3, 'nvme-mi.type == 0x5 && !nvme-mi.reserved_type'),
            (4, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.cqe_dw0 == 0x5EED0005'),
        ]))

    def test_slotless_types_leave_the_slot_alone(self, fields_table):
        t = section(fields_table(self.FILE, ('nvme-mi.reserved_type', '_ws.col.info',
                                     'nvme-mi.req_superseded', 'nvme-mi.response_in',
                                     'nvme-mi.response_to'), two_pass=True), self.SPAN)
        assert list(column(t, 'nvme-mi.reserved_type')) == [2]
        assert 'Asynchronous Event' in t[3]['_ws.col.info']
        assert 'Reserved' not in t[3]['_ws.col.info']
        assert column(t, 'nvme-mi.req_superseded') == {}
        assert {n: (r['nvme-mi.response_in'], r['nvme-mi.response_to']) for n, r in t.items()} == {
            1: ('4', ''), 2: ('', ''), 3: ('', ''), 4: ('', '1')}


class TestNvmeMiNullDestination:
    """Pairing of responses to Null Destination EID requests (DSP0236 Table 2)."""

    FILE = 'nvme-mi-transactions.pcapng'
    #: span: ({request: response}, {orphan response}, {response: its opcode})
    SPANS: ClassVar = {
        # F8 and F9 are on different SLL2 interface indexes, so F9 is no answer.
        'sll2': ((288, 296), {1: 2, 3: 4, 5: 6}, {7, 9},
                 {2: '0x01', 4: '0x04', 6: '0x01'}),
        'smbus': ((297, 304), {1: 2, 3: 4, 5: 6, 7: 8}, set(),
                  {2: '0x01', 4: '0x04', 6: '0x01', 8: '0x01'}),
        # NVMe-MI 2.2 section 4.2: a newer Command Message into an occupied
        # Command Slot implicitly aborts the older one, so the response
        # answers F4, not F3, and F3 is left unanswered.
        'smbus_unanswered': ((305, 311), {1: 2, 4: 5, 6: 7}, set(),
                             {2: '0x01', 5: '0x01', 7: '0x01'}),
        # The other way round: a stale null-destination request does not take
        # the response from a newer EID-addressed one.
        'smbus_stale_null': ((312, 314), {2: 3}, set(), {3: '0x04'}),
        'sll2_stale_null': ((315, 317), {2: 3}, set(), {3: '0x04'}),
        'sll2_version': ((318, 321), {1: 2, 3: 4}, set(),
                         {2: '0x00', 4: '0x01'}),
    }

    @pytest.mark.parametrize('name', SPANS)
    def test_links(self, fields_table, name):
        span, pairs, orphans, opcodes = self.SPANS[name]
        t = section(fields_table(self.FILE, (
            'nvme-mi.ror', 'nvme-mi.response_to', 'nvme-mi.response_in',
            'nvme-mi.req_superseded', 'nvme-mi.mi.orphan_response', 'nvme-mi.mi.opcode',
            '_ws.expert.message'), two_pass=True), span)
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == {
            rsp: req for req, rsp in pairs.items()}
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == pairs
        assert set(column(t, 'nvme-mi.mi.orphan_response')) == orphans
        assert column(t, 'nvme-mi.req_superseded') == {}
        responses = {n for n, row in t.items() if row['nvme-mi.ror'] == 'True'}
        assert {n: v for n, v in column(t, 'nvme-mi.mi.opcode').items()
                if n in responses} == opcodes
        # Nothing but the orphan responses' own expert.
        assert set(column(t, '_ws.expert.message')) == orphans


class TestNvmeMiReplayAlias:
    """A Replay to the Null Destination EID does not pair with the assigned EID's response."""

    FILE = 'nvme-mi-transactions.pcapng'
    #: span: (response_to, two-pass response_in, {replay: (replay_of,
    #: replay_request)}, orphans, {response: its opcode}, frames with experts)
    SPANS: ClassVar = {
        # F7 answers F6 and frees its slot for F8.
        'stale': ((322, 330), {2: 1, 4: 3, 7: 6, 9: 8}, {1: 2, 3: 4, 6: 7, 8: 9},
                  {5: (2, 3)}, set(), {2: '0x00', 5: '0x00', 7: '0x04', 9: '0x01'},
                  {5}),
        # F8 answers nothing.
        'abort': ((331, 338), {2: 1, 4: 3, 7: 6}, {1: 2, 3: 4, 6: 7},
                  {5: (2, 3)}, {8}, {2: '0x00', 5: '0x00'}, {5, 8}),
        # F7 is not F2's replay and answers nothing.
        'between': ((346, 352), {2: 1, 4: 3, 6: 5}, {1: 2, 3: 4, 5: 6},
                    {}, {7}, {2: '0x00', 4: '0x04'}, {7}),
    }

    @pytest.mark.parametrize('name', SPANS)
    def test_links(self, fields_table, name):
        span, response_to, response_in, replays, orphans, opcodes, experts = self.SPANS[name]
        t = section(fields_table(self.FILE, (
            'frame.protocols', 'nvme-mi.ror', 'nvme-mi.response_to', 'nvme-mi.response_in',
            'nvme-mi.replay_of', 'nvme-mi.replay_request', 'nvme-mi.req_superseded',
            'nvme-mi.mi.orphan_response', 'nvme-mi.mi.opcode', '_ws.expert.message'),
            two_pass=True), span)
        assert 'mctp.smbus' in t[1]['frame.protocols']
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == response_to
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == response_in
        assert {n: (int(t[n]['nvme-mi.replay_of']), int(v))
                for n, v in column(t, 'nvme-mi.replay_request').items()} == replays
        assert set(column(t, 'nvme-mi.replay_of')) == set(replays)
        assert column(t, 'nvme-mi.req_superseded') == {}
        assert set(column(t, 'nvme-mi.mi.orphan_response')) == orphans
        responses = {n for n, row in t.items() if row['nvme-mi.ror'] == 'True'}
        assert {n: v for n, v in column(t, 'nvme-mi.mi.opcode').items()
                if n in responses} == opcodes
        # The refused replay's bad MIC and the orphan's note, nothing else.
        assert set(column(t, '_ws.expert.message')) == experts


class TestNvmeMiReplayLostOriginal:
    """A Replay whose original response never reached NVMe-MI."""

    FILE = 'nvme-mi-transactions.pcapng'
    #: span: (response_to, two-pass response_in, {replay: (replay_of or None,
    #: replay_request)}, orphans, {response: its opcode}, frames with experts)
    SPANS: ClassVar = {
        # F8 answers F1 and frees its slot for F13; F12 replays F8.
        'transmit': ((353, 366), {4: 3, 6: 5, 8: 1, 10: 9, 12: 1, 14: 13},
                     {1: 8, 3: 4, 5: 6, 9: 10, 13: 14},
                     {8: (None, 5), 12: (8, 9)}, set(),
                     {8: '0x00', 12: '0x00', 14: '0x01'}, {8, 12}),
        # The suffix is kept raw, so no opcode, but it still answers F1.
        'partial': ((367, 375), {4: 3, 6: 5, 7: 1, 9: 8}, {1: 7, 3: 4, 5: 6, 8: 9},
                    {7: (None, 5)}, set(), {9: '0x01'}, {7}),
        # A Replay to the Null Destination EID is not answered from 1Eh.
        'between': ((386, 392), {4: 3, 6: 5}, {3: 4, 5: 6},
                    {}, {7}, {4: '0x04'}, {7}),
        # Neither another NMIMT nor another slot is the replay.
        'mismatch': ((393, 402), {4: 3, 8: 1, 10: 9}, {1: 8, 3: 4, 9: 10},
                     {8: (None, 3)}, {6},                      {8: '0x00', 10: '0x01'}, {5, 6, 8}),
        # F7 and F9 clear an expectation that holds no response.  No replay
        # was seen, so F1 keeps its slot and F9 supersedes it.
        'unanswered': ((403, 412), {4: 3, 6: 5, 8: 7, 10: 9}, {3: 4, 5: 6, 7: 8, 9: 10},
                       {}, set(), {10: '0x01'}, {9}),
    }

    @pytest.mark.parametrize('name', SPANS)
    def test_links(self, fields_table, name):
        span, response_to, response_in, replays, orphans, opcodes, experts = self.SPANS[name]
        t = section(fields_table(self.FILE, (
            'frame.protocols', 'nvme-mi.ror', 'nvme-mi.response_to', 'nvme-mi.response_in',
            'nvme-mi.replay_of', 'nvme-mi.replay_request', 'nvme-mi.req_superseded',
            'nvme-mi.mi.orphan_response', 'nvme-mi.mi.opcode', 'nvme-mi.mi.ctrllist.numids',
            'nvme-mi.partial_replay', '_ws.expert.message'), two_pass=True), span)
        assert 'mctp.smbus' in t[1]['frame.protocols']
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == response_to
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == response_in
        assert {n: (int(t[n]['nvme-mi.replay_of']) if t[n]['nvme-mi.replay_of'] else None,
                    int(v))
                for n, v in column(t, 'nvme-mi.replay_request').items()} == replays
        assert set(column(t, 'nvme-mi.req_superseded')) == (
            {9} if name == 'unanswered' else set())
        assert set(column(t, 'nvme-mi.mi.orphan_response')) == orphans
        responses = {n for n, row in t.items() if row['nvme-mi.ror'] == 'True'}
        assert {n: v for n, v in column(t, 'nvme-mi.mi.opcode').items()
                if n in responses} == opcodes
        # Every whole replay decodes as F1's Controller List.
        assert column(t, 'nvme-mi.mi.ctrllist.numids') == {
            n: '40' for n in replays if n in opcodes}
        assert set(column(t, 'nvme-mi.partial_replay')) == (
            {7} if name == 'partial' else set())
        # The partial replay's note, the orphans' notes, the superseded
        # note, nothing else.
        assert set(column(t, '_ws.expert.message')) == experts


class TestNvmeMiPrimitiveRequestTime:
    """Abort and Replay act on the Command Slot as the primitive found it
    (MI 2.2 4.2.1.3, 4.2.1.5); a replayed response is the latest command's,
    also when it repeats an earlier answer (Appendix E step 3b); a bad-MIC
    request is not displaced (3.2.1, 4.2); a replay's Response Time runs from
    its Replay request (1.8.41)."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 26
    FIELDS = ('nvme-mi.response_to', 'nvme-mi.response_in', 'nvme-mi.response_time',
              'nvme-mi.replay_of', 'nvme-mi.replay_request', 'nvme-mi.req_superseded',
              'nvme-mi.mi.opcode', 'nvme-mi.mic_bad')
    LINKS: ClassVar = {2: 1, 5: 3, 7: 4, 8: 6, 10: 9, 13: 11, 14: 9, 15: 12, 17: 16, 20: 19,
                       21: 18, 23: 22, 25: 24, 28: 27, 29: 26, 31: 30, 34: 33, 35: 32, 38: 37,
                       41: 40}
    #: replayed response: (replay_of or None, its Replay request)
    REPLAYS: ClassVar = {14: (10, 11), 21: (None, 19), 29: (None, 27), 35: (None, 33)}

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_links(self, fields_table, two_pass):
        t = section(fields_table(self.FILE, self.FIELDS, two_pass=two_pass), self.SPAN)
        assert len(t) == 41
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == self.LINKS
        assert {n: (int(t[n]['nvme-mi.replay_of']) if t[n]['nvme-mi.replay_of'] else None,
                    int(v))
                for n, v in column(t, 'nvme-mi.replay_request').items()} == self.REPLAYS
        # A replay's Response Time runs from its Replay request; Request In
        # stays the command's.
        assert {n: float(v) for n, v in column(t, 'nvme-mi.response_time').items()} == {
            f: f - (self.REPLAYS[f][1] if f in self.REPLAYS else req)
            for f, req in self.LINKS.items()}
        # F6: F4, sent after the Abort, was not aborted.  F22: F21 answered
        # F18.  F37: F36 failed its MIC.  F40 is the control.
        assert list(column(t, 'nvme-mi.req_superseded')) == [6, 40]
        # Each replay decodes with the opcode of the command it answers.
        assert {f: t[f]['nvme-mi.mi.opcode'] for f in self.REPLAYS} == {
            14: '0x01', 21: '0x01', 29: '0x01', 35: '0x01'}
        assert list(column(t, 'nvme-mi.mic_bad')) == [36]
        if two_pass:
            # A replay never overwrites Response In.
            assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == {
                1: 2, 3: 5, 4: 7, 6: 8, 9: 10, 11: 13, 12: 15, 16: 17, 18: 21, 19: 20, 22: 23,
                24: 25, 26: 29, 27: 28, 30: 31, 32: 35, 33: 34, 37: 38, 40: 41}

    def test_experts(self, dissect_pdml):
        """The notes, the bad MIC and F21, nothing else: F21 is decoded as a
        Health Status Poll response, which the bytes it repeats are too short for."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: len(p.experts(n)) for n in p.packets if p.experts(n)} == {
            6: 1, 21: 1, 36: 1, 40: 1}


class TestNvmeMiNullDestinationSlot:
    """A Null Destination EID request without physical addresses holds the
    Command Slot of the endpoint that answers it, unless a newer command went
    to that slot (DSP0236 Table 2, MI 2.2 4.2); once a replay answers a
    command, nothing on the command's own tag does (4.2.1.5)."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 27
    FIELDS = ('nvme-mi.response_to', 'nvme-mi.response_in', 'nvme-mi.replay_of',
              'nvme-mi.replay_request', 'nvme-mi.req_superseded',
              'nvme-mi.mi.orphan_response', 'nvme-mi.mi.opcode')
    LINKS: ClassVar = {2: 1, 4: 3, 6: 5, 7: 3, 9: 8, 11: 10, 13: 12, 15: 14, 16: 12, 18: 17,
                       21: 19, 22: 20, 24: 23, 25: 20, 28: 27, 29: 26, 32: 31}
    #: replayed response: (replay_of or None, its Replay request)
    REPLAYS: ClassVar = {7: (4, 5), 16: (None, 14), 25: (22, 23), 29: (None, 27)}

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_links(self, fields_table, two_pass):
        t = section(fields_table(self.FILE, self.FIELDS, two_pass=two_pass), self.SPAN)
        assert len(t) == 32
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == self.LINKS
        assert {n: (int(t[n]['nvme-mi.replay_of']) if t[n]['nvme-mi.replay_of'] else None,
                    int(v))
                for n, v in column(t, 'nvme-mi.replay_request').items()} == self.REPLAYS
        # Each replay decodes with the opcode of the command it answers.
        assert {f: t[f]['nvme-mi.mi.opcode'] for f in self.REPLAYS} == {
            7: '0x01', 16: '0x01', 25: '0x04', 29: '0x01'}
        # F10: F8 was still being processed.  F17: F16 ended F12.
        assert list(column(t, 'nvme-mi.req_superseded')) == [10]
        assert list(column(t, 'nvme-mi.mi.orphan_response')) == [30]
        if two_pass:
            # F8 is never answered, and F30 does not take F26's Response In.
            assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == {
                1: 2, 3: 4, 5: 6, 10: 11, 12: 16, 14: 15, 17: 18, 19: 21, 20: 22, 23: 24,
                26: 29, 27: 28, 31: 32}

    def test_experts(self, dissect_pdml):
        """The supersede note and the orphan, nothing else."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: len(p.experts(n)) for n in p.packets if p.experts(n)} == {10: 1, 30: 1}


class TestNvmeMiReplayLatest:
    """A Replay answers the slot's latest command, whatever the bytes repeat
    (MI 2.2 4.2.1.5); a request with a bad MIC is discarded (3.2.1), so it is
    not the latest command unless the endpoint answers it."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 28
    FIELDS = ('nvme-mi.response_to', 'nvme-mi.response_in', 'nvme-mi.replay_of',
              'nvme-mi.replay_request', 'nvme-mi.req_superseded', 'nvme-mi.mic_bad',
              'nvme-mi.mi.orphan_response', 'nvme-mi.mi.opcode', 'nvme-mi.admin.opcode')
    LINKS: ClassVar = {2: 1, 5: 4, 6: 3, 8: 7, 11: 10, 12: 9, 14: 13, 17: 16, 18: 13, 20: 19,
                       23: 22, 24: 19, 26: 25, 28: 27, 30: 29, 31: 27, 34: 32, 36: 35, 37: 32,
                       39: 38, 42: 40, 43: 41, 44: 40, 46: 45, 48: 47}
    #: replayed response: (replay_of or None, its Replay request)
    REPLAYS: ClassVar = {6: (None, 4), 12: (None, 10), 18: (14, 16), 24: (20, 22),
                         31: (28, 29), 37: (34, 35), 44: (42, 41)}

    @staticmethod
    def replays(t):
        return {n: (int(t[n]['nvme-mi.replay_of']) if t[n]['nvme-mi.replay_of'] else None,
                    int(v))
                for n, v in column(t, 'nvme-mi.replay_request').items()}

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_links(self, fields_table, two_pass):
        t = section(fields_table(self.FILE, self.FIELDS, two_pass=two_pass), self.SPAN)
        assert len(t) == 48
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == self.LINKS
        assert self.replays(t) == self.REPLAYS
        # Each replay decodes with the opcode of the command it answers.
        assert {f: t[f]['nvme-mi.mi.opcode'] or t[f]['nvme-mi.admin.opcode']
                for f in self.REPLAYS} == {
            6: '0x06', 12: '0x10', 18: '0x04', 24: '0x04', 31: '0x01', 37: '0x01', 44: '0x01'}
        # F33 does not displace F32; F47 displaces F45, which was in process.
        assert list(column(t, 'nvme-mi.req_superseded')) == [47]
        assert list(column(t, 'nvme-mi.mic_bad')) == [15, 21, 27, 33, 40, 45]
        assert column(t, 'nvme-mi.mi.orphan_response') == {}
        if two_pass:
            # F15, F21 and F33 were discarded; F45 got no final response.
            assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == {
                1: 2, 3: 6, 4: 5, 7: 8, 9: 12, 10: 11, 13: 14, 16: 17, 19: 20, 22: 23, 25: 26,
                27: 28, 29: 30, 32: 34, 35: 36, 38: 39, 40: 42, 41: 43, 47: 48}

    def test_configuration_identifier(self, dissect_pdml):
        """F24 has the layout of F19's Configuration Identifier (01h), not F21's (03h)."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.field(24, 'nvme-mi.mi.config.sfreq_cur') is not None
        assert p.field(24, 'nvme-mi.mi.config.mtus_cur') is None

    def test_without_mic_checking(self, fields_table):
        """No verdict, so each request counts, as the latest command too."""
        t = section(fields_table(self.FILE, self.FIELDS,
                                 prefs={'nvme-mi.check_mic': 'FALSE'}), self.SPAN)
        # F18 has another message type than F15's response would have.
        assert self.replays(t) == {6: (None, 4), 12: (None, 10), 24: (None, 22),
                                   31: (28, 29), 37: (None, 35), 44: (42, 41)}
        assert {n: int(t[n]['nvme-mi.response_to']) for n in (24, 37)} == {24: 21, 37: 33}
        assert list(column(t, 'nvme-mi.mi.orphan_response')) == [18]
        assert list(column(t, 'nvme-mi.req_superseded')) == [33, 47]

    def test_experts(self, dissect_pdml):
        """The bad MICs and the supersede note, nothing else."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: len(p.experts(n)) for n in p.packets if p.experts(n)} == dict.fromkeys(
            (15, 21, 27, 33, 40, 45, 47), 1)


class TestNvmeMiControlPrimitiveSlots:
    """Control Primitives outstanding together on one MCTP tag: each Command
    Slot has its own (MI 2.2 Figure 20, 4.2.1), a Success to an earlier one
    takes effect, and only a command or a Replay to a slot ends the wait for
    that slot's replay (4.2.1.3, 4.2.1.5).  A response that fits two of them
    goes to the later one, with a warning that names the other, unless the NMIMT,
    the MIC, the length, an Abort or an MPR tells whose it is.  A replay whose
    MIC is not that of the response it should repeat is marked too, unless one
    of the two is not known to be right."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 29
    FIELDS = ('nvme-mi.response_to', 'nvme-mi.response_in', 'nvme-mi.response_time',
              'nvme-mi.replay_of', 'nvme-mi.replay_request', 'nvme-mi.req_superseded',
              'nvme-mi.late_control_response', 'nvme-mi.response_csi_mismatch',
              'nvme-mi.mi.orphan_response', 'nvme-mi.mi.opcode', 'nvme-mi.control.opcode',
              'nvme-mi.csi', 'nvme-mi.response_ambiguous')
    LINKS: ClassVar = {
        3: 1, 4: 2,
        7: 5, 8: 6,
        10: 9, 13: 11, 14: 12, 15: 9,
        19: 17, 20: 18, 22: 21,
        24: 23, 27: 26, 28: 25, 29: 23,
        31: 30, 33: 32, 35: 34, 37: 36, 39: 38, 40: 30, 41: 32,
        43: 42, 45: 44, 49: 46, 50: 47, 51: 48, 52: 44, 53: 42,
        55: 54, 58: 57, 60: 56, 61: 59,
        65: 64, 66: 63, 68: 67,
        70: 69, 72: 71, 74: 69, 75: 73,
        77: 76, 79: 78,
        84: 83, 85: 82, 87: 86,
        90: 88, 91: 89,
        93: 92, 96: 94, 97: 95, 99: 98,
        101: 100, 105: 102, 106: 103, 107: 104,
        109: 108, 112: 110,
        115: 114, 118: 117, 119: 116, 120: 114,
        123: 122, 124: 121,
        127: 126, 128: 125,
        132: 130, 133: 129, 134: 131,
        138: 136, 139: 137,
        141: 140, 144: 142, 145: 143,
        147: 146, 149: 148, 151: 150,
        153: 152, 155: 154, 157: 156,
        159: 158, 161: 160, 163: 162,
        165: 164, 167: 166, 170: 168, 171: 169,
        173: 172, 176: 175, 177: 174, 178: 172,
        181: 179,
        183: 182, 186: 184, 187: 182,
        189: 188, 192: 190, 193: 188, 194: 191,
        196: 195, 199: 197, 200: 198, 201: 195,
        203: 202, 205: 204, 208: 207,
        210: 209, 212: 211, 214: 213, 215: 213,
        217: 216, 219: 218, 221: 220, 222: 220,
        224: 223, 227: 225, 228: 223, 229: 226,
        231: 230, 233: 232, 235: 234,
        239: 238, 241: 240,
        243: 242, 245: 244, 247: 246,
        249: 248, 251: 250, 253: 252,
        257: 255, 258: 256,
        260: 259, 262: 261, 263: 259,
        267: 266, 268: 264,
        270: 269, 272: 271, 273: 269,
        275: 274, 277: 276, 278: 274,
        280: 279, 282: 281, 284: 283}
    #: replayed response: (the response it repeats, 0 if unseen; its Replay request)
    REPLAYS: ClassVar = {15: (10, 11), 29: (24, 25), 40: (31, 34), 41: (33, 36),
                         52: (45, 47), 53: (43, 46), 74: (70, 71),
                         120: (115, 117), 178: (173, 174), 187: (183, 184),
                         193: (189, 190), 201: (196, 197), 228: (224, 225),
                         263: (260, 261), 268: (0, 266), 273: (270, 271),
                         278: (275, 276)}
    #: An answer to a primitive with a later one to the same slot.
    LATE = (19, 28, 49, 60, 66, 105, 112, 119, 124, 128, 133, 138, 181)
    #: response: the other request that it fits as well, or the response (F260)
    #: that it should repeat but does not
    AMBIGUOUS: ClassVar = {107: 102, 123: 121, 127: 125, 138: 135, 145: 142, 151: 148,
                                 221: 218, 241: 238, 247: 244, 253: 250, 258: 255,
                                 263: 260}

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_links(self, fields_table, two_pass):
        whole = fields_table(self.FILE, self.FIELDS, two_pass=two_pass)
        t = section(whole, self.SPAN)
        assert len(t) == 284
        # The others in the file are replays without data of a response with some.
        assert [n for n in column(whole, 'nvme-mi.response_ambiguous')
                if n < frame_in(self.SPAN, 1)] == [419, 429, 443]
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == self.LINKS
        # F206 came damaged, so it has no link to its command.
        assert {n: (int(t[n]['nvme-mi.replay_of'] or 0), int(v))
                for n, v in column(t, 'nvme-mi.replay_request').items()} == {
            **self.REPLAYS, 206: (203, 204)}
        assert {n: float(v) for n, v in column(t, 'nvme-mi.response_time').items()} == {
            f: f - (self.REPLAYS[f][1] if f in self.REPLAYS else req)
            for f, req in self.LINKS.items()}
        # Each replay has the opcode of its slot's command; a part stays raw.
        assert {f: (t[f]['nvme-mi.csi'], t[f]['nvme-mi.mi.opcode']) for f in self.REPLAYS} == {
            f: ('True', '0x04') if f in (41, 52, 278) else
               ('False', '' if f in (193, 201) else '0x01') for f in self.REPLAYS}
        # Each primitive's response has the opcode of its request.
        assert {f: t[f]['nvme-mi.control.opcode'] for f in (7, 8, 87, 90, 91)} == {
            7: '0x02', 8: '0x03', 87: '0x03', 90: '0x02', 91: '0x02'}
        assert list(column(t, 'nvme-mi.late_control_response')) == list(self.LATE)
        # F84, F87 and F99 name the wrong slot; no other response does.
        assert list(column(t, 'nvme-mi.response_csi_mismatch')) == [84, 87, 99]
        assert list(column(t, 'nvme-mi.response_ambiguous')) == list(self.AMBIGUOUS)
        # F16 and F62 were aborted, so F21 and F67 supersede nothing; F216 is
        # open after its MPR, F236 and F254 without a good response.
        assert list(column(t, 'nvme-mi.req_superseded')) == [220, 240, 256]
        # F81 and F113 are parts of F77 and F109 and answer F80 and F111, whose
        # Successes are missing.
        assert list(column(t, 'nvme-mi.mi.orphan_response')) == [81, 113]
        if two_pass:
            # A replay never overwrites Response In; an MPR (F217, F275) is not it.
            assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == {
                req: f for f, req in self.LINKS.items()
                if not self.REPLAYS.get(f, (0,))[0] and f not in (217, 275)}

    def test_experts(self, dissect_pdml):
        """The late notes, the three wrong CSIs, the uncertain matches, the five
        messages with a bad MIC, the two partial replays, the superseded requests,
        and F81 and F113, whose parts of a response get the orphan note, a bad
        MIC and a Reserved Status; nothing else."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: len(p.experts(n)) for n in p.packets if p.experts(n)} == {
            **dict.fromkeys((*self.LATE, *self.AMBIGUOUS, 84, 87, 99, 180, 185,
                             193, 201, 206, 220, 237, 240, 256, 265), 1),
            81: 3, 113: 3, 138: 2}
        for f, other in self.AMBIGUOUS.items():
            text = (f'differs from the response in frame {frame_in(self.SPAN, other)}, so'
                    if f == 263 else
                    f'the Replay in frame {frame_in(self.SPAN, other)} asked for'
                    if f in (107, 145, 151, 221, 241, 247, 253, 258) else
                    f'Control Primitive in frame {frame_in(self.SPAN, other)}, which fits as well')
            assert any(text in e for e in p.experts(f)), f


class TestNvmeMiAdminIdentify:
    """Admin Identify responses decoded from their request's CNS and DOFST."""

    FILE = 'nvme-mi-admin-identify.pcapng'

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, [(n, 'nvme-mi.admin.opcode == 0x06') for n in range(1, 29)])
        assert_frames_match(self.FILE, [
            # Figure 324: CDW11 15:00 is CNSSID, and CSI is 31:24.
            (1, ('nvme.cmd.identify.dword11.cnssid == 0'
                 ' && nvme.cmd.identify.dword11.csi == 0')),
            (2, ('nvme-mi.response_to == 1'
                 ' && nvme.cmd.identify.ctrl.vid == 0x144d'
                 ' && nvme.cmd.identify.ctrl.cntlid == 0x0007'
                 ' && nvme.cmd.identify.ctrl.sn contains "SERIAL01234567890123"'
                 ' && nvme.cmd.identify.ctrl.mn contains "WIRESHARK MODEL NUMBER"'
                 # Figure 329: PSD bytes 29:23 are fields, not Reserved.
                 ' && nvme.cmd.identify.ctrl.psds.psd.epfrt == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.fqvt == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.epfvt == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.epfrts == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.fqvts == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.epfvts == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.mbw == 0'
                 ' && nvme.cmd.identify.ctrl.psds.psd.mbws == 0'
                 # Figure 328 fields that sat inside oversized Reserved runs.
                 ' && nvme.cmd.identify.ctrl.bpcap == 0x06'
                 ' && nvme.cmd.identify.ctrl.bpcap.rpmbbpwps == 0x02'
                 ' && nvme.cmd.identify.ctrl.bpcap.sfbpwps == 1'
                 ' && nvme.cmd.identify.ctrl.nssl == 0x112233'
                 ' && nvme.cmd.identify.ctrl.plsi == 0x03'
                 ' && nvme.cmd.identify.ctrl.plsi.plsepf == 1'
                 ' && nvme.cmd.identify.ctrl.plsi.plsfq == 1'
                 ' && nvme.cmd.identify.ctrl.crcap == 0x03'
                 ' && nvme.cmd.identify.ctrl.crcap.rrsup == 1'
                 ' && nvme.cmd.identify.ctrl.crcap.rgidc == 1'
                 ' && nvme.cmd.identify.ctrl.ciu == 0x5a'
                 ' && nvme.cmd.identify.ctrl.cirn == 0x0123456789abcdef'
                 ' && nvme.cmd.identify.ctrl.did == 0xbeef'
                 ' && nvme.cmd.identify.ctrl.kpioc == 0x03'
                 ' && nvme.cmd.identify.ctrl.kpioc.kpios == 1'
                 ' && nvme.cmd.identify.ctrl.kpioc.kpiosc == 1'
                 ' && nvme.cmd.identify.ctrl.mptfawr == 0x37'
                 ' && nvme.cmd.identify.ctrl.megcap == '
                 '00:00:00:00:01:00:00:00:00:00:00:00:00:00:00:00'
                 ' && nvme.cmd.identify.ctrl.tmpthha.tmpthmh == 5'
                 ' && nvme.cmd.identify.ctrl.mupa.mups == 0x02'
                 ' && nvme.cmd.identify.ctrl.cqt == 625'
                 ' && nvme.cmd.identify.ctrl.cdpa.hs3 == 1'
                 ' && nvme.cmd.identify.ctrl.mup == 1234'
                 ' && nvme.cmd.identify.ctrl.ipmsr.srv == 100'
                 ' && nvme.cmd.identify.ctrl.ipmsr.srs == 0x0004'
                 ' && nvme.cmd.identify.ctrl.msmt == 5678'
                 ' && nvme.cmd.identify.ctrl.maxdna == '
                 '3f:5b:01:00:00:00:00:00:00:00:00:00:00:00:00:00'
                 ' && nvme.cmd.identify.ctrl.maxcna == 1025'
                 ' && nvme.cmd.identify.ctrl.oaqd == 3200'
                 ' && nvme.cmd.identify.ctrl.rhiri == 90'
                 ' && nvme.cmd.identify.ctrl.hirt == 30'
                 ' && nvme.cmd.identify.ctrl.cmmrtd == 257'
                 ' && nvme.cmd.identify.ctrl.nmmrtd == 514'
                 ' && nvme.cmd.identify.ctrl.minmrtg == 12'
                 ' && nvme.cmd.identify.ctrl.maxmrtg == 42'
                 ' && nvme.cmd.identify.ctrl.trattr == 0x07'
                 ' && nvme.cmd.identify.ctrl.trattr.thmcs == 1'
                 ' && nvme.cmd.identify.ctrl.trattr.tudcs == 1'
                 ' && nvme.cmd.identify.ctrl.trattr.mrtll == 1'
                 ' && nvme.cmd.identify.ctrl.mcudmq == 771'
                 ' && nvme.cmd.identify.ctrl.mnsudmq == 1028'
                 ' && nvme.cmd.identify.ctrl.mcmr == 1285'
                 ' && nvme.cmd.identify.ctrl.nmcmr == 1542'
                 ' && nvme.cmd.identify.ctrl.mcdqpc == 1799'
                 ' && nvme.cmd.identify.ctrl.nvmeof.dctype == 0x02'
                 ' && nvme.cmd.identify.ctrl.nvmeof.ccrl == 9')),
            # NVM CS 1.2 Figure 114 bytes 103:31, which were not decoded.
            (4, ('nvme-mi.response_to == 3'
                 ' && nvme.cmd.identify.ns.nsze == 0x100000'
                 ' && nvme.cmd.identify.ns.ncap == 0x80000'
                 ' && nvme.cmd.identify.ns.rescap == 0x1f'
                 ' && nvme.cmd.identify.ns.fpi == 0x87'
                 ' && nvme.cmd.identify.ns.dlfeat == 0x19'
                 ' && nvme.cmd.identify.ns.dlfeat.drb == 0x1'
                 ' && nvme.cmd.identify.ns.dlfeat.wzds == 1'
                 ' && nvme.cmd.identify.ns.dlfeat.gds == 1'
                 ' && nvme.cmd.identify.ns.nawun == 257'
                 ' && nvme.cmd.identify.ns.nawupf == 514'
                 ' && nvme.cmd.identify.ns.nacwu == 771'
                 ' && nvme.cmd.identify.ns.nabsn == 1028'
                 ' && nvme.cmd.identify.ns.nabo == 1285'
                 ' && nvme.cmd.identify.ns.nabspf == 1542'
                 ' && nvme.cmd.identify.ns.noiob == 1799'
                 ' && nvme.cmd.identify.ns.nvmcap == '
                 '00:00:00:00:80:00:00:00:00:00:00:00:00:00:00:00'
                 ' && nvme.cmd.identify.ns.npwg == 2056'
                 ' && nvme.cmd.identify.ns.npwa == 2313'
                 ' && nvme.cmd.identify.ns.npdg == 2570'
                 ' && nvme.cmd.identify.ns.npda == 2827'
                 ' && nvme.cmd.identify.ns.nows == 3084'
                 ' && nvme.cmd.identify.ns.mssrl == 3341'
                 ' && nvme.cmd.identify.ns.mcl == 0x00112233'
                 ' && nvme.cmd.identify.ns.msrc == 43'
                 ' && nvme.cmd.identify.ns.kpios == 0x03'
                 ' && nvme.cmd.identify.ns.kpios.kpioens == 1'
                 ' && nvme.cmd.identify.ns.kpios.kpiosns == 1'
                 ' && nvme.cmd.identify.ns.nulbaf == 47'
                 ' && nvme.cmd.identify.ns.kpiodaag == 0x00445566'
                 ' && nvme.cmd.identify.ns.anagrpid == 0x0000abcd'
                 ' && nvme.cmd.identify.ns.nsattr == 0x01'
                 ' && nvme.cmd.identify.ns.nvmsetid == 0x1357'
                 ' && nvme.cmd.identify.ns.endgid == 0x2468')),
            (6, ('nvme-mi.response_to == 5'
                 ' && nvme.cmd.identify.nslist.nsid == 1'
                 ' && nvme.cmd.identify.nslist.nsid == 2'
                 ' && nvme.cmd.identify.nslist.nsid == 7')),
            (8, ('nvme-mi.response_to == 7'
                 ' && nvme.cmd.identify.nsdesc.nidt == 0x1'
                 ' && nvme.cmd.identify.nsdesc.nidl == 8'
                 ' && nvme.cmd.identify.nsdesc.nidt == 0x2'
                 ' && nvme.cmd.identify.nsdesc.nidl == 16')),
            (10, ('nvme-mi.response_to == 9'
                  ' && nvme.cmd.identify.ctrl_list.num == 3'
                  ' && nvme.cmd.identify.ctrl_list.id == 1'
                  ' && nvme.cmd.identify.ctrl_list.id == 5')),
            # DOFST 24 places the Model Number; VID (offset 0) is not here.
            (12, ('nvme-mi.response_to == 11'
                  ' && nvme.cmd.identify.ctrl.mn contains "WIRESHARK MODEL NUMBER"'
                  ' && !nvme.cmd.identify.ctrl.vid')),
            # A 64-byte window ends with NVMCAP; NPWG (65:64) is past it.
            (14, ('nvme-mi.response_to == 13'
                  ' && nvme.cmd.identify.ns.nsze == 0x100000'
                  ' && nvme.cmd.identify.ns.ncap == 0x80000'
                  ' && nvme.cmd.identify.ns.nvmcap && !nvme.cmd.identify.ns.npwg')),
            # Base 2.3 Figure 335: every field, so a wrong offset or mask fails.
            (22, ('nvme.cmd.identify.cs_ind_ns.nsfeat.vwcnp == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.nsfeat.rmedia == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.nsfeat.uidreuse == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.nmic.disns == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.nmic.shrns == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.rescap.ieks == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.rescap.eaars == 0'
                  ' && nvme.cmd.identify.cs_ind_ns.rescap.wears == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.rescap.eas == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.rescap.ptpls == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.fpi.fpis == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.fpi.rfnvm == 25'
                  ' && nvme.cmd.identify.cs_ind_ns.anagrpid == 0x12345678'
                  ' && nvme.cmd.identify.cs_ind_ns.nsattr.cwp == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.nvmsetid == 0xabcd'
                  ' && nvme.cmd.identify.cs_ind_ns.endgid == 0x1234'
                  ' && nvme.cmd.identify.cs_ind_ns.nstat.ioi == 3'
                  ' && nvme.cmd.identify.cs_ind_ns.nstat.nrdy == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.kpios.kpiosns == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.kpios.kpioens == 1'
                  ' && nvme.cmd.identify.cs_ind_ns.maxkt == 0x42'
                  ' && nvme.cmd.identify.cs_ind_ns.rgrpid == 0xcafebabe')),
        ])

    def test_field_values(self, fields_table):
        t = fields_table(self.FILE, (
            'nvme-mi.admin.opcode', '_ws.malformed.expert', '_ws.col.protocol',
            '_ws.expert.message',
            'nvme.identify.ns.lbaf.count_invalid', 'nvme.cmd.identify.ns.lbaf',
            'nvme.cmd.identify.ns.rsvd0', 'nvme.cmd.identify.ns.rsvd1',
            'nvme.cmd.identify.ns.rsvd2',
            'nvme.cmd.identify.ctrl.chsi', 'nvme.cmd.identify.ctrl.rsvd6',
            'nvme.cmd.identify.ctrl.rsvd1', 'nvme.cmd.identify.ctrl.rsvd2',
            'nvme.cmd.identify.ctrl.rsvd7', 'nvme.cmd.identify.ctrl.rsvd8',
            'nvme.cmd.identify.ctrl.rsvd4', 'nvme.cmd.identify.ctrl.rsvd9',
            'nvme.cmd.identify.ctrl.nvmeof.rsvd',
            'nvme.cmd.identify.dword11.csi', 'nvme.cmd.identify.dword11.rsvd',
            'nvme.cmd.identify.ctrl.nvmeof.fcatt', 'nvme.cmd.identify.ctrl.nvmeof.fcatt.dcm',
            'nvme.cmd.identify.ctrl.nvmeof.fcatt.nznsetids',
            'nvme.cmd.identify.ctrl.nvmeof.fcatt.rsvd',
            'nvme.cmd.identify.ctrl.mi.vwci', 'nvme.cmd.identify.ctrl.mi.vwci.vwcrv',
            'nvme.cmd.identify.ctrl.mi.vwci.vwcr'))

        def row(frame, *names):
            return [t[frame][n] for n in names]

        def nbytes(frame, *names):
            return [len(v) // 2 for v in row(frame, *names)]   # FT_BYTES is bare hex

        t = section(t, (1, 28))   # F29-F51 are the decode and response classes'
        assert list(column(t, 'nvme-mi.admin.opcode')) == list(range(1, 29))
        # F20's count expert is PI_MALFORMED; no frame throws.
        assert column(t, '_ws.malformed.expert') == {}
        assert t[2]['_ws.col.protocol'] == 'NVMe-MI'
        # Section 5.5 caps LBA Formats at 64: F20's 74 is flagged and the 64
        # that fit still decode.  F4 (2 + 47, 0's based NLBAF) has 50; MS is
        # the format index, so a wrong offset is a wrong number.
        assert list(column(t, 'nvme.identify.ns.lbaf.count_invalid')) == [20]
        assert len(t[20]['nvme.cmd.identify.ns.lbaf'].split(',')) == 64
        lbaf = t[4]['nvme.cmd.identify.ns.lbaf'].split(',')
        assert len(lbaf) == 50
        assert (lbaf[0], lbaf[15], lbaf[16], lbaf[49]) == (
            '0x00090000', '0x030c000f', '0x00090010', '0x010a0031')
        # Zero-filled Reserved runs: only their lengths show an off-by-N.
        assert nbytes(4, 'nvme.cmd.identify.ns.rsvd0', 'nvme.cmd.identify.ns.rsvd1',
                      'nvme.cmd.identify.ns.rsvd2') == [1, 4, 3]
        # Base 2.4 names byte 103 (CHSI), RMDCA (362) and 423:396.
        assert t[2]['nvme.cmd.identify.ctrl.chsi'] == '0x00'
        assert nbytes(2, 'nvme.cmd.identify.ctrl.rsvd6',
                      'nvme.cmd.identify.ctrl.rsvd1', 'nvme.cmd.identify.ctrl.rsvd2',
                      'nvme.cmd.identify.ctrl.rsvd7', 'nvme.cmd.identify.ctrl.rsvd8',
                      'nvme.cmd.identify.ctrl.rsvd4', 'nvme.cmd.identify.ctrl.rsvd9',
                      'nvme.cmd.identify.ctrl.nvmeof.rsvd') == [2, 96, 1, 5, 88, 1, 180, 240]
        assert row(17, 'nvme.cmd.identify.dword11.csi', 'nvme.cmd.identify.dword11.rsvd') == [
            '0x00000002', '0x00000000']
        # FCATT bit 1 is NZNSETIDS, not Reserved.
        assert row(2, 'nvme.cmd.identify.ctrl.nvmeof.fcatt',
                   'nvme.cmd.identify.ctrl.nvmeof.fcatt.dcm',
                   'nvme.cmd.identify.ctrl.nvmeof.fcatt.nznsetids',
                   'nvme.cmd.identify.ctrl.nvmeof.fcatt.rsvd') == ['0x03', 'True', 'True', '0x00']
        # VWCR is shown as sent, whether or not VWCRV is set; non-zero with
        # VWCRV clear it breaks a shall (Base 2.4 Figure 338 byte 254).
        assert [(n, r['nvme.cmd.identify.ctrl.mi.vwci.vwcrv'],
                 r['nvme.cmd.identify.ctrl.mi.vwci.vwcr'], r['_ws.expert.message'])
                for n, r in t.items() if r['nvme.cmd.identify.ctrl.mi.vwci']] == [
            (2, 'False', '0', ''), (16, 'False', '0', ''),
            (26, 'False', '69', ('VPD Write Cycles Remaining shall be 0h when the VPD'
              ' Write Cycles Remaining Valid bit is cleared')), (28, 'True', '69', '')]

    def test_labels_and_extents(self, dissect_pdml):
        p = dissect_pdml(self.FILE)

        def label(frame, name):
            return p.field(frame, name)['showname']

        # CNSSID is CNS-specific, not "NVM Set Identifier" (CNS 01h, 06h).
        for frame in (1, 17):
            assert label(frame, 'nvme.cmd.identify.dword11.cnssid') == (
                '.... .... .... .... 0000 0000 0000 0000 = '
                'CNS Specific Identifier (CNSSID): 0x0000')
        assert label(17, 'nvme.cmd.identify.dword11.csi').endswith(
            'Command Set Identifier (CSI): Zoned Namespace Command Set (0x02)')
        # DSTO bit 0 set means only one self-test at a time.
        sdso = label(2, 'nvme.cmd.identify.ctrl.dsto.sdso')
        assert 'Single Device Self-test Operation (SDSO)' in sdso
        assert 'Concurrent Self-Tests' not in sdso
        # LBA Formats are 383:128 with Vendor Specific right after.
        lbafs = p.field(4, 'nvme.cmd.identify.ns.lbafs')
        assert lbafs['size'] == '256'
        assert int(p.field(4, 'nvme.cmd.identify.ns.vs')['pos']) == int(lbafs['pos']) + 256
        # The plural branch used to print a literal "%s"; AWUN/AWUPF are 0's
        # based.
        assert [label(16, n) for n in (
            'nvme.cmd.identify.ctrl.rtd3r', 'nvme.cmd.identify.ctrl.rtd3e',
            'nvme.cmd.identify.ctrl.awun', 'nvme.cmd.identify.ctrl.awupf')] == [
            'RTD3 Resume Latency (RTD3R): 1500000 (1500000 microseconds)',
            'RTD3 Entry Latency (RTD3E): 2500000 (2500000 microseconds)',
            'Atomic Write Unit Normal (AWUN): 2 logical blocks',
            'Atomic Write Unit Power Fail (AWUPF): 4 logical blocks']
        # NVM CS 1.2 Figure 116: MS 15:00, LBADS 23:16.
        assert [f.get('showname') for f in p.fields(24, 'nvme.cmd.identify.ns.lbaf')] == [
            'LBA Format: 0x00090000 (LBAF0: LBADS 9, MS 0, RP Best performance)',
            'LBA Format: 0x000c1000 (LBAF1: LBADS 12, MS 4096, RP Best performance)',
            'LBA Format: 0x03100008 (LBAF2: LBADS 16, MS 8, RP Degraded performance)']


class TestNvmeMiAdminLogPage:
    """Get Log Page (02h) responses decoded by the shared NVMe decoders."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 1

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, ('nvme-mi.response_to == 1 && nvme.cmd.get_logpage.smart.ct == 320'
                 ' && nvme.cmd.get_logpage.smart.pused == 5'
                 ' && nvme.cmd.get_logpage.smart.asc == 100')),
            (4, ('nvme-mi.response_to == 3 && nvme.cmd.get_logpage.fw_slot.afi.afs == 0x1'
                 ' && nvme.cmd.get_logpage.fw_slot.frs.s1.ascii == "FWREV100"')),
            # Figure 209: CSI (byte 30) is .cmdset, .csi is bytes 39:32.
            (6, ('nvme-mi.response_to == 5 && nvme.cmd.get_logpage.errinf.errcnt == 42'
                 ' && nvme.cmd.get_logpage.errinf.sqid == 3'
                 ' && nvme.cmd.get_logpage.errinf.cid == 0x00ab'
                 ' && nvme.cmd.get_logpage.errinf.cmdset == 0x02'
                 ' && nvme.cmd.get_logpage.errinf.opc == 0x09'
                 ' && nvme.cmd.get_logpage.errinf.trtype == 0x03'
                 ' && nvme.cmd.get_logpage.errinf.csi == 0x1122334455667788'
                 ' && nvme.cmd.get_logpage.errinf.lpver == 0x01')),
            (8, ('nvme-mi.response_to == 7'
                 ' && nvme.cmd.get_logpage.supported.lidseds.lsupp == 1'
                 ' && nvme.cmd.get_logpage.supported.lidseds.ios == 1'
                 ' && nvme.cmd.get_logpage.supported.lidseds.lidsp == 0x1234')),
            # Figure 222: EGFEAT bit 0 and the Domain Identifier are fields.
            (10, ('nvme-mi.response_to == 9 && nvme.cmd.get_logpage.egroup.egcw.egro == 1'
                  ' && nvme.cmd.get_logpage.egroup.egcw.egdr == 1'
                  ' && nvme.cmd.get_logpage.egroup.egcw.egasb == 0'
                  ' && nvme.cmd.get_logpage.egroup.as == 100'
                  ' && nvme.cmd.get_logpage.egroup.ast == 10'
                  ' && nvme.cmd.get_logpage.egroup.pu == 7'
                  ' && nvme.cmd.get_logpage.egroup.egfeat == 0x01'
                  ' && nvme.cmd.get_logpage.egroup.egfeat.egrmedia == 1'
                  ' && nvme.cmd.get_logpage.egroup.rsvd0 == 0x00'
                  ' && nvme.cmd.get_logpage.egroup.did == 0x1234')),
            (12, 'nvme-mi.response_to == 11'),
            (14, 'nvme-mi.response_to == 13'),
            (16, 'nvme-mi.response_to == 15'),
            (20, 'nvme-mi.response_to == 19'),
            (22, ('nvme-mi.response_to == 21'
                  ' && nvme.cmd.get_logpage.pred_lat.status.plmw == 1'
                  ' && nvme.cmd.get_logpage.pred_lat.etype.atde == 1'
                  ' && nvme.cmd.get_logpage.pred_lat.etype.atve == 1')),
            (24, 'nvme-mi.response_to == 23'),
            (26, 'nvme-mi.response_to == 25'),
            # DUR/DUW are billions of bytes (Figure 222), not SMART units.
            (42, ('nvme.cmd.get_logpage.egroup.dur == '
                  '03:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00'
                  ' && nvme.cmd.get_logpage.egroup.duw == '
                  '07:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00')),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi.admin.opcode', '_ws.malformed', '_ws.col.protocol', '_ws.expert.message',
            'nvme.window_decode_skipped',
            'nvme.cmd.get_logpage.dword10.id', 'nvme.cmd.get_logpage.dword10.lsp',
            'nvme.cmd.get_logpage.dword10.rae', 'nvme.cmd.get_logpage.dword10.lsp.act',
            'nvme.cmd.get_logpage.dword10.lsp.mqual',
            'nvme.cmd.get_logpage.smart.cw', 'nvme.cmd.get_logpage.smart.cw.ascbt',
            'nvme.cmd.get_logpage.smart.cw.pmrro', 'nvme.cmd.get_logpage.smart.cw.ips',
            'nvme.cmd.get_logpage.smart.cw.rsvd', 'nvme.cmd.get_logpage.smart.ct',
            'nvme.cmd.get_logpage.errinf.pel', 'nvme.cmd.get_logpage.errinf.pel.bytee',
            'nvme.cmd.get_logpage.errinf.pel.bite', 'nvme.cmd.get_logpage.errinf.pel.rsvd',
            'nvme.cmd.get_logpage.ana.grp.id', 'nvme.cmd.get_logpage.ana.grp.anasa',
            'nvme.cmd.get_logpage.ana.grp.anasa.anas', 'nvme.cmd.get_logpage.ana.grp.anasa.rsvd',
            'nvme.cmd.get_logpage.egroup.rsvd1', 'nvme.cmd.get_logpage.egroup.rsvd2',
            'nvme.cmd.get_logpage.egroup.tegcap', 'nvme.cmd.get_logpage.egroup.uegcap',
            'nvme.cmd.get_logpage.dword14.uuid_index',
            'nvme.cmd.get_logpage.dword14.rsvd', 'nvme.cmd.get_logpage.dword14.ot',
            'nvme.cmd.get_logpage.dword14.csi',
            'nvme.cmd.get_logpage.lpo', 'nvme.cmd.dword13',
            'nvme.cmd.get_logpage.changed_nslist')), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        assert list(column(t, 'nvme-mi.admin.opcode')) == list(range(1, 43))
        assert column(t, '_ws.malformed') == {}
        assert t[2]['_ws.col.protocol'] == 'NVMe-MI'
        # LSP is CDW10 14:08 (Figure 201); RAE stays outside it.
        assert row(11, 'nvme.cmd.get_logpage.dword10.id', 'nvme.cmd.get_logpage.dword10.lsp',
                   'nvme.cmd.get_logpage.dword10.rae') == ['2', '0x0000007f', 'True']
        # ACT/MQUAL are LID 19h's; no request here is for 19h.
        lids = set(column(t, 'nvme.cmd.get_logpage.dword10.id').values())
        assert lids and '25' not in lids
        assert column(t, 'nvme.cmd.get_logpage.dword10.lsp.act') == column(
            t, 'nvme.cmd.get_logpage.dword10.lsp.mqual') == {}
        # SMART Critical Warning bit 6 is IPS (Figure 210).
        assert row(12, 'nvme.cmd.get_logpage.smart.cw', 'nvme.cmd.get_logpage.smart.cw.ascbt',
                   'nvme.cmd.get_logpage.smart.cw.pmrro', 'nvme.cmd.get_logpage.smart.cw.ips',
                   'nvme.cmd.get_logpage.smart.cw.rsvd') == ['0xe1', 'True', 'True', 'True', '0x01']
        # PEL is 15:11 Reserved, 10:08 bit, 07:00 byte (Figure 209); two entries.
        assert row(14, 'nvme.cmd.get_logpage.errinf.pel', 'nvme.cmd.get_logpage.errinf.pel.bytee',
                   'nvme.cmd.get_logpage.errinf.pel.bite', 'nvme.cmd.get_logpage.errinf.pel.rsvd'
                   ) == ['0x852a,0xeeee', '42,238', '5,6', '16,29']
        # The ANASA container carries the whole byte (Figure 228).
        assert row(16, 'nvme.cmd.get_logpage.ana.grp.id', 'nvme.cmd.get_logpage.ana.grp.anasa',
                   'nvme.cmd.get_logpage.ana.grp.anasa.anas', 'nvme.cmd.get_logpage.ana.grp.anasa.rsvd'
                   ) == ['0x00000003', '0x31', '0x01', '0x03']
        # Figure 222: Reserved 31:08 and 511:192; TEGCAP/UEGCAP at 175:160/191:176.
        assert t[10]['nvme.cmd.get_logpage.egroup.rsvd1'] == ''.join(
            f'{b:02x}' for b in range(0xc0, 0xd8))
        assert t[10]['nvme.cmd.get_logpage.egroup.rsvd2'] == '00' * 320
        assert row(10, 'nvme.cmd.get_logpage.egroup.tegcap',
                   'nvme.cmd.get_logpage.egroup.uegcap') == [
            '8877665544332211' + '00' * 8, '11ffeeddccbbaa99' + '00' * 8]
        # CDW14 (Figure 205): UIDX 06:00, Reserved 22:07, OT 23, CSI 31:24.
        assert row(17, 'nvme.cmd.get_logpage.dword14.uuid_index',
                   'nvme.cmd.get_logpage.dword14.rsvd', 'nvme.cmd.get_logpage.dword14.ot',
                   'nvme.cmd.get_logpage.dword14.csi') == [
            '0x00000045', '0x00000000', 'True', '0x00000002']
        # With Offset Type the LPO is an index, so the response is not
        # decoded at a byte offset (F28 is F2's payload).
        assert [n for n, r in t.items() if r['nvme.cmd.get_logpage.dword14.ot'] == 'True'] == [17, 27]
        assert note_frames(t, SKIP_RAW) == [28]
        assert expert_frames(t, SKIP_RAW) == []
        assert (t[2]['nvme.cmd.get_logpage.smart.ct'], t[28]['nvme.cmd.get_logpage.smart.ct']) == (
            '320', '')
        # LPO is one 8-byte item over CDW12/13, with no CDW13 item on top.
        assert list(column(t, 'nvme.cmd.get_logpage.lpo')) == list(range(1, 42, 2))
        assert column(t, 'nvme.cmd.dword13') == {}
        # The FFFFFFFFh overflow sentinel is still the wire value.
        assert t[34]['nvme.cmd.get_logpage.changed_nslist'] == '0xffffffff'

    def test_labels_and_walks(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        # Data units: a ceiling when reported, "not reported" when 0h.
        dur = p.field(42, 'nvme.cmd.get_logpage.egroup.dur')['showname']
        assert dur.endswith('(<= 3 GB)') and 'iB' not in dur
        assert '<= 7 GB' in p.field(42, 'nvme.cmd.get_logpage.egroup.duw')['showname']
        assert '<= 5 GB' in p.field(42, 'nvme.cmd.get_logpage.egroup.muw')['showname']
        for frame, name in ((10, 'nvme.cmd.get_logpage.egroup.dur'),
                            (10, 'nvme.cmd.get_logpage.egroup.duw'),
                            (10, 'nvme.cmd.get_logpage.egroup.muw'),
                            (2, 'nvme.cmd.get_logpage.smart.dur'),
                            (2, 'nvme.cmd.get_logpage.smart.duw')):
            label = p.field(frame, name)['showname']
            assert '(not reported)' in label and '<=' not in label, label
        # Labels that had been copied from the wrong field.
        for frame, name, label, sep in (
                (6, 'nvme.cmd.get_logpage.errinf.nsid', 'Namespace ID', ':'),
                (6, 'nvme.cmd.get_logpage.errinf.cmdset', 'Command Set Identifier (CSI)', ':'),
                (6, 'nvme.cmd.get_logpage.errinf.vsi', 'Vendor Specific Information Available', ':'),
                (6, 'nvme.cmd.get_logpage.errinf.trtype', 'Transport Type', ':'),
                (6, 'nvme.cmd.get_logpage.errinf.tsi', 'Transport Type Specific Information', ':'),
                (6, 'nvme.cmd.get_logpage.errinf.rsvd1', 'Reserved', ':'),
                (10, 'nvme.cmd.get_logpage.egroup.mdie', 'Media and Data Integrity Errors', ' ('),
                (10, 'nvme.cmd.get_logpage.egroup.ele', 'Number of Error Information Log Entries',
                 ' (')):
            assert p.field(frame, name)['showname'].split(sep)[0] == label, name
        assert p.field(2, 'nvme.cmd.get_logpage.smart.pused')['showname'].startswith(
            'Percentage Used (PUSED):')
        assert p.field(2, 'nvme.cmd.get_logpage.smart.upl')['showname'].startswith(
            'Unexpected Power Losses (UPL)')
        assert p.field(17, 'nvme.cmd.get_logpage.dword14.csi')['showname'].endswith(
            'Command Set Identifier (CSI): Zoned Namespace Command Set (0x02)')
        assert p.field(1, 'nvme.cmd.get_logpage.lpo')['size'] == '8'
        # Error Information is a list of 64-byte siblings; the Reserved run is
        # bytes 62:42 of each, and a partial entry stops at the transfer.
        entries = p.fields(6, 'nvme.cmd.get_logpage.errinf.entry')
        runs = p.fields(6, 'nvme.cmd.get_logpage.errinf.rsvd1')
        assert [e.get('size') for e in entries] == ['64', '64']
        assert int(entries[1].get('pos')) - int(entries[0].get('pos')) == 64
        assert [(r.get('size'), int(r.get('pos')) - int(e.get('pos'))) for e, r in
                zip(entries, runs)] == [('21', 42), ('21', 42)]
        assert [r.get('value') for r in runs] == [
            ''.join(f'{b:02x}' for b in range(0xa0, 0xb5)), 'ee' * 21]
        assert len(set(field_depths(p[6], 'nvme.cmd.get_logpage.errinf.entry'))) == 1
        assert set(field_depths(p[6], 'nvme.cmd.get_logpage.errinf.rsvd1')) == {
            field_depths(p[6], 'nvme.cmd.get_logpage.errinf.entry')[0] + 1}
        entries = p.fields(40, 'nvme.cmd.get_logpage.errinf.entry')
        assert [e.get('showname') for e in entries] == [
            f'Error Information Log Entry {n}' for n in range(4)]
        assert [e.get('size') for e in entries] == ['64', '64', '64', '40']
        assert len(set(field_depths(p[40], 'nvme.cmd.get_logpage.errinf.entry'))) == 1
        assert p.shows(40, 'nvme.cmd.get_logpage.errinf.errcnt') == [
            '43521', '43522', '43523', '43524']
        assert p.shows(40, 'nvme.cmd.get_logpage.errinf.cid') == [
            '0x0011', '0x0022', '0x0033', '0x0044']
        assert p.shows(40, 'nvme.cmd.get_logpage.errinf.opc') == ['0x21', '0x22', '0x23', '0x24']
        assert [len(p.fields(40, n)) for n in (
            'nvme.cmd.get_logpage.errinf.csi', 'nvme.cmd.get_logpage.errinf.tsi',
            'nvme.cmd.get_logpage.errinf.rsvd1', 'nvme.cmd.get_logpage.errinf.lpver')] == [4, 3, 3, 3]
        # Device Self-test has exactly 20 results, RDS1-RDS20 (Figure 215).
        assert p.shownames(30, 'nvme.cmd.get_logpage.selftest.res') == [
            f'Self-test Result Data Structure {i} (RDS{i})' for i in range(1, 21)]
        assert len(set(field_depths(p[30], 'nvme.cmd.get_logpage.selftest.res'))) == 1
        assert [int(s) for s in p.shows(30, 'nvme.cmd.get_logpage.selftest.res.poh')] == list(
            range(0xA000, 0xA014))
        # A Namespace List ends at its zero fill (Figure 139); FFFFFFFFh says
        # the list overflowed (5.2.12.1.5).
        assert p.shows(32, 'nvme.cmd.get_logpage.changed_nslist') == [
            '0x00000001', '0x0000002a', '0x00002000']
        assert p.field(34, 'nvme.cmd.get_logpage.changed_nslist')['showname'] == (
            'Changed Namespace: 0xffffffff (more than 1,024 namespaces changed)')
        # Event Aggregate walks stop at NUMENT (Figures 225/257).
        assert p.shows(36, 'nvme.cmd.get_logpage.pred_lat_aggreg.nset') == [
            '0x0005', '0x0000', '0x0009']
        assert p.shows(38, 'nvme.cmd.get_logpage.egroup_agreg.eg') == ['0x0007', '0x0003']


class TestNvmeMiAdminFeatures:
    """Admin Get/Set Features through the shared packet-nvme.c decoders."""

    FILE = 'nvme-mi-admin-features.pcapng'

    def test_decode(self, assert_frames_match):
        # Host Metadata: ET named via Figures 463/464, UTF-8 values.  DOFST
        # does not window Request Data (Figure 139), so F27 decodes as F5.
        set_hmd = ('nvme.set_features.hmd.nmed == 2'
                   ' && nvme.set_features.hmd.med.et == 0x01'
                   ' && nvme.set_features.hmd.med.et == 0x10'
                   ' && nvme.set_features.hmd.med.eval == "nvme9"'
                   ' && nvme.set_features.hmd.med.eval == "overtemp"')
        assert_frames_match(self.FILE, [
            (2, ('nvme-mi.response_to == 1 && nvme.set_features.hmd.nmed == 2'
                 ' && nvme.set_features.hmd.med.et == 0x01'
                 ' && nvme.set_features.hmd.med.et == 0x0a'
                 ' && nvme.set_features.hmd.med.elen == 5'
                 ' && nvme.set_features.hmd.med.elen == 11'
                 ' && nvme.set_features.hmd.med.eval == "nvme0"'
                 ' && nvme.set_features.hmd.med.eval == "Linux 6.1.0"')),
            (4, ('nvme-mi.response_to == 3 && nvme.set_features.hmd.nmed == 2'
                 ' && nvme.set_features.hmd.med.et == 0x01'
                 ' && nvme.set_features.hmd.med.et == 0x02'
                 ' && nvme.set_features.hmd.med.eval == "nvme0n1"'
                 ' && nvme.set_features.hmd.med.eval == "EFI NS1"')),
            (5, set_hmd + (' && nvme.cmd.set_features.dword11.hmd.ea == 0x2'
                           ' && nvme.cmd.set_features.dword10.rsvd == 0'
                           ' && nvme.cmd.set_features.dword14.rsvd == 0')),
            (6, 'nvme-mi.response_to == 5'),
            (7, ('nvme.cmd.get_features.dword11.tt.tmpsel == 0'
                 ' && nvme.cmd.get_features.dword11.tt.thsel == 0')),
            (8, ('nvme-mi.response_to == 7'
                 ' && nvme.cqe.dword0.get_features.tt == 0x0000014b'
                 ' && nvme.cqe.dword0.get_features.tt.tmpth == 0x14b')),
            (10, 'nvme-mi.response_to == 9'),
            (12, 'nvme-mi.response_to == 11'),
            (27, set_hmd),
            # Figure 409: eleven bits that a 30:15 Reserved run swallowed; F32
            # has bits 14:08 in the opposite phase.
            (29, ('nvme.cmd.set_features.dword11.aec.nnsshdn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.tthry == 1'
                  ' && nvme.cmd.set_features.dword11.aec.rassn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.rgrp0 == 1'
                  ' && nvme.cmd.set_features.dword11.aec.ansan == 1'
                  ' && nvme.cmd.set_features.dword11.aec.ccrcn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.lhcn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.zdcn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.pmdrlpcn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.adlpcn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.hdlpcn == 1'
                  ' && nvme.cmd.set_features.dword11.aec.smart == 0x5a'
                  ' && nvme.cmd.set_features.dword11.aec.ns == 1'
                  ' && nvme.cmd.set_features.dword11.aec.fwa == 0'
                  ' && nvme.cmd.set_features.dword11.aec.tel == 1'
                  ' && nvme.cmd.set_features.dword11.aec.ana == 0'
                  ' && nvme.cmd.set_features.dword11.aec.plat == 1'
                  ' && nvme.cmd.set_features.dword11.aec.lba == 0'
                  ' && nvme.cmd.set_features.dword11.aec.eg == 1'
                  ' && nvme.cmd.set_features.dword11.aec.disc == 1')),
            (32, ('nvme.cqe.dword0.get_features.aec.nnsshdn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.tthry == 1'
                  ' && nvme.cqe.dword0.get_features.aec.rassn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.rgrp0 == 1'
                  ' && nvme.cqe.dword0.get_features.aec.ansan == 1'
                  ' && nvme.cqe.dword0.get_features.aec.ccrcn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.lhcn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.zdcn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.pmdrlpcn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.adlpcn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.hdlpcn == 1'
                  ' && nvme.cqe.dword0.get_features.aec.smart == 0xa5'
                  ' && nvme.cqe.dword0.get_features.aec.ns == 0'
                  ' && nvme.cqe.dword0.get_features.aec.fwa == 1'
                  ' && nvme.cqe.dword0.get_features.aec.tel == 0'
                  ' && nvme.cqe.dword0.get_features.aec.ana == 1'
                  ' && nvme.cqe.dword0.get_features.aec.plat == 0'
                  ' && nvme.cqe.dword0.get_features.aec.lba == 1'
                  ' && nvme.cqe.dword0.get_features.aec.eg == 0'
                  ' && nvme.cqe.dword0.get_features.aec.disc == 1')),
            # Figure 425 in the completion: Reserved is 31:03.
            (38, 'nvme.cqe.dword0.get_features.plmw.rsvd == 0x14b6d8fa'),
            # Select 011b returns supported capabilities (Figure 199), whatever
            # the FID; Select 000b keeps the Arbitration layout.
            (39, 'nvme.cmd.get_features.dword10.sel == 3'),
            (40, ('nvme.cqe.dword0.get_features.caps.svbl == 1'
                  ' && nvme.cqe.dword0.get_features.caps.nsspec == 1'
                  ' && nvme.cqe.dword0.get_features.caps.chang == 1'
                  ' && nvme.cqe.dword0.get_features.caps.rsvd == 0x0b492704')),
            (41, 'nvme.cmd.get_features.dword10.sel == 0'),
            (42, ('nvme.cqe.dword0.get_features.arb.ab == 7'
                  ' && nvme.cqe.dword0.get_features.arb.hpw == 0x5a'
                  ' && not nvme.cqe.dword0.get_features.caps.svbl')),
        ])

    def test_field_values(self, fields_table):
        t = fields_table(self.FILE, (
            'nvme-mi.admin.opcode', '_ws.malformed', '_ws.col.protocol', '_ws.expert.message',
            'nvme.cmd.set_features.dword11.hctm', 'nvme.cmd.set_features.dword11.hctm.tmt1',
            'nvme.cmd.set_features.dword11.hctm.tmt2', 'nvme.cqe.dword0.get_features.hctm',
            'nvme.cqe.dword0.get_features.hctm.tmt1', 'nvme.cqe.dword0.get_features.hctm.tmt2',
            'nvme.cmd.set_features.dword11.irqv.iv', 'nvme.cmd.set_features.dword11.irqv.cd',
            'nvme.cqe.dword0.get_features.irqv.iv', 'nvme.cqe.dword0.get_features.irqv.cd',
            'nvme-mi.admin.invalid_dlen', 'nvme-mi.admin.short_response',
            'nvme-mi.admin.invalid_dofst', 'nvme.set_features.tst', 'nvme.get_features.tst',
            'nvme.cqe.dword0.get_features.arb.ab'))
        t = section(t, (1, 44))   # F45-F66 are TestNvmeMiFeaturesWindowed's

        def row(frame, *names):
            return [t[frame][n] for n in names]

        assert list(column(t, 'nvme-mi.admin.opcode')) == list(range(1, 45))
        assert column(t, '_ws.malformed') == {}
        assert t[2]['_ws.col.protocol'] == 'NVMe-MI'
        # Figure 417: TMT1 31:16, TMT2 15:00.
        assert row(9, 'nvme.cmd.set_features.dword11.hctm',
                   'nvme.cmd.set_features.dword11.hctm.tmt1',
                   'nvme.cmd.set_features.dword11.hctm.tmt2') == row(
            12, 'nvme.cqe.dword0.get_features.hctm', 'nvme.cqe.dword0.get_features.hctm.tmt1',
            'nvme.cqe.dword0.get_features.hctm.tmt2') == [
            '0x0154015e', '0x00000154', '0x0000015e']
        # Figure 475: IV 15:00, CD bit 16.
        assert row(23, 'nvme.cmd.set_features.dword11.irqv.iv',
                   'nvme.cmd.set_features.dword11.irqv.cd') == row(
            26, 'nvme.cqe.dword0.get_features.irqv.iv',
            'nvme.cqe.dword0.get_features.irqv.cd') == ['0x00001234', 'False']
        # Features DLEN/DOFST are checked against the FID's transfer and size
        # (MI 2.2 Figure 139, Base 2.4 Figure 466).
        assert list(column(t, 'nvme-mi.admin.invalid_dlen')) == [
            5, 7, 9, 11, 13, 17, 19, 21, 23, 25, 27, 29, 31, 33, 37, 39, 41]
        assert t[27]['_ws.expert.message'].endswith(
            'Data Length 128 does not equal the 4096 bytes of NVMe Request Data'
            ' the Set Features FID requires')
        assert t[33]['_ws.expert.message'] == (
            'Data Offset 0 plus Data Length 4096 exceeds the 8-byte Get Features'
            ' FID and SEL completion data')
        assert list(column(t, 'nvme-mi.admin.invalid_dofst')) == [27]
        # F15's LBA Range Type window is 4096 bytes; F16 returns none.
        assert list(column(t, 'nvme-mi.admin.short_response')) == [16]
        # Timestamp layouts are per direction (Figures 414/415).
        assert list(column(t, 'nvme.set_features.tst')) == [35]
        assert list(column(t, 'nvme.get_features.tst')) == [34]
        assert list(column(t, 'nvme.cqe.dword0.get_features.arb.ab')) == [42]

    def test_labels(self, dissect_pdml):
        p = dissect_pdml(self.FILE)

        def label(frame, name):
            return p.field(frame, name)['showname']

        # Temperature Threshold: a completion returns only the selected
        # threshold (5.2.26.1.3); 31:16 is named, not called Reserved, and
        # Figure 407's request fields are not rendered over it.
        tt = [(f.get('name'), f.get('show')) for f in p[44].iter('field')
              if f.get('name', '').startswith('nvme.cqe.dword0.get_features.tt')]
        assert tt == [('nvme.cqe.dword0.get_features.tt', '0x0012014b'),
                      ('nvme.cqe.dword0.get_features.tt.tmpth', '0x0000014b'),
                      ('nvme.cqe.dword0.get_features.tt.undefined', '0x00000012')]
        assert label(44, 'nvme.cqe.dword0.get_features.tt.undefined').endswith(
            'Not defined for a Get Features completion: 0x0012')
        assert [p.field(43, n)['show'] for n in (
            'nvme.cmd.get_features.dword11.tt.tmpsel',
            'nvme.cmd.get_features.dword11.tt.thsel')] == ['0x00000002', '0x00000001']
        # Group members carry their own names, not the container's.
        for frame, name, tail in (
                (13, 'nvme.cmd.set_features.dword11.lbart.lbarn',
                 'Number of LBA Ranges (NUM): 0x5 (6)'),
                (16, 'nvme.cqe.dword0.get_features.lbart.lbarn',
                 'Number of LBA Ranges (NUM): 0x7 (8)'),
                (17, 'nvme.cmd.set_features.dword11.nswp.wps',
                 'Write Protection State (WPS): Write Protect Until Power Cycle (0x2)'),
                (20, 'nvme.cqe.dword0.get_features.nswp.wps',
                 'Write Protection State (WPS): Permanent Write Protect (0x3)'),
                (21, 'nvme.cmd.set_features.dword12.plmw.ws',
                 'Window Select (WSEL): Deterministic Window (0x1)'),
                (29, 'nvme.cmd.set_features.dword11.aec.hdlpcn',
                 'Host Discovery Log Page Change Notification (HDLPCN): True')):
            assert label(frame, name).endswith(tail), (frame, name, label(frame, name))
        # Full shownames pin each mask through the bit-position prefix.
        assert {(f, n): label(f, n) for f, n in (
            (29, 'nvme.cmd.set_features.dword11.aec.rsvd'),
            (32, 'nvme.cqe.dword0.get_features.aec.rsvd'),
            (29, 'nvme.cmd.set_features.dword11.aec.rlccn'),
            (32, 'nvme.cqe.dword0.get_features.aec.rlccn'),
            (29, 'nvme.cmd.set_features.dword11.aec.nnsshdn'),
            (29, 'nvme.cmd.set_features.dword11.aec.tthry'),
            (29, 'nvme.cmd.set_features.dword11.aec.rassn'),
            (29, 'nvme.cmd.set_features.dword11.aec.rgrp0'),
            (29, 'nvme.cmd.set_features.dword11.aec.hdlpcn'),
            (34, 'nvme.get_features.tst.tstmpo'),
            (34, 'nvme.get_features.tst.sync'),
            (34, 'nvme.get_features.tst.tstmps_rsvd'),
            (34, 'nvme.get_features.tst.rsvd'),
            (35, 'nvme.set_features.tst.rsvd'),
            (38, 'nvme.cqe.dword0.get_features.plmw.ws'),
            (38, 'nvme.cqe.dword0.get_features.plmw.rsvd'))} == {
            # Base 2.4 gives bit 22 to RLCCN; 26:23 stay Reserved.
            (29, 'nvme.cmd.set_features.dword11.aec.rsvd'):
                '.... .101 0... .... .... .... .... .... = Reserved: 0xa',
            (32, 'nvme.cqe.dword0.get_features.aec.rsvd'):
                '.... .010 1... .... .... .... .... .... = Reserved: 0x5',
            (29, 'nvme.cmd.set_features.dword11.aec.rlccn'):
                ('.... .... .1.. .... .... .... .... .... = '
                 'Rate Limiting Configuration Change Notices (RLCCN): True'),
            (32, 'nvme.cqe.dword0.get_features.aec.rlccn'):
                ('.... .... .0.. .... .... .... .... .... = '
                 'Rate Limiting Configuration Change Notices (RLCCN): False'),
            # Bits 18:15 are named for the event, so they say what is sent.
            (29, 'nvme.cmd.set_features.dword11.aec.nnsshdn'):
                ('.... .... .... .... 1... .... .... .... = '
                 'Normal NVM Subsystem Shutdown (NNSSHDN): Event sent to the host'),
            (29, 'nvme.cmd.set_features.dword11.aec.tthry'):
                ('.... .... .... ...1 .... .... .... .... = Temperature Threshold'
                 ' Hysteresis Recovery (TTHRY): Event sent to the host'),
            (29, 'nvme.cmd.set_features.dword11.aec.rassn'):
                ('.... .... .... ..1. .... .... .... .... = '
                 'Reachability Association (RASSN): Event sent to the host'),
            (29, 'nvme.cmd.set_features.dword11.aec.rgrp0'):
                ('.... .... .... .1.. .... .... .... .... = '
                 'Reachability Group (RGRP0): Event sent to the host'),
            (29, 'nvme.cmd.set_features.dword11.aec.hdlpcn'):
                ('.1.. .... .... .... .... .... .... .... = Host Discovery Log'
                 ' Page Change Notification (HDLPCN): True'),
            # Get Timestamp byte 06 is TSTMPS (Figure 415); Set reserves 07:06.
            (34, 'nvme.get_features.tst.tstmpo'):
                ('.... .... .... 001. .... .... .... .... .... .... .... .... '
                 '.... .... .... .... = Timestamp Origin (TSTMPO): Initialized '
                 'with a Timestamp value using a Set Features command (0x1)'),
            (34, 'nvme.get_features.tst.sync'):
                ('.... .... .... ...1 .... .... .... .... .... .... .... .... '
                 '.... .... .... .... = Synch (SYNC): May have stopped counting '
                 'during vendor specific intervals'),
            (34, 'nvme.get_features.tst.tstmps_rsvd'):
                ('.... .... 0101 .... .... .... .... .... .... .... .... .... '
                 '.... .... .... .... = Reserved: 0x5'),
            (34, 'nvme.get_features.tst.rsvd'):
                ('1010 0101 .... .... .... .... .... .... .... .... .... .... '
                 '.... .... .... .... = Reserved: 0xa5'),
            (35, 'nvme.set_features.tst.rsvd'):
                ('1010 0101 0101 0011 .... .... .... .... .... .... .... .... '
                 '.... .... .... .... = Reserved: 0xa553'),
            # Figure 425 (Command Dword 12), not Figure 424, in the completion.
            (38, 'nvme.cqe.dword0.get_features.plmw.ws'):
                ('.... .... .... .... .... .... .... .010 = '
                 'Window Select (WSEL): Non-Deterministic Window (0x2)'),
            (38, 'nvme.cqe.dword0.get_features.plmw.rsvd'):
                '1010 0101 1011 0110 1100 0111 1101 0... = Reserved: 0x14b6d8fa'}
        for frame, name in ((29, 'nvme.cmd.set_features.dword11.aec.ns'),
                            (32, 'nvme.cqe.dword0.get_features.aec.ns')):
            assert 'Attached Namespace Attribute Notices (NAN)' in label(frame, name)
        assert label(35, 'nvme.set_features.tst.ms').endswith(
            'Timestamp (milliseconds since 01-Jan-1970): 0x123456789abc')


class TestNvmeMiFeaturesSelect:
    """Get Features Select (Base 2.3 Figures 197, 199) and feature units
    (Figures 404, 450-454, 467, 679, 681; NVM CS 1.2 Figures 93-95, 99)."""

    FILE = 'nvme-mi-admin-features.pcapng'
    SECTION = 3
    CQE = 'nvme.cqe.dword0.get_features.'
    CDP = 'nvme.features.cdp.'

    def test_decode(self, assert_frames_match):
        c, d = self.CQE, self.CDP
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, f'{c}arb.ab == 3 && {c}arb.lpw == 0x38 && {c}arb.hpw == 0xff'),
            (4, f'{c}arb.ab == 7'),
            (6, f'{c}caps.svbl == 1 && !{c}arb'),
            (7, 'nvme.cmd.get_features.sel_reserved'),
            (8, f'nvme.cqe.dword0 == 0xff003803 && !{c}arb'),
            # Select 011b returns no Response Data (Base 2.4 Figure 201).
            (9, 'nvme-mi.admin.invalid_dlen'),
            (10, ('nvme-mi.admin.unexpected_response_data && nvme-mi.admin.data'
                 ' && !nvme.data && !nvme.cmd.get_features.sel_caps_data'
                 ' && !nvme.cmd.get_features.sel_no_data'
                 f' && !nvme.set_features.apst && {c}caps.svbl == 1')),
            # Reserved Select: flagged on the command only.
            (12, ('!nvme.cmd.get_features.sel_caps_data && !nvme.cmd.get_features.sel_no_data'
                 ' && nvme.cqe.dword0 == 0 && !nvme.get_features.tst')),
            (14, ('nvme.cqe.dword0 == 0xdeadbeef'
                 ' && nvme.features.hostid == 30:31:32:33:34:35:36:37')),
            (16, (f'{c}lbart.lbarn == 1 && nvme.set_features.lbart.nlb == 0'
                 ' && nvme.set_features.lbart.nlb == 0xffffffffffffffff')),
            (18, 'nvme.features.power.plv == 0x1234 && nvme.features.power.pls == 1'),
            (20, 'nvme.features.power.pts == 2 && nvme.features.power.pmts == 0xc'),
            (21, 'nvme.features.measurement.act == 1 && nvme.features.measurement.pmts == 0'),
            (24, (f'{d}security_status == 0x00010006 && {d}security_status.tcgpst == 1'
                 f' && {d}security_status.ahatsdps == 1 && {d}security_status.vsp == 1'
                 f' && {d}security_supported.tcgpsup == 1'
                 f' && {d}security_supported.ahatsdps == 0'
                 f' && {d}security_supported.vsp == 0x8000')),
            (25, (f'{d}security_attributes.asp == 1 && {d}security_attributes.tcgp == 1'
                 f' && {d}security_attributes.ahatsdp == 0 && {d}security_attributes.vsp == 2')),
            (27, 'nvme.features.power.plv == 0x100 && nvme.features.power.pls == 2'),
            (30, f'{c}lbasi.lsiri == 0x14 && {c}lbasi.lsipi == 0x32'),
            # NVM CS 1.3 Figure 95: Dword 0 NUM counts the valid entries.
            (42, (f'{c}lbart.lbarn == 0 && nvme.set_features.lbart.type == 0x02'
                  ' && !(nvme.set_features.lbart.type == 0x03) && nvme.data')),
            (44, (f'{c}lbart.lbarn == 1 && nvme.set_features.lbart.type == 0x03'
                  ' && !(nvme.set_features.lbart.type == 0x04) && nvme.data')),
        ]), two_pass=True)

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        def label(frame, name):
            return p.field(frame, name)['showname']

        c = self.CQE
        assert {(f, n): label(f, n).split(' = ')[-1] for f, n in (
            (2, c + 'arb.ab'), (2, c + 'arb.lpw'), (2, c + 'arb.mpw'), (2, c + 'arb.hpw'),
            (4, c + 'arb.ab'), (16, c + 'lbart.lbarn'),
            (18, 'nvme.features.power.pls'), (20, 'nvme.features.power.pts'),
            (20, 'nvme.features.power.pmts'), (21, 'nvme.features.measurement.pmts'),
            (27, 'nvme.features.power.pls'), (7, 'nvme.cmd.get_features.dword10.sel'),
        )} == {
            (2, c + 'arb.ab'): 'Arbitration Burst: 3 (8 commands)',
            (2, c + 'arb.lpw'): 'Low Priority Weight: 0x38 (57)',
            (2, c + 'arb.mpw'): 'Medium Priority Weight: 0x0 (1)',
            (2, c + 'arb.hpw'): 'High Priority Weight: 0xff (256)',
            (4, c + 'arb.ab'): 'Arbitration Burst: 7 (No limit)',
            (16, c + 'lbart.lbarn'): 'Number of LBA Ranges (NUM): 0x1 (2)',
            (18, 'nvme.features.power.pls'): 'Power Limit Scale (PLS): 0.0001 W (0x1)',
            (20, 'nvme.features.power.pts'): 'Power Threshold Scale (PTS): 0.01 W (0x2)',
            (20, 'nvme.features.power.pmts'):
                'Power Measurement Type Select (PMTS): Vendor Specific (0xc)',
            (21, 'nvme.features.measurement.pmts'):
                'Power Measurement Type Select (PMTS): NVM subsystem total power (0x0)',
            (27, 'nvme.features.power.pls'): 'Power Limit Scale (PLS): 0.01 W (0x2)',
            (7, 'nvme.cmd.get_features.dword10.sel'): 'Select: Reserved (0x4)',
        }
        assert p.shownames(16, 'nvme.set_features.lbart.nlb') == ['Number of Logical Blocks: 0x0 (1)',
                       'Number of Logical Blocks: 0xffffffffffffffff (2^64)']
        # The SEL 011b data stays one visible raw MI item, not a structure.
        assert p.sizes(10, 'nvme-mi.admin.data') == [16]
        assert p.fields(10, 'nvme-mi.admin.data')[0].get('hide') is None
        assert p.fields(10, 'nvme.data') == []
        # Host Identifier is returned only in the data buffer (Base 2.3
        # 5.2.26.1.32), so DW0 carries no decoded sub-fields.
        assert not [f for f in p[14].iter('field')
                    if f.get('name', '').startswith(self.CQE)]

    def test_get_set_field_names(self, dissect_pdml, field_registry):
        # Base 2.4 Figures 468/469/740 (WH), 470 (TMPSEL), 484 (NVMSETID).
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        wh = {31: 'nvme.cmd.set_features.dword11.pm.wh', 34: self.CQE + 'pm.wh'}
        ps = {31: 'nvme.cmd.set_features.dword11.pm.ps', 34: self.CQE + 'pm.ps'}
        assert {n: (p.field(n, f)['showname'].split(' = ')[-1], p.values(n, ps[n]))
                for n, f in wh.items()} == {
            31: ('Workload Hint (WH): Reserved (0x3)', [5]),
            34: ('Workload Hint (WH): Workload #2 (0x2)', [5])}
        tmpsel = 'nvme.cmd.{}_features.dword11.tt.tmpsel'
        assert {n: (p.values(n, tmpsel.format('set')), p.values(n, tmpsel.format('get')))
                for n in (35, 37)} == {35: ([2], []), 37: ([], [2])}
        assert p.label(35, tmpsel.format('set')) == p.label(37, tmpsel.format('get')) == \
            'Temperature Sensor 2 (0x2)'
        assert p.values(39, 'nvme.cmd.get_features.dword11.rrl.nvmsetid') == [3]
        assert 'nvme.cmd_get_features.dword11.rrl.nvmsetid' not in field_registry
        # Neighbouring control: Arbitration keeps its own fields.
        assert p.label(2, self.CQE + 'arb.ab') == '3 (8 commands)'

    def test_lbart_num_counts_entries(self, dissect_pdml):
        """NVM CS 1.3 Figure 95: completion Dword 0 NUM is the number of valid
        LBA Range Type entries; an MI response carries it with the data."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        # F42: NUM 0, two entries.  F44: DOFST 64, NUM 1 with Reserved bits
        # 31:06 set, entries 1 and 2.
        assert p.label(42, self.CQE + 'lbart.lbarn') == '0x0 (1)'
        assert [[s.split(': ', 1)[1] for s in p.shownames(n, 'nvme.set_features.lbart')]
                for n in (42, 44)] == [['LBA Range Structure 0'], ['LBA Range Structure 1']]
        assert [p.values(n, 'nvme.set_features.lbart.type') for n in (42, 44)] == [[2], [3]]
        # The unused entry stays visible as raw bytes right after the valid one.
        for n in (42, 44):
            assert p.sizes(n, 'nvme.data') == [64], n
            assert (p.extents(n, 'nvme.data')[0][0]
                    - p.extents(n, 'nvme.set_features.lbart')[0][0]) == 64, n
            assert p.experts(n) == [], n


class TestNvmeMiIdentifyWindows:
    """Windowed Identify lists (Base 2.3 Figures 331-352, NVM CS 1.2
    Figures 116-124) and the NVM Command Set specific fields."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 12
    ID = 'nvme.cmd.identify.'

    def test_decode(self, assert_frames_match):
        i = self.ID
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, f'{i}ns.lbaf == 0x010c0020 && {i}ns.lbaf == 0x010c002f && !{i}ns.nlbaf'),
            (4, f'{i}nslist.nsid == 5 && {i}nslist.nsid == 7'),
            (6, ('nvme.identify.nsdesc.nidl_mismatch'
                f' && {i}nsdesc.csi == 2 && {i}nsdesc.rsvd == 00:00')),
            (8, f'{i}nvmset.num == 2 && {i}nvmset.id == 2 && {i}nvmset.ows == 9'),
            (10, (f'!{i}nvmset.num && {i}nvmset.id == 2'
                 f' && {i}nvmset.unvmsc == 51:51:51:51:51:51:51:51:51:51:51:51:51:51:51:51')),
            (12, f'{i}pcc.vqfrt == 0x11 && {i}pcc.vigran == 0xcc && !{i}pcc.cntlid'),
            (14, f'!{i}scl.num && {i}scl.scid == 0x22 && {i}scl.nvi == 5'),
            (16, f'{i}ngl.nd == 0 && {i}ngl.nsg == 0x1000 && !({i}ngl.nsg == 0x3000)'),
            (18, f'{i}uuid.idassoc == 2 && !({i}uuid.idassoc == 3)'),
            (20, f'{i}uuid.idassoc == 3'),
            (22, (f'{i}nvm_ns.pic.qpifs && {i}nvm_ns.pifa.stmla == 1'
                 f' && {i}nvm_ns.npdgl == 0x100 && {i}nvm_ns.nprg == 7'
                 f' && {i}nvm_ns.lbapss == 0x300 && {i}nvm_ns.tlbaag == 0x400')),
            (24, (f'{i}nvm_ctrl.kpiocap.kpiosc && {i}nvm_ctrl.aocs.ralbas'
                 f' && {i}nvm_ctrl.ver.mjr == 1 && {i}nvm_ctrl.ver.mnr == 2'
                 f' && {i}nvm_ctrl.lbamqf == 0xc1 && {i}nvm_ctrl.wzdsl == 5')),
            (26, f'!{i}domain.num && {i}domain.id == 0x4321'),
            (28, f'!{i}eg.num && {i}eg.id == 9'),
            (30, f'{i}iocsc.znscs && {i}iocsc.cpncs'),
            (32, (f'{i}underlying.traddr == "192.168.0.1" && {i}underlying.trtype == 3'
                 f' && {i}underlying.adrfam == 1 && {i}underlying.treq.tasc == 1'
                 f' && {i}underlying.pidup == 0x0102')),
            (34, 'nvme.identify.cns_reserved'),
            (36, f'{i}ctrl.psds.psd.apw == 1'),
        ]), two_pass=True)

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        i = self.ID
        # IDENTIFY-6: slot indices follow the structure offset.
        lbafs = p.shownames(2, i + 'ns.lbaf')
        assert len(lbafs) == 16
        assert '(LBAF32: LBADS 12, MS 32, RP Better performance)' in lbafs[0]
        assert '(LBAF47:' in lbafs[-1]
        # Unaligned window: two partial fields and entries labeled by index.
        assert p.shownames(4, i + 'nslist.nsid') == ['nsid[1]: 5', 'nsid[2]: 6', 'nsid[3]: 7']
        assert p.sizes(4, 'nvme.window.partial') == [2, 2]
        # IDENTIFY-4: the EUI64 NID keeps its 16 bytes; the CSI is decoded.
        assert p.sizes(6, i + 'nsdesc.nid') == [16]
        assert p.experts(6) == [
            "NIDL 16 does not match the 8 bytes NIDT 1 requires (NVMe Base 'Identify - Namespace Identification Descriptor')"]
        assert p.label(6, i + 'nsdesc.csi') == 'Zoned Namespace Command Set (0x02)'
        # IDENTIFY-7: entry 1 cut inside TNVMSC decodes through OWS, then partial.
        assert p.values(8, i + 'nvmset.id') == [1, 2]
        assert p.values(8, i + 'nvmset.r4krt') == [100, 101]
        assert p.sizes(8, i + 'nvmset.tnvmsc') == [16]
        assert p.fields(8, 'nvme.window.partial')[-1].get('value') == '41414141'
        # Without NUMENT/NEGIDS the list is labeled by its structure index
        # and all-zero slots are skipped.
        assert p.values(10, i + 'nvmset.id') == [2]
        assert p.values(28, i + 'eg.id') == [7, 9, 0x10]
        # The ND count bounds the descriptors even when more are nonzero.
        assert p.values(16, i + 'ngl.ncg') == [0x2000]
        # IDENTIFY-15: a zero UUID ends the list; a mid-entry window decodes
        # its whole fields.
        assert p.values(18, i + 'uuid.idassoc') == [1, 2]
        assert [f.get('value') for f in p.fields(20, i + 'uuid.uuid')] == [
            bytes(range(0x20, 0x30)).hex(), bytes(range(0x30, 0x40)).hex()]
        assert not p.fields(20, 'nvme.window.partial')
        # IDENTIFY-1/2/9/10: NVM CS 1.2 Figures 118-119.
        assert p.label(22, i + 'nvm_ns.pifa.stmla') == 'Byte Granularity Masking (0x1)'
        elbaf = p.shownames(22, i + 'nvm_ns.elbaf')
        assert len(elbaf) == 64
        assert elbaf[0].endswith('0x00000390 (ELBAF0)') and elbaf[63].endswith('(ELBAF63)')
        assert p.shownames(22, i + 'nvm_ns.pif')[:2] == [
            '.... .... .... .... .... ...1 1... .... = Protection Information Format (PIF): Qualified Type (0x3)',
            ('.... .... .... .... .... ...1 0... .... = Protection Information Format (PIF):'
            ' 64b Guard Protection Information (0x2)')]
        assert p.label(22, i + 'nvm_ns.qpif') == '32b Guard Protection Information (0x1)'
        assert p.label(22, i + 'nvm_ns.nprg') == '0x7 (8)'
        assert p.label(22, i + 'nvm_ns.npra') == '0x3 (4)'
        assert p.label(22, i + 'nvm_ns.nors') == '0xf (16)'
        # IDENTIFY-3: NVM CS 1.2 Figure 120.
        assert p.label(24, i + 'nvm_ctrl.lbamqf') == 'Vendor Specific (0xc1)'
        assert p.values(24, i + 'nvm_ctrl.ver.ter') == [0]
        # IDENTIFY-5: one bitmask per vector, labeled by combination index.
        assert [s.split(': ', 1)[1] for s in p.shownames(30, i + 'iocsc')] == [
            '0x0000000000000005 (Combination 0)', '0x000000000000001f (Combination 1)']
        # IDENTIFY-8: Base 2.3 Figure 352.
        assert p.label(32, i + 'underlying.trtype') == 'TCP Transport (0x03)'
        assert p.label(32, i + 'underlying.adrfam') == 'AF_INET (0x01)'
        assert p.sizes(32, i + 'underlying.tsas') == [256]
        # IDENTIFY-14: a reserved CNS is raw with a warning.
        assert p.sizes(34, 'nvme.data') == [16]
        # IDENTIFY-12: Base 2.3 Figure 674.
        assert p.label(36, i + 'ctrl.psds.psd.apw') == 'Workload #1 (0x1)'
        # 128-bit byte counts (Base 2.4 Figures 345/351) keep their 16 raw
        # bytes and show the magnitude, below and above 2^64.
        assert [(f.get('size'), f.get('showname').rsplit(' (', 1)[1])
                for n, name in ((76, 'nvmset.tnvmsc'), (76, 'nvmset.unvmsc'),
                                (78, 'domain.tdc'), (78, 'domain.udc'),
                                (78, 'domain.megdc'))
                for f in p.fields(n, i + name)] == [
            ('16', '1099511627776 bytes)'), ('16', '18014398509481988 KiB)'),
            ('16', '4096 bytes)'), ('16', '0 bytes)'), ('16', '90071992547409920 KiB)')]

    def test_mid_entry_windows(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        i = self.ID

        def val(fr, name):
            return [f.get('value') for f in p.fields(fr, name)]

        def entries(fr):
            return [f for f in p[fr].iter('field')
                    if (f.get('show') or '').startswith('Domain Attributes Entry')]

        def typed(fr):
            return [f for f in p[fr].iter('field')
                    if (f.get('name') or '').startswith(i + 'domain.')]

        # IDENTIFY-1: a window inside entry 0 decodes TDC whole.
        assert val(38, i + 'domain.tdc') == ['01' * 16]
        assert not p.fields(38, 'nvme.window.partial')
        assert not p.fields(38, i + 'domain.id')
        # A window splitting TDC leaves it partial.
        assert not p.fields(40, i + 'domain.tdc')
        assert val(40, 'nvme.window.partial') == ['01' * 12]
        # Reserved bytes only: raw data under the entry node.
        e = entries(42)
        assert [n.get('show') for n in e] == ['Domain Attributes Entry 0']
        assert [f.get('value') for f in e[0].findall(".//field[@name='nvme.data']")] == ['ee' * 12]
        assert not typed(42)
        assert not p.fields(42, 'nvme.window.partial')
        # Starting inside entry 0 and crossing into entry 1.
        assert val(44, i + 'domain.tdc') == ['01' * 16]
        assert val(44, i + 'domain.udc') == ['02' * 16]
        assert val(44, i + 'domain.megdc') == ['03' * 16]
        assert p.values(44, i + 'domain.id') == [2]
        assert not p.fields(44, 'nvme.window.partial')
        assert [n.get('show') for n in entries(44)] == [
            'Domain Attributes Entry 0', 'Domain Attributes Entry 1']
        # An all-zero entry is still skipped when NUMENT is unknown.
        assert not entries(46)
        assert not typed(46)
        assert not p.fields(46, 'nvme.window.partial')

    def test_underlying_namespace_list(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        u = self.ID + 'underlying.'
        excess = ('NUMENT exceeds the maximum of 12 Underlying Namespace entries'
                  ' (Base 5.2.14.2.20)')
        # IDENTIFY-2: Base 2.4 Figure 357 IDX, requested through CNSSID.
        assert p.values(47, self.ID + 'dword11.cnssid') == [0x1234]
        assert p.values(48, u + 'idx') == [0x1234]
        genctr, = p.extents(48, u + 'genctr')
        assert p.extents(48, u + 'idx') == [(genctr[0] + 16 + 318, 2)]
        # IDENTIFY-3: at most 12 entries; NUMENT keeps its wire value.
        assert p.values(50, u + 'nument') == [12]
        assert len(p.fields(50, u + 'unsnqn')) == 12
        assert p.values(50, u + 'idx') == list(range(12))
        assert excess not in p.experts(50)
        assert p.values(52, u + 'nument') == [13]
        assert excess in p.experts(52)
        assert len(p.fields(52, u + 'unsnqn')) == 12
        assert p.values(52, u + 'idx') == list(range(12))
        assert 240 not in p.sizes(52, 'nvme.data')

    def test_ns_granularity_csi(self, dissect_pdml):
        # Base 2.4 section 5.2.14.2.13: the CNS 16h layout is the I/O Command
        # Set's (NVM CS 1.3 Figures 132-133); others stay opaque.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        i = self.ID
        ngl = b'\x01' + bytes(31) + b''.join(
            v.to_bytes(8, 'little') for v in (0x1000, 0x2000, 0x3000, 0x4000))
        assert p.values(53, i + 'dword11.csi') == [0x01]
        assert p.values(55, i + 'dword11.csi') == [0x30]
        assert [f.get('value') for f in p.fields(54, 'nvme.data')] == [ngl.hex()]
        assert [f.get('value') for f in p.fields(56, 'nvme.data')] == [ngl[32:].hex()]
        assert p.extents(54, 'nvme.data')[0][0] == p.extents(56, 'nvme.data')[0][0]
        for n in (54, 56, 60):
            assert not [f for f in p[n].iter('field')
                        if (f.get('name') or '').startswith(i + 'ngl.')]
        assert p.experts(54) == p.experts(56) == []
        # CSI 00h at DOFST 32: NVM descriptors, ND outside the window.
        assert p.values(58, i + 'ngl.nsg') == [0x1000, 0x3000]
        assert p.values(58, i + 'ngl.ncg') == [0x2000, 0x4000]
        assert not p.fields(58, i + 'ngl.nd') and not p.fields(58, 'nvme.data')
        # An Invalid I/O Command Set completion stays an ordinary error.
        assert p.label(60, 'nvme.cqe.status.sc') == '0x2c (Invalid I/O Command Set)'
        assert p.experts(60) == ['Command completed with an error status']
        assert not p.fields(60, 'nvme.data')

    def test_reserved_enum_values(self, dissect_pdml):
        # Base 2.4 Figures 338/342; NVM CS 1.3 Figures 123/128.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        i = self.ID

        def text(n, f):
            return [s.split(': ', 1)[-1] for s in p.shownames(n, i + f)]

        assert text(62, 'ctrl.sanicap.nodmmas') == ['Reserved (0x3)']
        assert text(64, 'ctrl.sanicap.nodmmas') == [
            'additional modification after sanitize completion (0x2)']
        assert {n: (text(n, 'ns.dps.pit'), text(n, 'ns.dlfeat.drb')) for n in (66, 68, 70)} == {
            66: (['Reserved (0x4)'], ['Reserved (0x3)']),
            68: (['Reserved (0x7)'], ['Reserved (0x7)']),
            70: (['Type 3 protection information is enabled (0x3)'],
                 ['deallocated logical block returns all bytes set to FFh (0x2)'])}
        assert p.values(66, i + 'ns.dps.pit') == [4] and p.values(68, i + 'ns.dlfeat.drb') == [7]
        assert text(72, 'nsdesc.nidt') == [
            'Reserved (0x00)', 'Reserved (0x05)', 'Reserved (0xff)',
            'Command Set Identifier (CSI) (0x04)']
        assert p.values(72, i + 'nsdesc.nidt') == [0, 5, 0xff, 4]
        assert text(74, 'nvm_ns.pif') == ['Qualified Type (0x3)'] * 3
        assert text(74, 'nvm_ns.qpif') == [
            'Reserved (0x3)', 'Reserved (0xf)', '64b Guard Protection Information (0x2)']
        assert p.values(74, i + 'nvm_ns.qpif') == [3, 0xf, 2]
        assert all(p.experts(n) == [] for n in range(61, 75))

    NSDESC_RULE = " (NVMe Base 'Namespace Identification Descriptor list (CNS 03h)')"

    def test_nsdesc_typed_nid(self, dissect_pdml):
        # Base 2.4 Figure 342; F80, F82.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        i = self.ID
        # F80: the NUUID decodes under its 16-byte NID, in RFC 9562 order.
        nid = p.fields(80, i + 'nsdesc.nid')
        assert [int(n.get('size')) for n in nid] == [16]
        assert p.shows(nid[0], i + 'nsdesc.nuuid') == ['6ba7b810-9dad-11d1-80b4-00c04fd430c8']
        assert p.fields(80, i + 'nsdesc.ieuid') == []
        # F82: each IEUID under its NID, in wire order; the NGUID stays bytes.
        nids = p.fields(82, i + 'nsdesc.nid')
        assert [p.shows(n, i + 'nsdesc.ieuid') for n in nids] == [
            ['30:31:32:33:34:35:36:37'], [], ['60:61:62:63:64:65:66:67']]
        assert p.fields(82, i + 'nsdesc.nuuid') == []

    def test_nsdesc_repeated_nidt(self, dissect_pdml):
        # Base 2.4 5.2.14.2.3; F82: the second NIDT 1h carries the expert on its NIDT.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert [p.experts(n) for n in p.fields(82, self.ID + 'nsdesc.nidt')] == [[], [], [
            'NIDT 1 is repeated: a controller shall not return multiple Namespace'
            ' Identification Descriptors with the same NIDT' + self.NSDESC_RULE]]
        assert len(p.experts(82)) == 1

    def test_nsdesc_nid_missing(self, dissect_pdml):
        # Base 2.4 5.2.14.2.3; F84: the list ends after a CSI descriptor alone.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        missing = ('No Namespace Identification Descriptor with NIDT 1h, 2h or 3h:'
                   ' a controller shall return at least one' + self.NSDESC_RULE)
        assert p.experts(84) == [missing]
        # F80 (NIDT 3h) and F82 (NIDT 1h, 2h) end in view with an identifier.
        assert p.experts(80) == [] and missing not in p.experts(82)


class TestNvmeMiP2_5:
    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 15

    def test_log_labels_and_units(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert any('Command Set Identifier (CSI)' in name for name in
                   p.shownames(10, 'nvme.cmd.get_logpage.errinf.cmdset'))
        assert any('No time reported' in name for name in
                   p.shownames(12, 'nvme.cmd.get_logpage.sanitize.eto'))
        assert any('Completed in background' in name for name in
                   p.shownames(14, 'nvme.cmd.get_logpage.sanitize.eto'))
        # ETPVDS 0h is a time, not a sentinel (Base 2.4 Figure 312).
        etpvds = 'nvme.cmd.get_logpage.sanitize.etpvds'
        assert p.label(64, etpvds) == '0 seconds'
        assert p.label(66, etpvds) == 'No time reported'

    def test_sanitize_ns_reserved_bits(self, assert_frames_match, dissect_pdml):
        # Base 2.4 Figure 454.
        n = 'nvme.cmd.sanitize_ns.'
        assert_frames_match(self.FILE, at(self.SPAN, [
            (109, f'{n}rsvd0 == 1 && {n}rsvd1 == 0 && {n}act == 4'),
            (111, f'{n}rsvd0 == 0 && {n}rsvd1 == 0x100000 && {n}act == 4'),
            (113, (f'{n}rsvd0 == 0 && {n}rsvd1 == 0 && {n}preq == 1'
                  f' && {n}ause == 1 && {n}emvs == 1 && !_ws.expert')),
        ]), two_pass=True)
        assert pdml_section(dissect_pdml(self.FILE), self.SPAN).label(109, n + 'act') == (
            'Start a Crypto Erase namespace sanitize operation (0x4)')

    def test_feature_value_names(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        fid = 'nvme.cmd.get_features.dword10.fid'
        assert p.label(19, fid) == 'Reserved (0x00)'
        assert p.label(21, fid) == 'Reserved (0x90)'
        assert p.label(23, fid) == 'LBA Status Information Attributes (0x15)'
        assert p.label(25, 'nvme.features.perf.attri') == 'Reserved (0x01)'
        # A Reserved attribute leaves the transfer unknown: DLEN 0h is not flagged.
        assert p.experts(25) == []
        assert p.label(27, 'nvme.features.perf.attri') == \
            'Performance Attribute Identifier List (0xc0)'
        assert any('Greater than or equal to 1 second' in name for name in
                   p.shownames(16, 'nvme.features.perf.r4karl'))
        assert p.label(18, 'nvme.features.perf.r4karl') == 'Reserved (0x18)'
        assert p.label(28, 'nvme.features.perf.attrtyp') == 'Default attribute (0x1)'
        assert p.label(29, 'nvme.cmd.get_features.dword10.sel') == \
            'Supported Capabilities (0x3)'

        act = 'nvme.features.measurement.act'
        assert p.label(31, act) == 'Stop (0x0)'
        assert p.label(33, act) == 'Start (0x1)'
        assert p.label(35, act) == 'Reserved (0x2)'
        assert p.label(37, act) == 'Reserved (0xb)'
        assert p.label(39, act) == 'Vendor Specific (0xc)'
        assert p.label(41, act) == 'Vendor Specific (0xf)'

    def test_format_sanitize_and_count_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        f = 'nvme.cmd.format_nvm.dword10.'
        # MSET/PI/PIL are I/O Command Set specific (Base 2.4 Figure 195).
        assert p.label(43, f + 'pi') == '0x1'
        assert p.label(43, f + 'mset') == '0x0'
        assert p.label(43, f + 'pil') == '0x1'
        assert p.label(43, f + 'ses') == 'No secure erase operation requested (0x0)'

        sanact = 'nvme.cmd.sanitize_ns.act'
        assert p.label(45, sanact) == 'Reserved (0x0)'
        assert p.label(47, sanact) == 'Exit Failure Mode (0x1)'
        assert p.label(49, sanact) == \
            'Start a Crypto Erase namespace sanitize operation (0x4)'
        assert p.label(51, sanact) == 'Exit Media Verification State (0x5)'
        assert p.label(53, sanact) == 'Reserved (0x7)'
        # Two NVMe Base 2.4 figures disagree (Figure 455 lists 12h, Figure
        # 104 assigns 3Ch): a note on the status, not an expert info.
        assert p.shows(56, 'nvme.cqe.status.sc.note') == [
            ("NVMe Base 'Sanitize Namespace - Command Specific Status Values' lists"
            ' Request Exceeds Maximum Namespace Sanitize Operations In Progress;'
            " 'Status Code - Command Specific Status Values' assigns this status to 3Ch")]
        assert not any('Request Exceeds Maximum Namespace' in expert
                       for expert in p.experts(56))
        assert 'nvme.cqe.status.sc.sanitize_ns_conflict' not in p.names
        assert any('Sanitize Namespace - Command Specific Status Values: Request Exceeds Maximum Namespace' in name
                   for name in p.shownames(56, 'nvme.cqe.status.sc'))
        assert not any('Undefined for Sanitize Namespace' in expert
                       for expert in p.experts(56))
        assert not p.fields(58, 'nvme.cqe.status.sc.undefined_for_cmd')
        assert p.label(58, 'nvme.cqe.status.sc') == \
            '0x3c (Request Exceeds Maximum Namespace Sanitize Operations In Progress)'
        assert '  is Enabled' not in p.label(60, 'nvme.cqe.status.sc')
        assert p.shownames(61, 'nvme.cmd.get_lba_status.mndw') == [
            'Maximum Number of Dwords (MNDW): 0x0 (1)']


class TestNvmeMiLogPageFixed:
    """Fixed-layout MI-reachable log pages (Base 2.3 Figures 272-300):
    Boot Partition, Rotational Media, Management Address List, Device
    Personalities, Power Measurement and Sanitize Namespace Status List."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 13
    LP = 'nvme.cmd.get_logpage.'

    def test_decode(self, assert_frames_match):
        g = self.LP
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, f'{g}bp.lid == 0x15 && {g}bp.bpinfo.abpid && {g}bp.bpinfo.bpsz == 2'),
            (4, (f'{g}rmi.endgid == 1 && {g}rmi.numa == 2 && {g}rmi.nrs == 7200'
                f' && {g}rmi.fldc == 2 && {g}rmi.rsvd1')),
            (6, f'{g}rmi.nrs == 1 && !{g}rmi.rsvd1'),
            (8, (f'{g}mal.mat == 1 && {g}mal.madrs == "https://10.0.0.1/mgmt"'
                f' && {g}mal.mat == 0xff')),
            (10, f'{g}mal.mat == 2 && !({g}mal.mat == 1)'),
            (12, (f'{g}dp.nump == 1 && {g}dp.dplphl == 6 && {g}dp.mrstt == 3'
                 f' && {g}dp.aus.pkas && {g}dp.attr.pscude')),
            (14, (f'nvme.cmd.get_logpage.layout_invalid && {g}dp.perid == 0'
                 f' && !({g}dp.perid == 1)')),
            (16, f'!{g}dp.nump && {g}dp.perid == 1 && !({g}dp.perid == 0)'),
            (18, (f'{g}pm.nphd == 2 && {g}pm.pma.mipwrts && {g}pm.smts.tstmp == 0x123456'
                 f' && {g}pm.aipwr.value == 1234 && {g}pm.phblt.value == 25'
                 f' && {g}pm.vs == de:ad:be:ef')),
            (20, (f'nvme.cmd.get_logpage.layout_invalid && {g}pm.ipwrpe == 0xff'
                 f' && !{g}pm.phbc')),
            (22, (f'{g}snsl.genctr == 7 && {g}snsl.numnsid == 3 && {g}snsl.nsid == 5'
                 f' && !({g}snsl.nsid == 9)')),
            (24, f'!{g}snsl.numnsid && {g}snsl.nsid == 2 && {g}snsl.nsid == 5'),
            (26, f'!{g}bp.lid && {g}bp.bpinfo.abpid && !{g}bp.bpd'),
            # DPLPHL 12 puts the Personalities at byte 12; the list's end
            # must not wrap for a header longer than the minimum.
            (28, f'{g}dp.dplphl == 12 && {g}dp.perid == 0 && {g}dp.perid == 1'),
        ]), two_pass=True)

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        g = self.LP
        assert p.label(2, g + 'bp.bpinfo.bpsz') == '2 (256 KiB)'
        assert p.sizes(2, g + 'bp.bpd') == [32]
        assert p.label(4, g + 'rmi.nrs') == '7200 RPM'
        assert p.label(6, g + 'rmi.nrs') == 'Prohibited (1)'
        # The list ends at the first MAT FFh.
        assert p.values(8, g + 'mal.mat') == [1, 2, 0xff]
        assert p.shows(8, g + 'mal.madrs')[:2] == [
            'https://10.0.0.1/mgmt', 'snmp://192.0.2.7:161']
        assert p.values(10, g + 'mal.mat') == [2]
        assert p.label(12, g + 'dp.nump') == '0x1 (2)'
        assert [s.split(': ', 1)[1] for s in p.shownames(12, g + 'dp.mrstt')] == [
            'No Reset (0x00)', 'NVM Subsystem Reset (0x03)']
        assert p.experts(14) == [
            "Personality 1 has PPS 4; NVMe Base 'Personality Properties Data Structure' defines 5"]
        # Without the header a cut personality stays raw.
        assert p.sizes(16, 'nvme.data')[-1] == 3
        assert p.values(16, g + 'dp.pps') == [5]
        assert p.label(18, g + 'pm.smtr') == '30 minutes'
        assert p.label(18, g + 'pm.phbs') == '250mW'
        assert p.label(18, g + 'pm.aipwr.scale') == '0.01 W (0x2)'
        assert p.label(18, g + 'pm.ipwrpe') == 'Maximum percent error (5)'
        assert p.values(18, g + 'pm.phbc') == [60, 40]
        assert p.experts(20) == [
            'PHDS 4 is smaller than the 8-byte Power Histogram Descriptor']
        assert p.label(20, g + 'pm.ipwrpe') == 'Not reported (255)'
        # NUMNSID bounds the list; without the header entries use their index.
        assert p.values(22, g + 'snsl.nsid') == [1, 2, 5]
        assert p.values(24, g + 'snsl.nsid') == [2, 5]


class TestNvmeMiLogPageDesc:
    """Descriptor-list log pages (Base 2.3 Figures 259-265, 275 and
    279-283): Media Unit Status, Supported Capacity Configuration List,
    Dispersed Namespace Participating NVM Subsystems, and Reachability
    Groups/Associations read with OT=0."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 14
    LP = 'nvme.cmd.get_logpage.'

    def test_decode(self, assert_frames_match):
        g = self.LP
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, (f'{g}mus.nmu == 2 && {g}mus.cio == 32 && {g}mus.chid == 3'
                f' && {g}mus.caf == 0xffff')),
            (4, f'nvme.cmd.get_logpage.layout_invalid && {g}mus.cio == 8 && !{g}mus.chid'),
            (6, f'nvme.window_decode_skipped && !{g}mus.muid'),
            (8, f'{g}mus.nvmsetid == 2 && !({g}mus.caf == 0xffff)'),
            (10, (f'{g}scc.sccn == 1 && {g}scc.egcn == 1 && {g}scc.egsets == 2'
                 f' && {g}scc.chid == 0xffff && {g}scc.muid == 2 && {g}scc.mudl == 4'
                 f' && {g}scc.mudi == aa:bb:cc:dd')),
            (12, f'{g}scc.ee && !{g}scc.egsets'),
            (14, f'nvme.window_decode_skipped && !{g}scc.ccid'),
            (16, (f'{g}dnps.numpsub == 2 && {g}dnps.nqn == "nqn.2024-01.com.example:subsys2"'
                 f' && !({g}dnps.nqn == "nqn.stale")')),
            (18, f'!{g}dnps.numpsub && {g}dnps.nqn == "nqn.2024-01.com.example:subsys2"'),
            (20, (f'{g}reach.count == 2 && {g}reach.id == 2 && {g}reach.member == 2'
                 f' && !{g}reach.rac')),
            (22, f'nvme.window_decode_skipped && !{g}reach.id'),
            (24, f'{g}reach.rac == 2 && {g}reach.member == 2 && {g}reach.id == 7'),
            # The window ends where Media Unit 2 would start: Media Unit 1 is
            # decoded, nothing is read past the window.
            (26, f'!_ws.malformed && {g}scc.muid == 1 && !({g}scc.muid == 2)'),
        ]), two_pass=True)

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        g = self.LP
        assert p.values(2, g + 'mus.muid') == [0, 1]
        assert p.values(2, g + 'mus.chid') == [0, 1, 3]
        assert p.sizes(2, g + 'mus.rsvd1') == [2, 18]
        assert p.label(2, g + 'mus.avsp') == '90%'
        assert [s.split(': ', 1)[1] for s in p.shownames(2, g + 'mus.caf')] == [
            '3', '65535 or more (0xffff)']
        assert p.experts(4) == ["CIO 8 is not a non-zero multiple of 16 (NVMe Base 'Media Unit Status Descriptor')"]
        # NMU bounds the walk; the window cut stops inside descriptor 1.
        assert p.values(8, g + 'mus.muid') == [0, 1]
        assert p.values(10, g + 'scc.nvmsetid') == [1, 2]
        assert p.values(10, g + 'scc.muid') == [0, 1, 2]
        assert [s.split(': ', 1)[1] for s in p.shownames(10, g + 'scc.chid')] == [
            '0', 'Not specified (0xffff)']
        assert p.shownames(10, g + 'scc.tegcap') == [
            'Total Endurance Group Capacity (TEGCAP) (17592186044416 bytes)']
        assert p.shownames(10, g + 'scc.ee') == ['Endurance Estimate (EE) (<= 1000 GB)']
        assert p.shows(16, g + 'dnps.nqn') == [
            'nqn.2014-08.org.nvmexpress:uuid:1111', 'nqn.2024-01.com.example:subsys2']
        assert p.values(20, g + 'reach.member') == [1, 2]
        assert p.label(24, g + 'reach.rac') == 'Fast copy operations are supported (0x02)'


class TestNvmeMiLogPageLabels:
    """Log page labels and values: 0's based NUMD (Base 2.4 Figure 204) and
    RNLB (NVM CS 1.3 Figure 115), exact 16-byte counts and the Critical
    Warning names (Figure 213), ANASA (Figure 231), RDS (Figure 218), the
    Reserved MAT and MRSTT values (Figures 284 and 292) and the TEGCAP,
    SEGCAP and EE sentinels (Figure 267)."""

    LP = 'nvme.cmd.get_logpage.'

    def test_fixed_pages(self, dissect_pdml):
        p = pdml_section(dissect_pdml('nvme-mi-admin-logpage.pcapng', two_pass=True),
                         (611, 644))  # build_logpage_fixed_pcapng
        g = self.LP
        assert p.shownames(33, g + 'numd') == ['Number of Dwords: 0x7f (128) (512 bytes)']
        assert p.label(30, g + 'mal.mat') == 'Reserved (0x05)'
        assert [s.split(': ', 1)[1] for s in p.shownames(32, g + 'dp.mrstt')] == [
            'Reserved (0x07)', 'NVM Subsystem Reset (0x03)']
        bits = (('cw.ascbt', 'Available Spare Capacity Below Threshold (ASCBT)'),
                ('cw.ttc', 'Temperature Threshold Condition (TTC)'),
                ('cw.ndr', 'NVM Subsystem Degraded Reliability (NDR)'),
                ('cw.amro', 'All Media Read-Only (AMRO)'),
                ('cw.vmbf', 'Volatile Memory Backup Failed (VMBF)'),
                ('cw.pmrro', 'Persistent Memory Region Read-Only (PMRRO)'),
                ('cw.ips', 'Indeterminate Personality State (IPS)'),
                ('egcws.egascbt', 'Endurance Group Available Spare Capacity Below Threshold (EGASCBT)'),
                ('egcws.egdr', 'Endurance Group Degraded Reliability (EGDR)'),
                ('egcws.egro', 'Endurance Group Read-Only (EGRO)'))
        assert [p.field(34, g + 'smart.' + n)['showname'].split(' = ', 1)[1] for n, _ in bits] == [
            name + ': True' for _, name in bits]
        assert [p.field(34, g + 'smart.' + n)['showname'] for n in (
            'hrc', 'hwc', 'cbt', 'pc', 'poh', 'upl', 'mie', 'ele')] == [
            'Host Read Commands (123456789012)',
            'Host Write Commands (99999999)',
            'Controller Busy Time (minutes) (10000000000000000000)',
            'Power Cycles (18446744073709551621)',
            'Power On Hours (340282366920938463463374607431768211455)',
            'Unexpected Power Losses (UPL) (0)',
            'Media and Data Integrity Errors (MDIE) (18446744073709551616)',
            'Number of Error Information Log Entries (50000000000000000007)']

    def test_descriptor_pages(self, dissect_pdml):
        p = pdml_section(dissect_pdml('nvme-mi-admin-logpage.pcapng', two_pass=True),
                         (645, 674))  # build_logpage_desc_pcapng
        g = self.LP
        assert p.shownames(28, g + 'scc.tegcap') == [
            'Total Endurance Group Capacity (TEGCAP) (not reported)']
        assert p.shownames(28, g + 'scc.segcap') == [
            'Spare Endurance Group Capacity (SEGCAP) (not reported)']
        assert p.shownames(28, g + 'scc.ee') == ['Endurance Estimate (EE) (that value or more)']
        assert [s.split(': ', 1)[1] for s in p.shownames(30, g + 'lba_status.nel.ne.rd.rnlb')] == [
            '0x0 (1)', '0x7 (8)', '0xffffffff (4294967296)']
        assert p.values(30, g + 'lba_status.nel.ne.rd.rnlb') == [0, 7, 0xffffffff]

    def test_names(self, dissect_pdml, field_registry):
        p = dissect_pdml('nvme-mi-admin-logpage.pcapng', two_pass=True)
        assert p.shownames(16, self.LP + 'ana.grp.anasa') == [
            'Asymmetric Namespace Access State Attributes (ANASA): 0x31']
        assert field_registry[self.LP + 'selftest.res'][1] == 'Self-test Result Data Structure'
        # Outside SCC a 16-byte capacity of 0h is still 0 bytes.
        assert dissect_pdml('nvme-mi-admin-identify.pcapng', two_pass=True).shownames(
            2, 'nvme.cmd.identify.ctrl.tnvmcap') == ['Total NVM Capacity (TNVMCAP) (0 bytes)']


class TestNvmeMiAdminEom:
    """Receiver Eye Opening Measurement log page (LID 19h, PCIe Transport 1.4 Figures 71-76)."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 8

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.malformed.expert', '_ws.col.info', '_ws.expert.message',
            'nvme-mi.admin.short_response', 'nvme-mi.admin.invalid_dlen',
            'nvme-mi.admin.invalid_dofst',
            'nvme.cmd.get_logpage.eom.lid', 'nvme.cmd.get_logpage.eom.eomip',
            'nvme.cmd.get_logpage.eom.hsize', 'nvme.cmd.get_logpage.eom.rsz',
            'nvme.cmd.get_logpage.eom.edgn', 'nvme.cmd.get_logpage.eom.lrev',
            'nvme.cmd.get_logpage.eom.lns', 'nvme.cmd.get_logpage.eom.epl',
            'nvme.cmd.get_logpage.eom.lsic', 'nvme.cmd.get_logpage.eom.ds',
            'nvme.cmd.get_logpage.eom.nd', 'nvme.cmd.get_logpage.eom.maxtb',
            'nvme.cmd.get_logpage.eom.maxlr', 'nvme.cmd.get_logpage.eom.etgood',
            'nvme.cmd.get_logpage.eom.etbetter', 'nvme.cmd.get_logpage.eom.etbest',
            'nvme.cmd.get_logpage.eom.odp.pefp', 'nvme.cmd.get_logpage.eom.odp.edfp',
            'nvme.cmd.get_logpage.eom.lspfc.lspfv', 'nvme.cmd.get_logpage.eom.linfo.mls',
            'nvme.cmd.get_logpage.eom.desc.ln', 'nvme.cmd.get_logpage.eom.desc.eye',
            'nvme.cmd.get_logpage.eom.desc.mstat.mscs', 'nvme.cmd.get_logpage.eom.desc.top',
            'nvme.cmd.get_logpage.eom.desc.btm', 'nvme.cmd.get_logpage.eom.desc.lft',
            'nvme.cmd.get_logpage.eom.desc.rgt', 'nvme.cmd.get_logpage.eom.desc.nrows',
            'nvme.cmd.get_logpage.eom.desc.ncols', 'nvme.cmd.get_logpage.eom.desc.edlen',
            'nvme.cmd.get_logpage.eom.desc.rsvd1', 'nvme.cmd.get_logpage.eom.desc.pe',
            'nvme.cmd.get_logpage.eom.desc.ed', 'nvme.cmd.get_logpage.eom.desc.pad',
            'nvme.cmd.get_logpage.eom.desc.undefined',
            'nvme.cmd.get_logpage.eom.desc_field_overrun',
            'nvme.cmd.get_logpage.eom.desc_field_absent', 'nvme.window_decode_skipped',
            'nvme.cmd.get_logpage.dword10.lsp.act', 'nvme.cmd.get_logpage.dword10.lsp.mqual'),
            two_pass=True), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        desc = ('nvme.cmd.get_logpage.eom.desc.nrows', 'nvme.cmd.get_logpage.eom.desc.ncols',
                'nvme.cmd.get_logpage.eom.desc.edlen', 'nvme.cmd.get_logpage.eom.desc.pe',
                'nvme.cmd.get_logpage.eom.desc.ed')

        assert list(column(t, 'nvme-mi')) == list(range(1, 29))
        assert column(t, '_ws.malformed.expert') == {}
        assert 'Physical Interface Receiver Eye Opening Measurement' in t[1]['_ws.col.info']
        # PCIe Transport 1.4 Figure 75: each header field has a distinct value.
        assert row(2, 'nvme.cmd.get_logpage.eom.lid', 'nvme.cmd.get_logpage.eom.eomip',
                   'nvme.cmd.get_logpage.eom.hsize', 'nvme.cmd.get_logpage.eom.rsz',
                   'nvme.cmd.get_logpage.eom.edgn', 'nvme.cmd.get_logpage.eom.lrev',
                   'nvme.cmd.get_logpage.eom.lns', 'nvme.cmd.get_logpage.eom.epl',
                   'nvme.cmd.get_logpage.eom.lsic', 'nvme.cmd.get_logpage.eom.ds',
                   'nvme.cmd.get_logpage.eom.nd', 'nvme.cmd.get_logpage.eom.maxtb',
                   'nvme.cmd.get_logpage.eom.maxlr', 'nvme.cmd.get_logpage.eom.etgood',
                   'nvme.cmd.get_logpage.eom.etbetter', 'nvme.cmd.get_logpage.eom.etbest',
                   'nvme.cmd.get_logpage.eom.odp.pefp', 'nvme.cmd.get_logpage.eom.odp.edfp',
                   'nvme.cmd.get_logpage.eom.lspfc.lspfv',
                   'nvme.cmd.get_logpage.eom.linfo.mls') == [
            '0x19', '0x02', '64', '208', '7', '3', '4', '1', '0xbeef', '72', '2', '16', '11',
            '11', '22', '33', 'True', 'True', '0x41', '0x05']
        # Both descriptors, DS apart (Figure 76); Reserved 31:20 is 12 bytes.
        assert row(2, 'nvme.cmd.get_logpage.eom.desc.ln', 'nvme.cmd.get_logpage.eom.desc.eye',
                   'nvme.cmd.get_logpage.eom.desc.mstat.mscs',
                   'nvme.cmd.get_logpage.eom.desc.top', 'nvme.cmd.get_logpage.eom.desc.btm',
                   'nvme.cmd.get_logpage.eom.desc.lft', 'nvme.cmd.get_logpage.eom.desc.rgt',
                   *desc) == [
            '0,1', '0,1', 'True,True', '14,14', '16,16', '11,11', '9,9', '4,4', '8,8', '6,6',
            '11111111000000000000000000000000,11111111100000001000000010000000',
            'a0a0a0a0a0a0,a1a1a1a1a1a1']
        assert [len(v) // 2 for v in t[2]['nvme.cmd.get_logpage.eom.desc.rsvd1'].split(',')] == [
            12, 12]
        # EOMIP 0h: header only.  DOFST 64: neither ND nor DS, so no walk,
        # and the skip is reported.
        assert row(4, 'nvme.cmd.get_logpage.eom.lid', 'nvme.cmd.get_logpage.eom.eomip',
                   'nvme.cmd.get_logpage.eom.nd', 'nvme.cmd.get_logpage.eom.desc.ln') == [
            '0x19', '0x00', '0', '']
        assert row(6, 'nvme.cmd.get_logpage.eom.lid', 'nvme.cmd.get_logpage.eom.desc.ln') == [
            '', '']
        assert list(column(t, 'nvme.window_decode_skipped')) == [6]
        # F4 under-delivers a 208-byte request (Base Figure 201, MI Figure 139).
        assert t[4]['_ws.expert.message'] == (
            "NVMe Response Data is 64 bytes, fewer than the 208 bytes the request's"
            " Data Length selected")
        assert list(column(t, 'nvme-mi.admin.short_response')) == [4]
        assert list(column(t, 'nvme-mi.admin.invalid_dlen')) == []
        assert list(column(t, 'nvme-mi.admin.invalid_dofst')) == []
        # PE overruns DS on F8, so neither PE nor ED has an offset; F14 declares
        # neither, which is not an overrun (and DS 32 needs no Padding).
        assert row(8, 'nvme.cmd.get_logpage.eom.desc.ln', *desc) == ['0', '8', '8', '6', '', '']
        assert row(14, *desc, 'nvme.cmd.get_logpage.eom.desc.pad') == [
            '0', '0', '0', '', '', '']
        assert list(column(t, 'nvme.cmd.get_logpage.eom.desc_field_overrun')) == [8]
        # A partial window (F10) and a prefix read of a larger log (F12) both
        # stop at the data's end without a warning (Base 2.3 Figures 202/203).
        assert not [n for n, m in column(t, '_ws.expert.message').items()
                    if 'Number of Descriptors exceeds' in m]
        assert t[10]['_ws.malformed.expert'] == t[12]['_ws.malformed.expert'] == ''
        assert t[10]['nvme.cmd.get_logpage.eom.desc.ln'] == '0'
        assert t[12]['nvme.cmd.get_logpage.eom.desc.ln'] == '0,1'
        # Padding stops at the Dword boundary; what DS leaves past it is shown.
        assert row(18, 'nvme.cmd.get_logpage.eom.desc.pad',
                   'nvme.cmd.get_logpage.eom.desc.undefined') == ['0000', 'de' * 8]
        assert t[20]['nvme.cmd.get_logpage.eom.desc.pad'] == '00a5'
        # The descriptor list starts at HSIZE (PCIe Transport 1.4 Figure 74),
        # which Figure 75 requires to be 64: F22's 72 is followed and reported,
        # F24's 32 would overlap the header, so its list is not walked.
        assert row(22, 'nvme.cmd.get_logpage.eom.hsize', 'nvme.cmd.get_logpage.eom.desc.ln',
                   'nvme.cmd.get_logpage.eom.desc.eye', *desc) == [
            '72', '0', '0', '4', '8', '6', '11111111000000000000000000000000', 'a0a0a0a0a0a0']
        assert t[22]['_ws.expert.message'] == (
            'Header Size is not 64 (NVMe over PCIe Transport 1.4 Figure 75)')
        assert row(24, 'nvme.cmd.get_logpage.eom.hsize', 'nvme.cmd.get_logpage.eom.nd',
                   'nvme.cmd.get_logpage.eom.desc.ln') == ['32', '1', '']
        assert t[24]['_ws.expert.message'] == (
            'Header Size 32 is smaller than the 64-byte EOM Header (NVMe over PCIe'
            ' Transport 1.4 Figure 75); the descriptor list is not decoded')
        # ODP says which of PE and ED are present (Figures 75/76): neither on
        # F26, whose counts are wrong, and ED alone, at byte 32, on F28.
        assert row(26, *desc, 'nvme.cmd.get_logpage.eom.desc.undefined') == [
            '4', '8', '6', '', '', '3131313131313131' + '30' * 24 + 'a0' * 6 + '0000']
        assert row(28, *desc, 'nvme.cmd.get_logpage.eom.desc.pad') == [
            '0', '0', '6', '', 'a0' * 6, '0000']
        assert list(column(t, 'nvme.cmd.get_logpage.eom.desc_field_absent')) == [26]
        # CDW10 LSP is ACT 11:10 / MQUAL 09:08 (Figure 72) on every request;
        # only F15's LSP 06h tells the two slices apart.
        lsp = {n: row(n, 'nvme.cmd.get_logpage.dword10.lsp.act',
                      'nvme.cmd.get_logpage.dword10.lsp.mqual')
               for n in column(t, 'nvme.cmd.get_logpage.dword10.lsp.act')}
        assert list(lsp) == list(range(1, 28, 2))
        assert lsp.pop(15) == ['0x00000001', '0x00000002']
        assert all(v == ['0x00000000', '0x00000000'] for v in lsp.values()), lsp

    def test_labels_and_extents(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        def label(frame, name):
            return p.field(frame, name)['showname']

        # Padding is DS minus the 70-byte body, at the end of each descriptor.
        descs = p.fields(2, 'nvme.cmd.get_logpage.eom.desc')
        pads = p.fields(2, 'nvme.cmd.get_logpage.eom.desc.pad')
        assert [(d.get('size'), a.get('size'), int(a.get('pos')) - int(d.get('pos')))
                for d, a in zip(descs, pads)] == [('72', '2', 70)] * 2
        assert len(pads) == 2
        # LSPFV (the header's copy of LSP) and CDW10's LSP name ACT/MQUAL.
        assert p.field(2, 'nvme.cmd.get_logpage.eom.lspfc.lspfv.act')['show'] == '0x00'
        assert p.field(2, 'nvme.cmd.get_logpage.eom.lspfc.lspfv.mqual')['show'] == '0x01'
        for frame, name, tail in (
                (2, 'nvme.cmd.get_logpage.eom.lspfc.lspfv.act',
                 'Action (ACT): Read Log Data (0x0)'),
                (2, 'nvme.cmd.get_logpage.eom.lspfc.lspfv.mqual',
                 'Measurement Quality (MQUAL): Better (0x1)'),
                (1, 'nvme.cmd.get_logpage.dword10.lsp.act', 'Action (ACT): Read Log Data (0x0)'),
                (1, 'nvme.cmd.get_logpage.dword10.lsp.mqual',
                 'Measurement Quality (MQUAL): Good (0x0)'),
                (15, 'nvme.cmd.get_logpage.dword10.lsp.act',
                 'Action (ACT): Start Measurement and Read Log Data (0x1)'),
                (15, 'nvme.cmd.get_logpage.dword10.lsp.mqual',
                 'Measurement Quality (MQUAL): Best (0x2)')):
            assert label(frame, name).endswith(tail), (frame, name, label(frame, name))


class TestNvmeMiDiscoveryIndexTsas:
    """An indexed Discovery entry read whole and as DOFST 0 and 512 windows."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 9
    RCRD = 'nvme.cmd.get_logpage.discovery.rcrd'
    FIELDS = (RCRD + '.trtype', RCRD + '.portid', RCRD + '.tsas', RCRD + '.tsas.tcp_sectype')

    def test_tsas_per_transaction(self, fields_table):
        t = section(fields_table(self.FILE, self.FIELDS), self.SPAN)
        assert {n: (row[self.RCRD + '.trtype'], row[self.RCRD + '.portid'],
                    bool(row[self.RCRD + '.tsas']), row[self.RCRD + '.tsas.tcp_sectype'])
                for n, row in t.items() if n % 2 == 0} == {
            2: ('0x03', '0x4001', True, '0x02'),
            4: ('0x03', '0x4001', False, ''),
            6: ('', '', True, '')}


class TestNvmeMiPersistentEventAction:
    """Persistent Event Log Actions that ignore NUMD (Base 2.4 Figure 232)."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 10

    def test_window(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi.admin.invalid_dlen', 'nvme-mi.admin.invalid_dofst',
            'nvme-mi.admin.short_response', '_ws.malformed.expert', '_ws.expert.message'),
            two_pass=True), self.SPAN)
        assert column(t, '_ws.malformed.expert') == {}
        # Release Context (F1-F12) gets no expert.  For the header (F13-F22) 512
        # bytes is the size; NUMD is it for F23, and F25 selects nothing.
        assert column(t, '_ws.expert.message') == {
            17: ('Data Offset 0 plus Data Length 4096 exceeds the 512-byte Get Log Page'
                 ' completion data'),
            19: 'Data Offset 512 is outside the 512-byte Get Log Page completion data',
            23: ('Data Offset 0 plus Data Length 512 exceeds the 4-byte Get Log Page'
                 ' completion data'),
            25: 'Data Length is zero for Get Log Page completion data'}
        assert list(column(t, 'nvme-mi.admin.invalid_dofst')) == [19]
        assert list(column(t, 'nvme-mi.admin.invalid_dlen')) == [17, 23, 25]
        assert column(t, 'nvme-mi.admin.short_response') == {}

    def test_data(self, dissect_pdml):
        """The data still decodes, or stays, where a device returned it."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: p.sizes(n, 'nvme-mi.admin.data') for n in range(2, 27, 2)
                if p.sizes(n, 'nvme-mi.admin.data')} == {
            12: [512], 14: [512], 16: [8], 18: [512], 22: [512], 24: [512]}


class TestNvmeMiAdminSecuritySelectors:
    """Security Send/Receive Command Dword 10/11 selectors."""

    FILE = 'nvme-mi-security.pcapng'
    SECTION = 1

    def test_selectors(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme.cmd.security.dword10.secp', 'nvme.cmd.security.dword10.spsp1',
            'nvme.cmd.security.dword10.spsp0', 'nvme.cmd.security.dword10.nssf',
            'nvme.cmd.security_send.dword11.tl', 'nvme.cmd.security_recv.dword11.al')), self.SPAN)
        secp = set(column(t, 'nvme.cmd.security.dword10.secp').values())
        assert secp and secp <= {'0x00000000', '0x00000001', '0x00000002'}
        # ComID 1000h: SPSP1 is ComID 15:8, SPSP0 7:0 (TCG SIIS 1.20 Tables 23/24).
        assert [t[5][n] for n in ('nvme.cmd.security.dword10.secp',
                                  'nvme.cmd.security.dword10.spsp1',
                                  'nvme.cmd.security.dword10.spsp0',
                                  'nvme.cmd.security.dword10.nssf')] == [
            '0x00000001', '0x00000010', '0x00000000', '0x00000000']
        # Dword 11 is Transfer Length on Send and Allocation Length on Receive
        # (Figures 399/395); exactly one appears per command.
        lengths = [(r['nvme.cmd.security_send.dword11.tl'], r['nvme.cmd.security_recv.dword11.al'])
                   for r in t.values()
                   if r['nvme.cmd.security_send.dword11.tl'] or r['nvme.cmd.security_recv.dword11.al']]
        assert lengths and all(bool(tl) != bool(al) for tl, al in lengths), lengths


class TestNvmeMiTcgComidMgmt:
    """SECP 02h ComID management response bodies (TCG Core 2.01 3.3.4.7)."""

    FILE = 'nvme-mi-security.pcapng'
    SECTION = 5

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.expert', '_ws.expert.message', '_ws.col.info',
            'nvme-mi.admin.dlen', 'nvme.cmd.security_recv.dword11.al', 'nvme-mi.admin.data_excess',
            'tcg-storage.comid_mgmt.comid_state', 'tcg-storage.comid_mgmt.time_allocated',
            'tcg-storage.comid_mgmt.time_expiry', 'tcg-storage.comid_mgmt.time_since_reset',
            'tcg-storage.comid_mgmt.date.year', 'tcg-storage.comid_mgmt.date.month',
            'tcg-storage.comid_mgmt.available_data_length',
            'tcg-storage.comid_mgmt.stack_reset_result', 'tcg-storage.comid_mgmt.data',
            'tcg-storage.padding', 'tcg-storage.comid_mgmt.request_code')), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        result = ('tcg-storage.comid_mgmt.available_data_length',
                  'tcg-storage.comid_mgmt.stack_reset_result', 'tcg-storage.comid_mgmt.data',
                  'tcg-storage.padding')
        assert list(column(t, 'nvme-mi')) == list(range(1, 17))
        # Consecutive 10-byte dates; the last is all zero (no real-time clock).
        assert row(2, 'tcg-storage.comid_mgmt.comid_state',
                   'tcg-storage.comid_mgmt.time_allocated', 'tcg-storage.comid_mgmt.time_expiry',
                   'tcg-storage.comid_mgmt.time_since_reset',
                   'tcg-storage.comid_mgmt.date.year', 'tcg-storage.comid_mgmt.date.month') == [
            '0x00000003', '07e8030f0c220501f400', '07e90102030405000600',
            '00000000000000000000', '2024,2025,0', '3,1,0']
        # Pending has no result word, even with bytes after the header (F14);
        # those are padding, not response data.
        assert row(4, *result) == ['0', '', '', '']
        assert row(6, *result)[:2] == ['4', '0x00000000']
        assert row(14, *result) == ['0', '', '', 'deadbeef']
        # A probe declares 4 and carries none of it (3.3.4.7.2 probe-then-
        # refetch): normal, not truncated.
        assert row(7, 'nvme-mi.admin.dlen', 'nvme.cmd.security_recv.dword11.al') == [
            '0x0000000c', '12']
        assert row(8, *result)[:3] == ['4', '', '']
        # Under-declared (F10) is truncated; over-declared (F16) keeps the
        # mandated prefix and the excess as declared data.
        assert row(10, 'tcg-storage.comid_mgmt.available_data_length', 'tcg-storage.padding') == [
            '2', '0000']
        assert 'TCG Storage structure truncated' in t[10]['_ws.expert.message']
        assert row(16, *result) == ['8', '0x00000000', 'a1a2a3a4', '']
        assert t[12]['tcg-storage.comid_mgmt.request_code'] == '0x00000000'
        assert 'No Response Available' in t[12]['_ws.col.info']
        assert 'Unknown request code' not in t[12]['_ws.col.info']
        # Only the under-declared length carries an expert.
        assert list(column(t, '_ws.expert')) == [10]
        assert column(t, 'nvme-mi.admin.data_excess') == {}


class TestNvmeMiSecurityWindowed:
    """Security Send/Receive transfers under a Data Offset."""

    FILE = 'nvme-mi-security.pcapng'
    SECTION = 3

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.malformed', '_ws.expert.message', 'tcg-storage',
            'nvme-mi.admin.invalid_dlen', 'nvme-mi.admin.invalid_dofst',
            'nvme-mi.admin.data', 'nvme.cmd.security.data', 'nvme.cmd.security_send.dword11.tl')), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 7))
        assert column(t, '_ws.malformed') == {}
        assert list(column(t, 'nvme-mi.admin.invalid_dlen')) == [3]
        # None is eligible for TCG dispatch: mid-structure bytes, or a partial
        # first window that would parse as a ComPacket with a made-up length.
        assert column(t, 'tcg-storage') == {}
        assert t[2]['nvme.cmd.security.data'] == (
            '404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f')
        assert t[2]['_ws.expert.message'] == ''
        assert [t[3][n] for n in ('nvme-mi.admin.data', 'nvme.cmd.security_send.dword11.tl')] == [
            '80 81 82 83 84 85 86 87 88 89 8a 8b 8c 8d 8e 8f', '64']
        assert 'Data Length 0 is shorter than the 16-byte' in t[3]['_ws.expert.message']
        # F5 stays raw and reports that DOFST is invalid on Security Send.
        assert t[5]['nvme-mi.admin.data'] != ''
        assert 'Data Offset 32 is nonzero' in t[5]['_ws.expert.message']
        assert list(column(t, 'nvme-mi.admin.invalid_dofst')) == [5]

    @pytest.mark.parametrize('span', ((1, 24), (41, 42)))
    def test_conformant_sends_are_silent(self, fields_table, span):
        """Conformant Security Send/Receive sections raise no DLEN diagnostic that
        says the data is shorter (span 1-24 has F1, whose DLEN is not dword-aligned)."""
        t = section(fields_table(self.FILE, ('nvme-mi.admin.invalid_dlen',
                                             '_ws.expert.message')), span)
        assert [n for n, r in t.items() if r['nvme-mi.admin.invalid_dlen']
                and 'shorter than' in r['_ws.expert.message']] == []


class TestNvmeMiTcgConformance:
    """TCG Core/SIIS grammar, transfer windows and state boundaries."""

    FILE = 'nvme-mi-tcg.pcapng'
    SECTION = 2
    CENSUS = (
        ('tcg-storage.length_overrun', {28, 30, 44}),
        # F64 declares an Opal SSC V2 Version 1 Length of 12, not 0x10 (Opal
        # SSC 2.01 Table 7), F70 a Pyrite SSC V2.00 Version 1 Length of 12,
        # not 0x10 (Pyrite SSC 2.01 Table 6), and F78 a Data Removal
        # Mechanism Version 1 Length of 4, not 0x20 (Pyrite SSC 2.01
        # Table 7), whatever the window delivers.
        ('tcg-storage.l0.feat.invalid_length', {34, 38, 64, 70, 78}),
        # F32/F46/F48-F78 are fulfilled MI DLEN<AL selections and F232 a
        # non-final NVMe/TCP PDU; each is a legal Level 0 prefix, not short.
        ('tcg-storage.transfer_short', set()),
        ('tcg-storage.tok.zero_length', set(range(92, 114, 2))),
        ('tcg-storage.tok.status_type', set(range(114, 124, 2))),
        ('tcg-storage.tok.delimiter', {128, 130, 132, 134, 204}),
    )

    def table(self, fields_table):
        return section(fields_table(self.FILE, (
            'nvme-mi', 'tcg-storage', 'frame.protocols', '_ws.expert', '_ws.col.info',
            '_ws.malformed', '_ws.malformed.expert',
            'nvme.data.wrong_direction', 'nvme-mi.admin.invalid_dlen',
            'nvme-mi.admin.invalid_dofst', 'nvme-mi.admin.unexpected_response_data',
            'nvme.security.invalid_length', '_ws.expert.message',
            'nvme-mi.admin.data', 'nvme.cmd.security.data',
            'tcg-storage.tok.uid', 'tcg-storage.tok.status', 'tcg-storage.packet.secure_data',
            *(name for name, _ in self.CENSUS))), self.SPAN)

    def test_tcg_expert_censuses(self, fields_table, dissect_pdml):
        t = self.table(fields_table)
        census = dict(self.CENSUS)
        for field, expected in census.items():
            assert set(column(t, field)) == expected, field
        malformed = set.union(*census.values())
        assert set(column(t, '_ws.malformed')) == malformed
        assert set(column(section(fields_table(self.FILE, ('_ws.malformed',), two_pass=True), self.SPAN),
                          '_ws.malformed')) == malformed
        assert column(t, '_ws.malformed.expert') == {}
        expected_counts = {frame: 1 for frames in census.values() for frame in frames}
        for frame in (5, 8, 9, 11, 13, 17, 18, 20, 23, 24, 140, 215, 222, 228,
                      234, 235):
            expected_counts[frame] = 1
        expected_counts[5] = 2  # Security Receive Request Data: the Warning and the direction Note.
        expected_counts.update({11: 2, 15: 1})
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert {n: len(p.experts(n)) for n in p.packets if p.experts(n)} == expected_counts

    def test_stream_reassembly_and_session_isolation(self, assert_frames_match, fields_table):
        assert_frames_match(self.FILE, at(self.SPAN, [
            *[(frame, ('count(tcg-storage.tok.uid) == 2 && tcg-storage.tok.status == 0'
                       ' && !_ws.expert')) for frame in (136, 138)],
            # This endpoint's Level 0 reports Async Supported = 0 (Core
            # 3.3.6.4.2), so F140's atom cannot complete after its ComPacket
            # (3.3.10.3(a)) and its regular session is aborted in both
            # directions (F148, F151, F154); F204 starts on a fresh stream.
            # Their no-evidence twins are the TCG suite's final-corrective
            # F255-F272.
            (140, ('tcg-storage.tok.spans_compacket && tcg-storage.data == a8:00:00:00:00'
                  ' && !tcg-storage.tok.fragment && !tcg-storage.tok.uid')),
            *[(frame, ('tcg-storage.data && !tcg-storage.subpacket && !_ws.expert'
                      ' && _ws.col.info contains "atom spanning a synchronous ComPacket"'))
              for frame in (148, 151, 154)],
            *[(frame, 'tcg-storage.tok.uint == 1 && !tcg-storage.tok.uid && !_ws.expert')
              for frame in (142, 144, 146, 150)],
            (156, ('tcg-storage.tok.bytes == '
                   '00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13'
                   ' && !_ws.expert')),
            (158, 'tcg-storage.tok.uint == 0x1234 && !_ws.expert'),
            (202, '!tcg-storage.tok.status && !_ws.expert'),
            (204, '!tcg-storage.tok.status && tcg-storage.tok.delimiter'),
            (206, 'tcg-storage.tok.uint == 1 && tcg-storage.tok.uint == 2 && !_ws.expert'),
            *[(frame, ('count(tcg-storage.tok.uid) == 2'
                       ' && tcg-storage.tok.bytes == 00:00:02:05:00:00:00:01'
                       ' && !(tcg-storage.tok.uid == 0x0000020500000001)')) for frame in (1, 126)],
        ]))
        t = self.table(fields_table)
        for frame in (124, 210, 214):
            assert (t[frame]['tcg-storage.tok.uid'], t[frame]['tcg-storage.tok.status']) == (
                '', ''), frame

    def test_secure_payload_requires_observed_keys(self, fields_table, assert_frames_match):
        assert list(column(self.table(fields_table), 'tcg-storage.packet.secure_data')) == [
            168, 179, 182]
        assert_frames_match(self.FILE, at(self.SPAN, [
            *[(frame, ('tcg-storage.packet.secure_data && !tcg-storage.subpacket'
                       ' && !tcg-storage.tok.uid && !_ws.expert')) for frame in (168, 179, 182)],
            *[(frame, 'tcg-storage.subpacket && tcg-storage.tok.uid && !_ws.expert')
              for frame in (178, 184, 186)],
        ]))

    def test_empty_compacket_direction_and_reserved_extents(self, fields_table, dissect_pdml):
        t = self.table(fields_table)
        selected = pdml_section(dissect_pdml(self.FILE, two_pass=True,
                                dfilter='frame.number in {' + ', '.join(
                                    str(frame_in(self.SPAN, n))
                                    for n in (188, 190, 192, 194, 196, 197, 199)) + '}'),
                   self.SPAN)
        for frame, text in ((188, 'inactive ComID'), (190, 'no pending response data'),
                            (192, 'response being prepared'),
                            (194, 'response available; allocation too small'),
                            (196, 'inactive ComID'), (197, 'empty ComPacket'),
                            (199, 'empty ComPacket')):
            assert text in t[frame]['_ws.col.info'], frame
            assert text in selected.field(frame, 'tcg-storage.compacket')['showname'], frame
        reserved = selected.fields(197, 'tcg-storage.compacket.reserved')
        assert [(f.get('size'), f.get('value')) for f in reserved] == [
            ('4', '00000000'), ('4', '11223344'), ('4', '55667788')]
        assert selected.fields(197, 'tcg-storage.compacket.outstanding') == []
        assert selected.fields(197, 'tcg-storage.compacket.min_transfer') == []


class TestNvmeMiCommandContracts:
    """Minimal MI command contracts, unknown MEB routing and correlated revisits."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 3
    EXPERTS = (
        ('nvme-mi.mi.request_data_length', [1, 5, 9]),
        ('nvme-mi.mi.ae_list_invalid', [21, 24, 31]),
        ('nvme-mi.mi.ae.aeetl_mismatch', [17, 112]),
        ('nvme-mi.mi.truncated', [40, 67, 69, 82, 85, 88, 91, 94]),
        # Missing Response Data.
        ('nvme-mi.mi.response_data_length', [64, 68, 72, 76]),
        # Figure 65 lengths.
        ('nvme-mi.mi.aeo_field_invalid', [81, 83, 84, 86, 87, 89, 90, 92, 93, 95, 96, 98]),
        ('nvme-mi.mi.aes.field_invalid', [24, 30]),
    )
    OPCODE_NAMES = (
        (52, ['Reserved']), (54, ['Get LBA Status']), (56, ['Get LBA Status']),
        (58, ['Reserved']), (60, ['Identify', 'VPD Write']), (62, ['Load Program']),
    )
    # Figure 65's Composite Temperature info is one byte.
    SPECIFIC_LENGTH_COUNTS = (
        (81, 4), (83, 4), (84, 3), (86, 3), (87, 2), (89, 2), (90, 2), (92, 2), (93, 1), (95, 1),
    )
    # Reserved AESS 6h is a Note (NVMe-MI 2.2 Figure 62), not malformed.
    RESERVED_SCOPE = (93, 95)
    TRUNCATED = (40, 67, 69, 82, 85, 88, 91, 94)
    NO_ENABLE_LIST = ('Configuration Set (Asynchronous Event) omits the AE Enable'
                      ' List (NVMe-MI section 5.2.4)')

    def check_opcode_names(self, p):
        for frame, names in self.OPCODE_NAMES:
            fields = p.fields(frame, 'nvme-mi.mi.cmdlist.opc')
            assert len(fields) == len(names), frame
            assert all(f.get('showname').endswith(f'({name})') for f, name in zip(fields, names))

    def test_contracts(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        specific = dict(self.SPECIFIC_LENGTH_COUNTS)
        assert len(p.packets) == 113
        expected_counts = Counter()
        for field, frames in self.EXPERTS:
            assert p.frames_with(field) == frames, field
            expected_counts.update(frames)
        # One Figure 65 length expert per occurrence, not per frame.
        expected_counts.update({frame: count - 1 for frame, count in specific.items()})
        expected_counts.update(self.RESERVED_SCOPE)
        actual_counts = {}
        for number, packet in p.packets.items():
            experts = packet.findall(".//field[@name='_ws.expert']")
            if experts:
                actual_counts[number] = len(experts)
            for expert in experts:
                message = expert.find("./field[@name='_ws.expert.message']").get('show')
                severity = int(expert.find("./field[@name='_ws.expert.severity']").get('show'))
                group = int(expert.find("./field[@name='_ws.expert.group']").get('show'))
                if 'AE Occurrence Scope 0x6 is Reserved' in message:
                    assert number in self.RESERVED_SCOPE
                    assert (severity, group) == (0x400000, 0x9000000)  # Note, Protocol
                    continue
                if ("shall be set to 3h (NVMe-MI 'AE Supported Data Structure')" in message
                        or 'Specific Info bytes for AE' in message
                        or 'shall be minimally sized' in message
                        or 'shall have no body' in message):
                    assert (severity, group) == (0x600000, 0x9000000)  # Warning, Protocol
                    continue
                if 'should equal AEELHL plus the AE Enable entries' in message:
                    assert number in (17, 112)
                    assert message == ('AEETL 12 should equal AEELHL plus the AE Enable'
                                       " entries, 8 bytes (NVMe-MI 'AE Enable List Data Structure')")
                    assert (severity, group) == (0x400000, 0x9000000)  # Note, Protocol
                    continue
                if number in self.TRUNCATED[1:]:
                    assert message == self.NO_ENABLE_LIST
                assert severity == (0x600000 if number in self.TRUNCATED else 0x800000), message
                assert group == 0x7000000  # PI_MALFORMED
        assert actual_counts == dict(expected_counts)
        assert Counter(n for n in p.packets for m in p.fields(n, '_ws.expert.message')
                       if 'Specific Info bytes for AE' in m.get('show')) == specific

        # Adjacent list sizes, both decoded in full: NUMCMD is a 16-bit count
        # and NVMe-MI 2.2 states no maximum for it, so neither frame is diagnosed.
        for frame, count in ((36, 2048), (38, 2047)):
            assert [f.get('show') for f in p.fields(frame, 'nvme-mi.mi.cmdlist.numcmd')] == [
                str(count)]
            assert len(p.fields(frame, 'nvme-mi.mi.cmdlist.opc')) == count
        self.check_opcode_names(p)
        # Repeated occurrences each decode their own Unique ID.
        for frame, count in ((81, 4), (83, 4), (87, 2), (89, 2)):
            assert len(p.fields(frame, 'nvme-mi.mi.aeo.aeoui')) == count
        for frame in (93, 95):
            assert 'Reserved' in p.field(frame, 'nvme-mi.mi.aeo.aess')['showname']
        for frame in (27, 30, 96, 98):
            assert p.field(frame, 'nvme-mi.mi.data')['value'] == 'a5'
        assert [p.field(46, 'nvme-mi.mi.cmdlist.rsvd_high')['show'],
                p.field(46, 'nvme-mi.mi.cmdlist.rsvd_low')['show']] == ['0x01', '0x07']

    def test_unknown_meb_routing(self, fields_table):
        """Missing capabilities cannot turn MEB=1 into an inline contract."""
        fields = ('nvme-mi.mi.data_routing', 'nvme-mi.mi.opcode', 'nvme-mi.response_to',
                  'nvme-mi.meb', 'nvme-mi.mi.nmd1', 'nvme-mi.mi.rds.rdl', 'nvme-mi.mi.data',
                  'nvme-mi.mi.vpd.data', '_ws.expert')
        t = section(fields_table(self.FILE, fields), self.SPAN)
        expected = {}
        for request, opcode in ((104, 6), (106, 9), (108, 4), (110, 0), (112, 3)):
            # AE Enable Request Data is always inline; its response is not.
            expected[request] = ['1' if request == 112 else '0', f'0x{opcode:02x}', '', 'True',
                                 '0x00000008' if request in (104, 106) else '0x00000000',
                                 '', '', '']
            expected[request + 1] = ['0', f'0x{opcode:02x}', str(request), 'False', '',
                                     '2' if request == 110 else '', '', '']
        assert {n: [r[f] for f in fields[:-1]] for n, r in t.items() if n >= 104} == expected
        assert [n for n, v in column(t, '_ws.expert').items() if n >= 104] == [112]

    def test_correlated_response_revisit(self, dissect_pdml):
        """IOCSI and Config Set dispatch must survive request redissection."""
        frames = (52, 54, 56, 58, 60, 62, 64, 68, 72, 76, 83, 86, 89, 92, 95)
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True,
                         dfilter=to_capture(self.SPAN, 'frame.number in {' + ', '.join(map(str, frames)) + '}')), self.SPAN)
        assert sorted(p.packets) == list(frames)
        self.check_opcode_names(p)
        specific = dict(self.SPECIFIC_LENGTH_COUNTS)
        for frame in frames:
            assert len(p.experts(frame)) == (
                {64: 1, 68: 1, 72: 1, 76: 1}.get(frame, 0)
                + specific.get(frame, 0)
                + (frame in self.RESERVED_SCOPE)), frame


class TestNvmeMiAeListMalformed:
    """The AE Enable and AE Supported Lists share one walker (MI 2.2 Figures 82/83, 91/92)."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 5

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.malformed.expert', '_ws.expert.message',
            'nvme-mi.mi.ae_list_invalid', 'nvme-mi.mi.aes.field_invalid',
            'nvme-mi.mi.ae.aeetl_mismatch', 'nvme-mi.mi.ae.numaee', 'nvme-mi.mi.ae.aeetl', 'nvme-mi.mi.ae.aeelhl',
            'nvme-mi.mi.ae.aeel', 'nvme-mi.mi.ae.id', 'nvme-mi.mi.ae.aeelver',
            'nvme-mi.mi.aes.numaes', 'nvme-mi.mi.aes.aestl', 'nvme-mi.mi.aes.aeslhl',
            'nvme-mi.mi.aes.aesl', 'nvme-mi.mi.aes.id', 'nvme-mi.mi.aes.aeslver',
            'nvme-mi.mi.config.aeelver', 'nvme-mi.mi.status', 'nvme-mi.mi.aeo.numaeo',
            'nvme-mi.mi.aeo.aeoltl', 'nvme-mi.mi.aeo.aeolhl', 'nvme-mi.mi.aeo.aemti',
            'nvme-mi.mi.aeo.aeoi', 'nvme-mi.mi.aeo.aess', 'nvme-mi.mi.aeo.aeosil',
            'nvme-mi.mi.aeo.aeovsil', 'nvme-mi.mi.aeosi.ctv', 'nvme-mi.mi.aeo.entry',
            'nvme-mi.mi.response_data_length'), two_pass=True), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        enable = ('nvme-mi.mi.ae.numaee', 'nvme-mi.mi.ae.aeetl', 'nvme-mi.mi.ae.aeelhl',
                  'nvme-mi.mi.ae.aeel', 'nvme-mi.mi.ae.id', '_ws.expert.message')
        supported = ('nvme-mi.mi.aes.numaes', 'nvme-mi.mi.aes.aestl', 'nvme-mi.mi.aes.aeslhl',
                     'nvme-mi.mi.aes.aesl', 'nvme-mi.mi.aes.id', '_ws.expert.message')
        assert list(column(t, 'nvme-mi')) == list(range(1, 41))
        # The AE-list expert is PI_MALFORMED, but nothing throws.
        assert column(t, '_ws.malformed.expert') == {}
        # One check after the walk, once per list.  Only counts and lengths
        # that contradict the data present are flagged here.
        assert {n: r['_ws.expert.message'] for n, r in t.items()
                if r['nvme-mi.mi.ae_list_invalid']} == {
            3: list_invalid(0, 1, 'AE Enable', 6, 5, 6),
            6: list_invalid(2, 2, 'AE Supported', 40, 11, 11),
            29: list_invalid(2, 3, 'AE Enable', 11, 11, 11),
            32: list_invalid(2, 3, 'AE Supported', 11, 11, 11),
            33: list_invalid(0, 1, 'AE Enable', 7, 5, 7),
            38: list_invalid(1, 1, 'AE Supported', 6, 8, 8)}
        assert {n: r['_ws.expert.message'] for n, r in t.items()
                if r['nvme-mi.mi.ae.aeetl_mismatch']} == {
            35: ('AEETL 6 should equal AEELHL plus the AE Enable entries, 8 bytes'
                 " (NVMe-MI 'AE Enable List Data Structure')")}
        # Supported List fixed values (Figures 82/83, 'shall') are flagged;
        # the Enable List's 'should' values are not.
        assert {n: r['_ws.expert.message'] for n, r in t.items()
                if r['nvme-mi.mi.aes.field_invalid']} == {
            8: "AESL shall be set to 3h (NVMe-MI 'AE Supported Data Structure')",
            16: "NUMAES shall be 1h or greater (NVMe-MI 'AE Supported List Data Structure')",
            20: "AESLVER shall be cleared to 0h (NVMe-MI 'AE Supported List Data Structure')",
            24: "AESLHL shall be set to 5h (NVMe-MI 'AE Supported List Data Structure')",
            28: "AESL shall be set to 3h (NVMe-MI 'AE Supported Data Structure')"}
        # Controls decode in full and stay silent.
        assert row(9, *enable) == ['2', '11', '5', '3,3', '0x0006,0x0009', '']
        assert row(12, *supported) == ['2', '11', '5', '3,3', '0x0006,0x000b', '']
        # Recovery: a short header is clamped to 5 (F1), no entry is invented
        # (F3), a short entry length still advances by 3 (F8).
        assert row(1, 'nvme-mi.mi.ae.aeelhl', 'nvme-mi.mi.ae.aeel', 'nvme-mi.mi.ae.id') == [
            '3', '3', '0x0006']
        assert row(3, 'nvme-mi.mi.ae.numaee', 'nvme-mi.mi.ae.aeel', 'nvme-mi.mi.ae.id') == [
            '1', '', '']
        assert row(8, 'nvme-mi.mi.aes.numaes', 'nvme-mi.mi.aes.aesl', 'nvme-mi.mi.aes.id') == [
            '1', '1', '0x000b']
        # Enable List "should" values: silent, still decoded.
        assert {n: row(n, 'nvme-mi.mi.ae.numaee', 'nvme-mi.mi.ae.aeelver', 'nvme-mi.mi.ae.aeelhl',
                       'nvme-mi.mi.ae.aeel', '_ws.expert.message') for n in (13, 17, 21, 25)} == {
            13: ['0', '0', '5', '', ''], 17: ['1', '1', '5', '3', ''],
            21: ['1', '0', '7', '3', ''], 25: ['1', '0', '5', '4', '']}
        # Supported List fixed values are still decoded as sent; a longer
        # header really does move the body.
        assert {n: row(n, 'nvme-mi.mi.aes.numaes', 'nvme-mi.mi.aes.aeslver',
                       'nvme-mi.mi.aes.aeslhl', 'nvme-mi.mi.aes.aesl', 'nvme-mi.mi.aes.id')
                for n in (16, 20, 24, 28)} == {
            16: ['0', '0', '5', '', ''], 20: ['1', '1', '5', '3', '0x0006'],
            24: ['1', '0', '7', '3', '0x0006'], 28: ['1', '0', '5', '4', '0x0006']}
        # A shortfall still renders the entries that were sent.
        assert row(29, 'nvme-mi.mi.ae.id', 'nvme-mi.mi.aes.id') == ['0x0006,0x0009', '']
        assert row(32, 'nvme-mi.mi.ae.id', 'nvme-mi.mi.aes.id') == ['', '0x0006,0x000b']
        # Under-declared totals sit inside the data: an error on the
        # Supported List, a Note on the Enable List.
        assert row(35, *enable)[:5] == ['1', '6', '5', '3', '0x0006']
        assert row(38, *supported)[:5] == ['1', '6', '5', '3', '0x0006']
        # Figure 81's AEELVER (response) is decoded beside the list.
        assert row(40, 'nvme-mi.mi.config.aeelver', 'nvme-mi.mi.aes.numaes',
                   'nvme-mi.mi.aes.aestl', 'nvme-mi.mi.aes.id') == ['0x01', '2', '11', '0x0006,0x000b']
        assert [n for n, v in column(t, 'nvme-mi.mi.config.aeelver').items() if int(v, 0) == 0] == [
            6, 8, 12, 16, 20, 24, 28, 32, 38]
        syncs, ack, rejected = (2, 10, 18, 22, 26, 36), 14, (4, 30, 34)
        aeo = ('nvme-mi.mi.status', 'nvme-mi.mi.aeo.numaeo', 'nvme-mi.mi.aeo.aeoltl',
               'nvme-mi.mi.aeo.aeolhl', 'nvme-mi.mi.aeo.aemti', 'nvme-mi.mi.aeo.aeoi',
               'nvme-mi.mi.aeo.aess', 'nvme-mi.mi.aeo.aeosil', 'nvme-mi.mi.aeo.aeovsil',
               'nvme-mi.mi.aeosi.ctv', 'nvme-mi.mi.aeo.entry')
        # 5.2.4 AE Sync: one occurrence for the enabled AE 06h, NVM Subsystem
        # scope, CTV 30 C; Figure 61 AEMTI 0h; minimally sized.
        assert {n: row(n, *aeo) for n in syncs} == {
            n: ['0x00', '1', '17', '7', '0x00', '0x06', '0x02', '1', '0', '30', '1']
            for n in syncs}
        # AEM Ack in the AE Armed State: header only.
        assert row(ack, *aeo) == ['0x00', '0', '7', '7', '0x00', '', '', '', '', '', '']
        # Request Data short of its declared entries: Figure 29 status 06h.
        assert {n: row(n, *aeo) for n in rejected} == {
            n: ['0x06'] + [''] * (len(aeo) - 1) for n in rejected}
        assert not any(t[n]['nvme-mi.mi.response_data_length'] or t[n]['_ws.expert.message']
                       for n in syncs + (ack,) + rejected)

    def test_pairs_still_link(self, fields_table):
        """Body-level defects leave Command Slot tracking intact."""
        t = section(fields_table(self.FILE, ('nvme-mi.response_in',), two_pass=True), self.SPAN)
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == {
            n: n + 1 for n in range(1, 40, 2)}

    def test_management_response_version_is_a_shall(self, dissect_pdml):
        """Figure 81's response AEELVER shall be 0h; Figure 91's request
        AEELVER draws no error."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        aeelver = 'nvme-mi.mi.config.aeelver'
        assert p.frames_with(aeelver + '_nonzero') == [40]
        assert [f.get('name') for f in p.fields(40, aeelver)[0].iter('field')] == [
            aeelver, '_ws.expert', aeelver + '_nonzero', '_ws.expert.message',
            '_ws.expert.severity', '_ws.expert.group']
        assert p.experts(40) == [("AEELVER shall be cleared to 0h (NVMe-MI 'Asynchronous Event -"
                                  " NVMe Management Response')")]
        assert p.values(40, aeelver) == [1]
        assert p.values(40, 'nvme-mi.mi.aes.id') == [0x0006, 0x000B]
        for frame in (11, 12, 17, 39):
            assert p.experts(frame) == [], frame
        assert p.values(17, 'nvme-mi.mi.ae.aeelver') == [1]
        assert p.frames_with('nvme-mi.mi.aes.field_invalid') == [8, 16, 20, 24, 28]


class TestNvmeMiErrorPaths:
    """Response formats decided by something other than the opcode."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 4
    SUPERSEDED = ('The previous request on this command slot was left unanswered; request/response'
                  ' tracking assumes this request supersedes it, but the endpoint may instead have'
                  ' discarded this one and kept servicing the previous request')

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # The MIC verdict comes before the body, so a truncated body does
            # not hide it; both frames say Not present (3), unverified.
            (2, 'nvme-mi.mic.status == 3 && nvme-mi.mic_unverified && _ws.short'),
            (5, 'nvme-mi.mic.status == 3 && nvme-mi.mic_unverified && !_ws.short'),
            # DOFST FFFFFFFCh + LPO 4 must not wrap to the first window.
            (17, 'nvme-mi.admin.status == 0x00 && !nvme.cmd.get_logpage.smart.cw'),
            # An Invalid Parameter Error Response has a PEL and no CQE or data
            # (Figures 28/31/32), even though the bytes look like both.
            (19, ('nvme-mi.admin.status == 0x04 && nvme-mi.pel.byte == 28'
                  ' && !nvme-mi.admin.cqe_dw0 && !nvme-mi.admin.cqe_dw1 && !nvme-mi.admin.cqe_dw3'
                  ' && !nvme.cqe.dword0 && !nvme.cqe.status.sct && !nvme.cmd.identify.ctrl.vid')),
            # A window past 2^32 inside 16 GiB of completion data is conformant.
            (24, ('nvme-mi.admin.doff == 0xfffffe00 && nvme.cmd.get_logpage.numd == 0xffffffff'
                  ' && nvme-mi.admin.rae_handling && !_ws.expert')),
            (25, 'nvme-mi.admin.status == 0x00 && nvme-mi.response_to == 24'),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.response_to', '_ws.expert.message', 'nvme-mi.mic',
            'nvme-mi.mic.status', 'nvme-mi.mic_unverified',
            'nvme-mi.control.status', 'nvme-mi.control.tag',
            'nvme-mi.control.cpsr', 'nvme-mi.admin.invalid_dofst', 'nvme-mi.admin.invalid_dlen',
            'nvme-mi.admin.short_cqe', 'nvme-mi.pel.byte')), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        assert list(column(t, 'nvme-mi')) == list(range(1, 30))
        # A sliced request still takes the slot, and says what it displaced.
        assert t[3]['nvme-mi.response_to'] == '2'
        assert self.SUPERSEDED in t[2]['_ws.expert.message']
        assert t[5]['nvme-mi.mic.status'] == '3'
        assert t[5]['nvme-mi.mic_unverified'] == 'True'
        assert 'Message Integrity Check not verified' not in t[5]['_ws.expert.message']
        assert row(2, 'nvme-mi.mic', 'nvme-mi.mic.status') == row(5, 'nvme-mi.mic', 'nvme-mi.mic.status')
        # A CP error body is not the Success layout (Figures 27/28): no Tag or
        # CPSR invented from its Reserved bytes.
        cp = ('nvme-mi.control.status', 'nvme-mi.control.tag', 'nvme-mi.control.cpsr')
        assert row(7, *cp) == ['0x08', '', '']
        assert row(9, *cp) == ['0x04', '', '']
        assert row(11, *cp)[1:] == ['0x33', '0x4001']
        # Figure 139 bounds the Get Log Page completion window; the Security
        # Send and Receive offsets are likewise invalid for their transfer.
        assert 'outside the 4-byte Get Log Page completion data' in t[16]['_ws.expert.message']
        assert 'does not transfer Response Data' in t[26]['_ws.expert.message']
        assert t[24]['_ws.expert.message'] == ''
        assert t[28]['_ws.expert.message'] == ('Data Offset 4294963200 is outside'
                                               ' the 8192-byte Security Receive'
                                               ' Allocation Length')
        assert list(column(t, 'nvme-mi.admin.invalid_dofst')) == [16, 26, 28]
        assert {n: row(n, 'nvme-mi.response_to', 'nvme-mi.pel.byte', '_ws.expert.message')
                for n in (27, 29)} == {27: ['26', '28', ''], 29: ['28', '28', '']}
        # DLEN against the Request Data carried (6.3) and the data returned.
        assert ('Data Length 64 is shorter than the 128-byte NVMe Request Data field the message'
                ' carries') in t[20]['_ws.expert.message']
        assert ("NVMe Response Data is 16 bytes, more than the 8 bytes the request's Data Length"
                ' selected') in t[23]['_ws.expert.message']
        assert list(column(t, 'nvme-mi.admin.invalid_dlen')) == [20, 23]
        # Short CQE is a Success Response diagnosis only.
        assert column(t, 'nvme-mi.admin.short_cqe') == {}

    def test_data_windows(self, dissect_pdml, cmd_tshark, capture_file, test_env):
        """CNS 1Ch (Figure 343): each byte rendered once, with no raw copy."""
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert p.fields(13, 'nvme.data') == []
        vectors = p.fields(13, 'nvme.cmd.identify.iocsc')
        assert [(int(f.get('pos')), int(f.get('size')), f.get('value')) for f in vectors] == [
            (40 + off, 8, bytes(range(off, off + 8)).hex()) for off in range(0, 64, 8)]
        assert all(f.get('hide') != 'yes' for f in vectors)
        text = subprocess.check_output(
            [cmd_tshark, '-r', capture_file(self.FILE), '-V', '-Y',
             to_capture(self.SPAN, 'frame.number in {15, 19, 25}')],
            encoding='utf-8', env=test_env)
        frames = dict(zip((int(n) - self.SPAN[0] + 1
                           for n in re.findall(r'^Frame (\d+):', text, re.MULTILINE)),
                          re.split(r'^Frame \d+:', text, flags=re.MULTILINE)[1:]))
        assert 'PCI Vendor ID (VID): 0x144d' in frames[15]
        assert 'Data: 4d 14' not in frames[15]
        assert 'Data: ef be ad de' in frames[19]
        assert 'Telemetry Host-Initiated data block 8388607' in frames[25]
        assert 'Telemetry Host-Initiated data block 8388608' in frames[25]


class TestNvmeMiFramingConformance:
    """Rules decided by two header fields at once, each with its control."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 5

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # CSI on every Control Primitive is shown as sent (4.2.1); Pause
            # and Resume do not use it and draw a Note (4.2.1.1, 4.2.1.2).
            (1, 'nvme-mi.control.opcode == 0x00 && nvme-mi.csi == 1 && nvme-mi.cp_csi'),
            (2, 'nvme-mi.control.opcode == 0x01 && nvme-mi.csi == 1 && nvme-mi.cp_csi'),
            (3, 'nvme-mi.control.opcode == 0x02 && nvme-mi.csi == 1 && !nvme-mi.cp_csi'),
            (4, 'nvme-mi.control.opcode == 0x03 && nvme-mi.csi == 1'),
            (5, 'nvme-mi.control.opcode == 0x04 && nvme-mi.csi == 1'),
            (6, 'nvme-mi.control.opcode == 0x00 && nvme-mi.csi == 0'),
            # An unanswered CP predecessor is normal (4.2.1).
            (7, 'nvme-mi.control.opcode == 0x00 && !nvme-mi.req_superseded'),
            # A response's CSI names the request's slot: not flagged.
            (8, ('nvme-mi.control.opcode == 0x00 && nvme-mi.ror == 1 && nvme-mi.csi == 1'
                 ' && !nvme-mi.control.orphan_response && !nvme-mi.control.tag_mismatch'
                 ' && !nvme-mi.response_csi_mismatch')),
            # CPs pair by TAG (4.2.1); a response CSI other than the
            # request's is flagged (Figure 20).
            (10, ('nvme-mi.csi == 0 && !nvme-mi.control.orphan_response'
                  ' && nvme-mi.control.opcode == 0x03 && nvme-mi.control.tag == 0x31'
                  ' && nvme-mi.control.mes.ssta && nvme-mi.response_csi_mismatch'
                  ' && nvme-mi.response_to == 9')),
            # CIAP and MEB outside a Command Message are shown as sent.
            (11, 'nvme-mi.type == 0 && nvme-mi.ciap == 1 && nvme-mi.control_header_flags'),
            (12, 'nvme-mi.type == 0 && nvme-mi.meb == 1 && nvme-mi.control_header_flags'),
            (13, ('nvme-mi.type == 5 && nvme-mi.ciap == 1 && nvme-mi.aem'
                  ' && nvme-mi.aem_header && !nvme-mi.mi.truncated')),
            (14, 'nvme-mi.ciap == 1 && nvme-mi.meb == 1 && nvme-mi.control_header_flags'),
            (16, 'nvme-mi.type == 1 && nvme-mi.ror == 1 && nvme-mi.meb == 1'),
            (17, 'nvme-mi.type == 1 && nvme-mi.ror == 0 && nvme-mi.ciap == 1 && nvme-mi.meb == 1'),
            # A displaced Reset (RSTTYP 00h) was owed nothing (5.8).
            (19, 'nvme-mi.mi.opcode == 0x07 && nvme-mi.mi.reset.rsttyp == 0'),
            (20, 'nvme-mi.prev_no_response == 19 && !nvme-mi.req_superseded'),
            (23, 'nvme-mi.req_superseded && !nvme-mi.prev_no_response'),
        ]), two_pass=True)

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_censuses_and_links(self, fields_table, two_pass):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.expert', '_ws.expert.message', '_ws.malformed.expert',
            'nvme-mi.mi.response_data_length', 'nvme-mi.mi.data_routing',
            'nvme-mi.req_superseded', 'nvme-mi.type', 'nvme-mi.ror', 'nvme-mi.prev_no_response',
            'nvme-mi.response_in', 'nvme-mi.response_to'), two_pass=two_pass), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 25))
        assert list(column(t, '_ws.expert')) == [1, 2, 10, 11, 12, 13, 14, 16, 21, 22, 23, 24]
        assert column(t, '_ws.malformed.expert') == {}
        # Only proven-inline HSP responses owe inline data; F18's MEB with
        # unknown capabilities stays silent.
        assert list(column(t, 'nvme-mi.mi.response_data_length')) == [16, 21, 24]
        assert [t[16]['nvme-mi.mi.data_routing'], t[18]['nvme-mi.mi.data_routing']] == ['1', '0']
        # Of eleven CP requests none is superseded; F23 displaces a command.
        assert list(column(t, 'nvme-mi.req_superseded')) == [23]
        assert [n for n, r in t.items() if int(r['nvme-mi.type'], 0) == 0
                and r['nvme-mi.ror'] == 'False'] == [1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 14]
        assert 'may instead have discarded this one' in t[23]['_ws.expert.message']
        assert column(t, 'nvme-mi.prev_no_response') == {20: '19'}
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()
                if n in (8, 10, 16, 21)} == {8: 7, 10: 9, 16: 15, 21: 20}
        # F19 (owed nothing) and F22 (displaced) are never answered.
        if two_pass:
            assert {n: t[n]['nvme-mi.response_in'] for n in (7, 9, 15, 19, 20, 22, 23)} == {
                7: '8', 9: '10', 15: '16', 19: '', 20: '21', 22: '', 23: '24'}


class TestNvmeMiMi4Regressions:
    """Framing, Admin data windows, and Reset semantics."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 17

    def test_wire_contracts(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, 'nvme-mi.response_is_mpr'),
            (5, ('nvme-mi.response_to == 1 && nvme-mi.replay_request == 3'
                 ' && !nvme-mi.replay_of && !nvme-mi.replay_mpr'
                 ' && !nvme-mi.response_is_mpr')),
            (7, 'nvme-mi.control.status == 0x04'),
            (9, 'nvme-mi.mi.status == 0x04'),
            (11, 'nvme-mi.admin.status == 0x04'),
            (12, 'nvme-mi.control_header_flags && nvme-mi.meb && nvme-mi.ciap'),
            (13, 'nvme-mi.oob_response_ic'),
            (14, 'nvme-mi.meb && !nvme-mi.admin.invalid_dlen'),
            (15, ('nvme-mi.meb && !nvme-mi.admin.short_response'
                  ' && !nvme-mi.admin.invalid_dlen')),
            (17, ('nvme-mi.meb && nvme-mi.admin.data'
                  ' && nvme-mi.admin.meb_inline_data'
                  ' && !nvme-mi.admin.short_response'
                  ' && !nvme-mi.admin.invalid_dlen'
                  ' && !nvme.cmd.identify.ctrl.vid')),
            (18, ('nvme-mi.meb && nvme-mi.admin.meb_inline_data'
                  ' && !nvme-mi.admin.invalid_dlen')),
            (19, '!nvme-mi.admin.tper_reset_applied'),
            (20, 'nvme-mi.meb && !nvme-mi.admin.invalid_dlen'),
            (21, 'nvme-mi.meb && !nvme-mi.admin.short_response'),
            (22, 'nvme-mi.admin.invalid_dlen'),
            (24, 'nvme-mi.admin.invalid_dlen'),
            (26, 'nvme-mi.admin.invalid_dofst'),
            (28, 'nvme-mi.admin.invalid_dlen'),
            (30, 'nvme-mi.admin.invalid_dofst'),
            (32, '!nvme-mi.admin.invalid_dlen'),
            (35, 'nvme-mi.mi.reset_success_response'),
            (37, 'nvme-mi.admin.status == 0x00 && nvme.cqe.status.sc == 0x02'),
        ]))


class TestNvmeMiAsyncEventMessage:
    """AEM bodies and AE Occurrence Lists (MI 2.2 Figures 60-64, 4.4.4)."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 6
    AEMS = (1, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21)

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # The AEM body is an AE Occurrence List, not data; AEMTI counts.
            (1, ('nvme-mi.type == 5 && nvme-mi.aem && nvme-mi.mi.aeo'
                 ' && nvme-mi.mi.aeo.numaeo == 2 && nvme-mi.mi.aeo.aeolhl == 7'
                 ' && nvme-mi.mi.aeo.aeoltl == 27 && !data.data'
                 ' && nvme-mi.mi.aeo.aeoi == 0x06 && nvme-mi.mi.aeo.aeoi == 0x01'
                 ' && nvme-mi.mi.aeo.aess == 2 && nvme-mi.mi.aeo.aess == 1'
                 ' && nvme-mi.mi.aeo.aeocid == 1 && nvme-mi.mi.aeo.aelhlen == 9'
                 ' && nvme-mi.mi.aeo.aeosil == 1'
                 ' && nvme-mi.mi.aeo.aemti == 0x1a && nvme-mi.mi.aeo.aemgn == 3'
                 ' && nvme-mi.mi.aeo.aemrc == 2 && !nvme-mi.mi.aeo_list_invalid')),
            # Figure 61: AEMTI shall be 0h in the response to an AEM Ack.
            (3, ('nvme-mi.mi.opcode == 0x03 && nvme-mi.mi.aeo.aemti == 0x1a'
                 ' && nvme-mi.mi.aeo_field_invalid && !nvme-mi.mi.aeo_list_invalid')),
            (5, ('nvme-mi.mi.opcode == 0x03 && nvme-mi.mi.aeo.aemti == 0x00'
                 ' && !nvme-mi.mi.aeo_list_invalid')),
            # 4.4.4 overflow: header only, AEOLTL 0h, NUMAEO 0h.
            (6, ('nvme-mi.aem && nvme-mi.mi.aeo.aeolo == 1 && nvme-mi.mi.aeo.aeoltl == 0'
                 ' && nvme-mi.mi.aeo.numaeo == 0 && !nvme-mi.mi.aeo.entry'
                 ' && !nvme-mi.mi.aeo_list_invalid')),
            # Below the 7-byte header: flagged as an AEM, nothing read.
            (7, ('nvme-mi.aem && nvme-mi.mi.truncated && !nvme-mi.mi.aeo.numaeo'
                 ' && !nvme-mi.mi.aeo.aeolhl'
                 ' && _ws.expert.message == "Asynchronous Event Message payload truncated"'
                 ' && !(_ws.expert.message == "MI command payload truncated")')),
            # The scope is shown as sent (Figure 63 says NVM Subsystem).
            (18, ('nvme-mi.mi.aeo.aeoi == 0x06 && nvme-mi.mi.aeo.aess == 1'
                  ' && !nvme-mi.mi.aeo_list_invalid')),
            (21, ('nvme-mi.mi.aeo.aeoi && !nvme-mi.mi.aeo_list_invalid'
                  ' && nvme-mi.mi.aeo.aeomeid == 0x2a && nvme-mi.mi.aeo.aeoegid == 7'
                  ' && nvme-mi.mi.aeo.subsys_rsvd == 0 && nvme-mi.mi.aeo.scope_rsvd == 0'
                  ' && !nvme-mi.mi.reserved_value')),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.aem', 'nvme-mi.mi', '_ws.expert', '_ws.malformed.expert',
            '_ws.expert.message', '_ws.col.info', 'nvme-mi.mi.opcode', 'nvme-mi.response_to',
            'nvme-mi.mi.orphan_response', 'nvme-mi.mi.ae.numaee', 'mctp.tag.to',
            'nvme-mi.mi.aeo_list_invalid', 'nvme-mi.mi.aeo.aemti',
            'nvme-mi.mi.aeo.aelver', 'nvme-mi.mi.aeo.numaeo', 'nvme-mi.mi.aeo.aeoltl',
            'nvme-mi.mi.aeo.aeolhl', 'nvme-mi.mi.aeo.aeoi', 'nvme-mi.mi.aeo.aess',
            'nvme-mi.mi.aeo.aeosil', 'nvme-mi.mi.aeo.aeovsil', 'nvme-mi.mi.aeo.aeopt',
            'nvme-mi.mi.aeo.scope_rsvd', 'nvme-mi.mi.aeo.meid_rsvd', 'nvme-mi.mi.aeo.port_rsvd',
            'nvme-mi.mi.aeo.subsys_rsvd', 'nvme-mi.mi.reserved_value')), self.SPAN)

        def ints(value):
            return [int(v, 0) for v in value.split(',')] if value else []

        def rows(*names, where):
            return {n: [r[f] for f in names] for n, r in t.items() if where(r)}

        assert list(column(t, 'nvme-mi')) == list(range(1, 24))
        assert list(column(t, '_ws.expert')) == [3, 7, 8, 10, 11, 12, 14, 15, 16, 18, 19]
        assert column(t, '_ws.malformed.expert') == {}
        # An AEM is its own message category (Figure 26), not an MI command.
        assert tuple(column(t, 'nvme-mi.aem')) == self.AEMS
        assert list(column(t, 'nvme-mi.mi')) == [2, 3, 4, 5, 9, 10, 22, 23]
        # AEMTI and AELVER are shown as sent on both paths.
        assert [n for n, r in t.items() if 0x1a in ints(r['nvme-mi.mi.aeo.aemti'])] == [1, 3]
        assert t[3]['_ws.expert.message'] == (
            'AEMTI shall be cleared to 0h in a response to an AEM Ack or AE Sync'
            " (NVMe-MI 'AE Occurrence List Data Structure')")
        # Figure 61: AELVER shall be 0h, on either path.
        aelver = "AELVER shall be cleared to 0h (NVMe-MI 'AE Occurrence List Data Structure')"
        assert rows('nvme-mi.mi.aeo.numaeo', '_ws.expert.message',
                    where=lambda r: 1 in ints(r['nvme-mi.mi.aeo.aelver'])) == {
            8: ['2', aelver], 10: ['2', aelver]}
        # AEOLTL shall equal the header plus every occurrence's full length.
        assert [t[11][f] for f in ('nvme-mi.mi.aeo.aeoltl', 'nvme-mi.mi.aeo.aeolhl',
                                   'nvme-mi.mi.aeo.aeoi', '_ws.expert.message')] == [
            '16', '7', '0x06,0x01', list_invalid(2, 2, 'AE Occurrence', 16, 27, 27)]
        # Vendor specific AEs (C0h-FFh) decode their lengths as sent.
        assert rows('nvme-mi.mi.aeo.aeoi', 'nvme-mi.mi.aeo.aeosil', 'nvme-mi.mi.aeo.aeovsil',
                    '_ws.expert.message',
                    where=lambda r: any(v >= 0xc0 for v in ints(r['nvme-mi.mi.aeo.aeoi']))) == {
            12: ['0xc0', '1', '0',
                 ("AEOSIL shall be 0h for a vendor specific AE (NVMe-MI 'AE Occurrence"
                  " Data Structure', 'AE Occurrence Specific Info Data Structure')")],
            13: ['0xc1', '0', '2', ''],
            20: ['0x00,0xc2,0x0b,0xc3,0x06', '1,0,1,0,1', '0,0,0,0,0', ''],
            21: ['0x00,0xc2,0x0b,0xc3,0x06', '1,0,1,0,1', '0,0,0,0,0', '']}
        # NUMAEO beyond the body is reported once, after what was rendered.
        assert [t[14][f] for f in ('_ws.expert.message', 'nvme-mi.mi.aeo.aeoi')] == [
            list_invalid(2, 3, 'AE Occurrence', 27, 27, 27), '0x06,0x01']
        assert t[15]['_ws.expert.message'] == list_invalid(0, 1, 'AE Occurrence', 7, 7, 7)
        # Figure 63 0Bh: the Port Type is shown as sent, and shall be 1.
        assert rows('nvme-mi.mi.aeo.aeopt', '_ws.expert.message',
                    where=lambda r: 0x0b in ints(r['nvme-mi.mi.aeo.aeoi'])) == {
            16: ['False', "PCIe Link Active shall set AEOPT to 1 (NVMe-MI 'Asynchronous Events')"],
            17: ['True', ''], 20: ['True', ''], 21: ['True', '']}
        # Figure 63 scopes Composite Temperature (06h) as NVM Subsystem.
        assert t[18]['_ws.expert.message'] == (
            'Composite Temperature is not reported with Controller scope'
            " (NVMe-MI 'Asynchronous Events')")
        # 4.4.4 (a): an AEM's Tag Owner bit is set.  F19 differs from F1 only
        # there.
        assert [n for n in self.AEMS if t[n]['mctp.tag.to'] == 'False'] == [19]
        assert t[19]['_ws.expert.message'] == (
            'The MCTP Tag Owner bit is clear; an Asynchronous Event Message shall'
            ' be sent with Tag Owner set to 1 (NVMe-MI section 4.4.4)')
        body = ('nvme-mi.mi.aeo.numaeo', 'nvme-mi.mi.aeo.aeoltl', 'nvme-mi.mi.aeo.aeoi',
                'nvme-mi.mi.aeo.aess')
        assert [t[19][f] for f in body] == [t[1][f] for f in body]
        # Figure 64 Reserved bits are shown as sent.
        assert [t[20][f] for f in ('nvme-mi.mi.aeo.scope_rsvd', 'nvme-mi.mi.aeo.meid_rsvd',
                                   'nvme-mi.mi.aeo.port_rsvd', 'nvme-mi.mi.aeo.subsys_rsvd')] == [
            '0x0000ffff,0x00000001', '0x000000ff', '0x00004000', '0x11223344']
        assert column(t, 'nvme-mi.mi.reserved_value') == {}
        # Info: the AEM summary, and AEM Ack vs AE Sync by NUMAEE (5.2.4).
        assert [t[n]['_ws.col.info'] for n in (1, 6, 7)] == [
            'NVMe-MI Asynchronous Event (2 AE occurrences)',
            'NVMe-MI Asynchronous Event (list overflow)', 'NVMe-MI Asynchronous Event']
        ack, sync = 'Asynchronous Event (AEM Ack))', 'Asynchronous Event (AE Sync))'
        assert {n: (r['nvme-mi.mi.ae.numaee'], r['_ws.col.info'].split('(Configuration Set: ')[-1])
                for n, r in t.items()
                if (r['nvme-mi.mi.opcode'] and int(r['nvme-mi.mi.opcode'], 0) == 3)
                or r['nvme-mi.mi.orphan_response'] or r['nvme-mi.response_to']} == {
            2: ('0', ack), 3: ('', ack), 4: ('0', ack), 5: ('', ack), 9: ('0', ack),
            10: ('', ack), 22: ('2', sync), 23: ('', sync)}

    def test_aems_take_no_command_slot(self, fields_table):
        """An AEM occupies no Command Slot (4.4) and the ROR bit does not
        apply: no AEM opens or closes a transaction."""
        t = section(fields_table(self.FILE, ('nvme-mi.response_in', 'nvme-mi.response_to'), two_pass=True), self.SPAN)
        assert {n: (t[n]['nvme-mi.response_in'], t[n]['nvme-mi.response_to'])
                for n in self.AEMS} == {n: ('', '') for n in self.AEMS}


class TestNvmeMiAeoOverrun:
    """AE Occurrences whose lengths run past the list data (MI 2.2 Figures 61/62)."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 10

    def test_overrun(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.aem', 'nvme-mi.response_to', 'nvme-mi.mi.aeo.aeoltl',
            '_ws.expert.message', '_ws.malformed.expert')), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 8))
        assert list(column(t, 'nvme-mi.aem')) == [1, 2, 3, 4, 5]
        assert column(t, 'nvme-mi.response_to') == {7: '6'}
        assert column(t, 'nvme-mi.mi.aeo.aeoltl') == {
            1: '16', 2: '16', 3: '16', 4: '16', 5: '7', 7: '16'}
        # One message per list, after the walk.
        assert column(t, '_ws.expert.message') == {
            1: list_invalid(1, 1, 'AE Occurrence', 16, 80, 16),
            2: list_invalid(1, 1, 'AE Occurrence', 16, 32, 16),
            3: list_invalid(1, 1, 'AE Occurrence', 16, 39, 16)
               + ",AELHLEN shall be set to 9h (NVMe-MI 'AE Occurrence Data Structure')",
            4: list_invalid(1, 1, 'AE Occurrence', 16, 80, 20),
            5: list_invalid(0, 0, 'AE Occurrence', 7, 32, 7)
               + ",AEOLHL shall be set to 7h (NVMe-MI 'AE Occurrence List Data Structure')",
            7: list_invalid(1, 1, 'AE Occurrence', 16, 80, 16)}
        assert column(t, '_ws.malformed.expert') == {}


class TestNvmeMiCommandSetCompleteness:
    """MI Command Set fields, reserved bits and data extents (MI 2.2 Figs
    61, 76-136, 151, 180, 197): mi9_command_set_vectors."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 11

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # MEB Read/Write: DOFST is all of NMD0, DLEN NMD1 15:0.
            (1, 'nvme-mi.mi.meb.dofst == 256 && nvme-mi.mi.meb.dlen == 8'),
            (2, 'len(nvme-mi.mi.meb.data) == 8 && !_ws.expert'),
            (5, ('nvme-mi.mi.meb.dofst == 4 && nvme-mi.mi.meb.dlen == 4'
                 ' && nvme-mi.mi.nmd1_reserved == 0x00010000 && !_ws.expert'
                 ' && nvme-mi.mi.meb.data == de:ad:be:ef')),
            (6, 'nvme-mi.mi.nmresp_reserved == 0 && !nvme-mi.mi.data && !_ws.expert'),
            # SES Receive: PCODE, ALENGTH, then RDL bounds the page.
            (9, 'nvme-mi.mi.ses.pcode == 0x02 && nvme-mi.mi.ses.alength == 16'),
            (10, ('nvme-mi.mi.ses.rdl == 8 && len(nvme-mi.mi.ses.page) == 8'
                  ' && !_ws.expert')),
            (12, ('len(nvme-mi.mi.ses.page) == 8'
                  ' && nvme-mi.mi.response_surplus == ee:ee:ee:ee')),
            # SES Send: NMD0 is reserved; DLEN names the page.
            (15, ('nvme-mi.mi.ses.dlen == 4 && nvme-mi.mi.nmd0_reserved == 0xffffffff'
                  ' && len(nvme-mi.mi.ses.page) == 4 && !_ws.expert')),
            # Configuration Get/Set SMBus/I2C Frequency reserved bits.
            (20, ('nvme-mi.mi.nmresp_reserved_bits == 0xfffff0'
                  ' && !_ws.expert')),
            (21, ('nvme-mi.mi.nmd0_reserved == 0x00fff000'
                  ' && nvme-mi.mi.nmd1_reserved == 0xffffffff && !_ws.expert')),
            # Figures 180/197: a vendor specific Element Descriptor.
            (25, ('nvme-mi.mi.vpd.typ == 0xf0 && nvme-mi.mi.vpd.pcivid == 0x8086'
                  ' && nvme-mi.mi.vpd.raw == 11:22 && !_ws.expert')),
            (27, 'nvme-mi.mi.vpd.typ == 0xf1 && !nvme-mi.mi.vpd.pcivid && _ws.expert'),
            # Controller Information decodes what is present.
            (31, ('nvme-mi.mi.ctrlinfo.portid == 1 && nvme-mi.mi.ctrlinfo.prii == 0x01'
                  ' && !nvme-mi.mi.ctrlinfo.pri')),
            (33, ('nvme-mi.mi.ctrlinfo.pri == 0x0102'
                  ' && !nvme-mi.mi.ctrlinfo.pcivid')),
            (35, ('nvme-mi.mi.ctrlinfo.pcivid == 0x8086'
                  ' && nvme-mi.mi.ctrlinfo.pcisdid == 0x3906'
                  ' && !nvme-mi.mi.ctrlinfo.pciesn')),
            # CHSP: NMD0 bit 27 reserved; CHDS units.
            (36, 'nvme-mi.mi.nmd0_reserved == 0x08000000 && !nvme-mi.mi.nmd1_reserved'),
            (37, ('nvme-mi.mi.chds.ctemp == 300 && nvme-mi.mi.chds.pdlu == 5'
                  ' && nvme-mi.mi.chds.spare == 90 && !_ws.expert')),
        ]))

    def test_experts(self, fields_table):
        t = section(fields_table(self.FILE, ('_ws.expert.message',)), self.SPAN)
        fixed = ('Response Data has {} bytes; {} declares 0 bytes;'
                 ' the fixed data structure requires exactly 0 bytes')
        info = ('Response Data has {0} bytes; RDL declares {0} bytes;'
                ' the fixed data structure requires exactly 32 bytes')
        assert column(t, '_ws.expert.message') == {
            4: 'Response Data has 4 bytes but DLEN declares 8 bytes',
            8: fixed.format(2, 'Management Endpoint Buffer Write'),
            12: 'Response Data has 12 bytes but RDL declares 8 bytes',
            14: 'RDL 8 exceeds the request\'s ALENGTH 4',
            16: fixed.format(2, 'SES Send'),
            18: fixed.format(1, 'VPD Write'),
            23: ('An overflowed AE Occurrence List shall have AEOLTL 0h and'
                 " NUMAEO 0h (NVMe-MI 'AE Occurrence List Data Structure', section 4.4.4)"),
            27: 'VPD length or count contradicts the bounded structure',
            31: info.format(6), 33: info.format(8), 35: info.format(16)}


class TestNvmeMiResponseFormat:
    """Non-Success MI responses carry a four-byte status-specific body, not
    NMRESP (NVMe-MI 2.2 Figures 29-34): mi_response_format_vectors."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 12

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_decode(self, assert_frames_match, two_pass):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # Invalid Parameter to Configuration Get AE: byte 1 is the PEL.
            (2, ('nvme-mi.mi.status == 0x04 && nvme-mi.pel.byte == 4'
                 ' && nvme-mi.pel.bit == 1 && !nvme-mi.mi.config.aeelver'
                 ' && !_ws.expert')),
            (4, ('nvme-mi.mi.status == 0x02 && !nvme-mi.mi.response_surplus'
                 ' && !nvme-mi.mi.data && !_ws.expert')),
            (6, ('nvme-mi.mi.status == 0x02'
                 ' && nvme-mi.mi.response_surplus == a5:a5:a5:a5'
                 ' && !nvme-mi.mi.data')),
            (8, ('nvme-mi.pel.byte == 4 && nvme-mi.pel.bit == 1'
                 ' && !nvme-mi.mi.config.aeelver'
                 ' && nvme-mi.mi.response_surplus == a5:a5:a5:a5')),
            # MPR stays intermediate; the final response completes it.
            (9, 'nvme-mi.response_in == 11' if two_pass else '!_ws.expert'),
            (10, ('nvme-mi.response_is_mpr && nvme-mi.response_to == 9'
                  ' && nvme-mi.mprt == 10 && !nvme-mi.mi.response_surplus'
                  ' && !_ws.expert')),
            (11, 'nvme-mi.response_to == 9 && nvme-mi.mi.status == 0'),
            (12, 'nvme-mi.response_in == 14' if two_pass else '!_ws.expert'),
            (13, ('nvme-mi.response_is_mpr && nvme-mi.response_to == 12'
                  ' && nvme-mi.mprt == 10'
                  ' && nvme-mi.mi.response_surplus == a5:a5:a5:a5')),
            (14, ('nvme-mi.response_to == 12 && nvme-mi.mi.status == 0'
                  ' && !_ws.expert')),
            # Reserved and Vendor Specific: no format, so raw Data.
            (16, ('nvme-mi.reserved_status && nvme-mi.mi.data == a5:a5:a5:a5'
                  ' && !nvme-mi.mi.response_surplus')),
            (18, ('nvme-mi.reserved_status && nvme-mi.mi.data == a5:a5:a5:a5'
                  ' && !nvme-mi.mi.response_surplus')),
            (20, ('nvme-mi.mi.status == 0xe0 && nvme-mi.mi.data == a5:a5:a5:a5'
                  ' && !nvme-mi.mi.response_surplus && !_ws.expert')),
        ]), two_pass=two_pass)

    def test_surplus(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.frames_with('nvme-mi.mi.error_surplus') == [6, 8, 13]
        for frame, status in ((6, 'Internal Error'), (8, 'Invalid Parameter'),
                              (13, 'More Processing Required')):
            assert p.experts(frame) == [
                f'4 bytes follow the 4-byte {status} Response'], frame
            assert p.extents(frame, 'nvme-mi.mi.response_surplus') == [
                (p.extents(frame, 'nvme-mi.mi.status')[0][0] + 4, 4)], frame
            # Protocol, Warning: the body's figures fix a layout, not a
            # malformed length (NVMe-MI 2.2 section 4.1.2).
            expert, = p.fields(frame, '_ws.expert')
            assert (int(pdml_field(expert, '_ws.expert.group').get('show')),
                    int(pdml_field(expert, '_ws.expert.severity').get('show'))) == (
                0x09000000, 0x00600000), frame
            assert p[frame].find(".//proto[@name='_ws.malformed']") is None, frame
        assert p.frames_with('nvme-mi.mi.config.aeelver_nonzero') == []


class TestNvmeMiDisplayRules:
    """Display rules (NVMe-MI 2.2 5.2, 5.2.4, Figures 65, 75 and 105):
    build_mi_display_rules_pcapng."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 14
    RESERVED_CID = 'Configuration Identifier is in a Reserved range (00h, 05h-BFh)'

    def test_vendor_request_data(self, fields_table, dissect_pdml):
        """Figure 75: a Vendor Specific Configuration Set identifier defines
        its own Request Data; Configuration Get (5.1) and Reserved
        identifiers keep the warning."""
        t = section(fields_table(self.FILE, ('_ws.expert.message', 'nvme-mi.response_to'),
                                 two_pass=True), self.SPAN)
        data = TestNvmeMiFrameRules.DATA
        assert {n: v for n, v in column(t, '_ws.expert.message').items() if 5 <= n <= 10} == {
            7: data, 9: self.RESERVED_CID + ',' + data}
        assert {n: t[n]['nvme-mi.response_to'] for n in (6, 8, 10)} == {6: '5', 8: '7', 10: '9'}
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.field(5, 'nvme-mi.mi.data')['value'] == 'dead'


class TestNvmeMiFieldEncoding:
    """NVMe fields whose wire value is a scale, sentinel, bit split or 0's based count."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 6

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # Figure 210: the raw 16 bytes of DUR 2^31 / DUW 2^32 are unchanged.
            (4, ('nvme.cmd.get_logpage.smart.dur == '
                 '00:00:00:80:00:00:00:00:00:00:00:00:00:00:00:00'
                 ' && nvme.cmd.get_logpage.smart.duw == '
                 '00:00:00:00:01:00:00:00:00:00:00:00:00:00:00:00')),
            # Figure 209: STS 0303h is Phase Tag 1 / Status 181h.
            (6, ('nvme.cmd.get_logpage.errinf.sf == 0x0303'
                 ' && nvme.cmd.get_logpage.errinf.sf.ptag == 1'
                 ' && nvme.cmd.get_logpage.errinf.sf.val == 0x0181')),
            # Figure 474: 31:16 Reserved / 15:08 TIME / 07:00 THR, and the CQE
            # Dword 0 mirror (a different value, so neither reads the other).
            (11, ('nvme.cmd.set_features.dword11.irqc == 0x0000c81f'
                  ' && nvme.cmd.set_features.dword11.irqc.thr == 0x1f'
                  ' && nvme.cmd.set_features.dword11.irqc.time == 0xc8'
                  ' && nvme.cmd.set_features.dword11.irqc.rsvd == 0')),
            (14, ('nvme.cqe.dword0.get_features.irqc == 0x00002a07'
                  ' && nvme.cqe.dword0.get_features.irqc.thr == 0x07'
                  ' && nvme.cqe.dword0.get_features.irqc.time == 0x2a'
                  ' && nvme.cqe.dword0.get_features.irqc.rsvd == 0')),
            # OACS CFLS/HMLMS, FRMW SMUD, LPA MLPS/DA4S; GLSS and Reserved are
            # peers of bit 0, not its children.
            (20, ('nvme.cmd.identify.ctrl.oacs == 0x5d55'
                  ' && nvme.cmd.identify.ctrl.oacs.cfls == 1'
                  ' && nvme.cmd.identify.ctrl.oacs.hmlms == 1'
                  ' && nvme.cmd.identify.ctrl.oacs.sec == 1'
                  ' && nvme.cmd.identify.ctrl.oacs.glss == 0'
                  ' && nvme.cmd.identify.ctrl.oacs.enss == 1'
                  ' && nvme.cmd.identify.ctrl.oacs.ccfls == 0'
                  ' && nvme.cmd.identify.ctrl.oacs.rsvd == 0x1'
                  ' && nvme.cmd.identify.ctrl.frmw == 0xab'
                  ' && nvme.cmd.identify.ctrl.frmw.smud == 1'
                  ' && nvme.cmd.identify.ctrl.frmw.rsvd == 0x2'
                  ' && nvme.cmd.identify.ctrl.lpa == 0xb5'
                  ' && nvme.cmd.identify.ctrl.lpa.mlps == 1'
                  ' && nvme.cmd.identify.ctrl.lpa.da4s == 0'
                  ' && nvme.cmd.identify.ctrl.lpa.rsvd == 0x1')),
            # OAES bits 31:15 hold eight events and three Reserved runs;
            # CTRATT defines bits 21:10.
            (22, ('nvme.cmd.identify.ctrl.oaes == 0xdd5ed5a5'
                  ' && nvme.cmd.identify.ctrl.oaes.nnss == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.tthr == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.rgcns == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.ansan == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.ccrcn == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.lhcn == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.zdcn == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.dlpcn == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd0 == 0xa5'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd1 == 0x1'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd2 == 0x1'
                  ' && nvme.cmd.identify.ctrl.oaes.rlcc == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd3 == 0xa'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd4 == 0x5'
                  ' && nvme.cmd.identify.ctrl.ctratt == 0x5575b6aa'
                  ' && nvme.cmd.identify.ctrl.ctratt.mds == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.fcm == 0'
                  ' && nvme.cmd.identify.ctrl.ctratt.vcm == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.deg == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.dnvms == 0'
                  ' && nvme.cmd.identify.ctrl.ctratt.elbas == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.mem == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.hmbr == 0'
                  ' && nvme.cmd.identify.ctrl.ctratt.fdps == 0'
                  ' && nvme.cmd.identify.ctrl.ctratt.pls == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.pms == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.vms == 1'
                  ' && nvme.cmd.identify.ctrl.ctratt.iiellss == 2'
                  ' && nvme.cmd.identify.ctrl.ctratt.rsvd == 0x2a')),
            (24, ('nvme.cmd.identify.ctrl.oaes.nnss == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.tthr == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.rgcns == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.ansan == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.ccrcn == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.lhcn == 1'
                  ' && nvme.cmd.identify.ctrl.oaes.zdcn == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.dlpcn == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd3 == 0'
                  ' && nvme.cmd.identify.ctrl.oaes.rsvd4 == 0')),
            (26, ('nvme.cmd.identify.ctrl.dsto == 0xaa'
                  ' && nvme.cmd.identify.ctrl.dsto.sdso == 0'
                  ' && nvme.cmd.identify.ctrl.dsto.hirs == 1'
                  ' && nvme.cmd.identify.ctrl.dsto.rsvd == 0x2a')),
            (28, ('nvme.cmd.identify.ctrl.sanicap == 0x7000042d'
                  ' && nvme.cmd.identify.ctrl.sanicap.vers == 1'
                  ' && nvme.cmd.identify.ctrl.sanicap.nvers == 0'
                  ' && nvme.cmd.identify.ctrl.sanicap.sprrs == 1'
                  ' && nvme.cmd.identify.ctrl.sanicap.rsvd == 0x400010'
                  ' && nvme.cmd.identify.ctrl.sanicap.ndi == 1')),
            # ONCS defines 12:8; FNA's Reserved run is 7:4 with FNVMBS out.
            (30, ('nvme.cmd.identify.ctrl.oncs == 0xbd55'
                  ' && nvme.cmd.identify.ctrl.oncs.cpys == 1'
                  ' && nvme.cmd.identify.ctrl.oncs.csa == 0'
                  ' && nvme.cmd.identify.ctrl.oncs.afc == 1'
                  ' && nvme.cmd.identify.ctrl.oncs.maxwzd == 1'
                  ' && nvme.cmd.identify.ctrl.oncs.nszs == 1'
                  ' && nvme.cmd.identify.ctrl.oncs.rsvd == 0x5'
                  ' && nvme.cmd.identify.ctrl.fna == 0x08'
                  ' && nvme.cmd.identify.ctrl.fna.rsvd == 0')),
            (32, 'nvme.cmd.identify.ctrl.fna == 0x07 && nvme.cmd.identify.ctrl.fna.rsvd == 0'),
            # CDFS was a Reserved item; SGLS SDT is one 8-bit count.
            (34, ('nvme.cmd.identify.ctrl.cdfs == 0x80ad'
                  ' && nvme.cmd.identify.ctrl.cdfs.cdf0s == 1'
                  ' && nvme.cmd.identify.ctrl.cdfs.cdf1s == 0'
                  ' && nvme.cmd.identify.ctrl.cdfs.cdf2s == 1'
                  ' && nvme.cmd.identify.ctrl.cdfs.cdf3s == 1'
                  ' && nvme.cmd.identify.ctrl.cdfs.cdf4s == 0'
                  ' && nvme.cmd.identify.ctrl.cdfs.rsvd == 0x405'
                  ' && nvme.cmd.identify.ctrl.sgls == 0x81755aae'
                  ' && nvme.cmd.identify.ctrl.sgls.sdt == 90'
                  ' && nvme.cmd.identify.ctrl.sgls.rsvd0 == 0x15'
                  ' && nvme.cmd.identify.ctrl.sgls.rsvd1 == 0x205')),
            # Figure 210: IPMV 15:00, IPMS 17:16, Reserved 19:18, PMT 23:20,
            # Reserved 31:24.
            (40, ('nvme.cmd.get_logpage.smart.olec == 1234605616436508552'
                  ' && nvme.cmd.get_logpage.smart.ipm == 0xa5061f40'
                  ' && nvme.cmd.get_logpage.smart.ipm.ipmv == 8000'
                  ' && nvme.cmd.get_logpage.smart.ipm.ipms == 2'
                  ' && nvme.cmd.get_logpage.smart.ipm.pmt == 0'
                  ' && nvme.cmd.get_logpage.smart.ipm.rsvd0 == 1'
                  ' && nvme.cmd.get_logpage.smart.ipm.rsvd1 == 0xa5')),
        ]))

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        def label(frame, name):
            return p.field(frame, name)['showname']

        def show(frame, name):
            return p.field(frame, name)['show']

        # OWPASS 0h is 16 passes (Figure 388); 3 needs no gloss.
        assert show(1, 'nvme.cmd.sanitize.dword10.owpass') == '0x00000003'
        assert 'passes)' not in label(1, 'nvme.cmd.sanitize.dword10.owpass')
        assert show(2, 'nvme.cmd.sanitize.dword10.owpass') == '0x00000000'
        assert '(16 passes)' in label(2, 'nvme.cmd.sanitize.dword10.owpass')
        # DUR/DUW are thousands of 512-byte units, rounded up (Figure 210).
        assert label(4, 'nvme.cmd.get_logpage.smart.dur').endswith(
            decimal_forms('(<= 1000.00 TiB)'))
        assert label(4, 'nvme.cmd.get_logpage.smart.duw').endswith(
            decimal_forms('(<= 1.95 PiB)'))
        # Bit-position prefixes show which bits each mask covers.
        for frame, name, prefix in (
                (6, 'nvme.cmd.get_logpage.errinf.sf.val', '0000 0011 0000 001. ='),
                (6, 'nvme.cmd.get_logpage.errinf.sf.ptag', '.... .... .... ...1 ='),
                (11, 'nvme.cmd.set_features.dword11.irqc.thr',
                 '.... .... .... .... .... .... 0001 1111 ='),
                (11, 'nvme.cmd.set_features.dword11.irqc.time',
                 '.... .... .... .... 1100 1000 .... .... ='),
                (11, 'nvme.cmd.set_features.dword11.irqc.rsvd',
                 '0000 0000 0000 0000 .... .... .... .... ='),
                (22, 'nvme.cmd.identify.ctrl.oaes.rsvd2',
                 '.... .... .... .1.. .... .... .... .... ='),
                (22, 'nvme.cmd.identify.ctrl.oaes.rlcc',
                 '.... .... .1.. .... .... .... .... .... ='),
                (22, 'nvme.cmd.identify.ctrl.oaes.rsvd3',
                 '.... .101 0... .... .... .... .... .... ='),
                (22, 'nvme.cmd.identify.ctrl.oaes.rsvd4',
                 '.101 .... .... .... .... .... .... .... =')):
            assert label(frame, name).startswith(prefix), (name, label(frame, name))
        # SPROG FFFFh is the not-applicable sentinel, not 99.998%.
        assert 'not applicable' in label(8, 'nvme.cmd.get_logpage.sanitize.sprog')
        assert '%' not in label(8, 'nvme.cmd.get_logpage.sanitize.sprog')
        assert label(10, 'nvme.cmd.get_logpage.sanitize.sprog').endswith(
            decimal_forms('(25.00% complete)'))
        assert 'Overwrite Passes Completed (OPC)' in label(
            8, 'nvme.cmd.get_logpage.sanitize.sstat.opc')
        # THR is 0's based (Figure 474).
        assert '1f (32)' in label(11, 'nvme.cmd.set_features.dword11.irqc.thr')
        assert '7 (8)' in label(14, 'nvme.cqe.dword0.get_features.irqc.thr')
        # ACWU is 0's based logical blocks; 0h may also mean unsupported.
        assert label(16, 'nvme.cmd.identify.ctrl.acwu').endswith('8 logical blocks')
        acwu0 = label(18, 'nvme.cmd.identify.ctrl.acwu')
        assert '1 logical block' in acwu0 and 'Compare and Write is not supported' in acwu0
        # Bits whose meaning is not "supported: True/False".
        assert 'Host Identifier required to be non-zero' in label(
            22, 'nvme.cmd.identify.ctrl.ctratt.rhii')
        assert label(24, 'nvme.cmd.identify.ctrl.ctratt.rhii').endswith('Not reported')
        assert show(20, 'nvme.cmd.identify.ctrl.lpa') == '0xb5'
        assert label(20, 'nvme.cmd.identify.ctrl.lpa').endswith('(LPA): 0xb5')
        # ONCS Support Variants: a cleared bit points at the limit field.
        assert label(30, 'nvme.cmd.identify.ctrl.oncs.dsms').endswith(
            'Supported; DMRL, DMSL and DMRSL give the limits, if any')
        for name, figure_name, limit in (
                ('nvme.cmd.identify.ctrl.oncs.wus', 'Write Uncorrectable Support Variants',
                 'WUSL'),
                ('nvme.cmd.identify.ctrl.oncs.dsms', 'Dataset Management Support Variants',
                 None),
                ('nvme.cmd.identify.ctrl.oncs.wzs', 'Write Zeroes Support Variants', 'WZSL'),
                ('nvme.cmd.identify.ctrl.oncs.vers', 'Verify Support (NVMVFYS)', 'VSL')):
            text = label(30, name)
            assert figure_name in text and 'Supports ' not in text, text
            assert 'Support Write' not in text, text
            if limit:
                assert text.endswith(f'Support indicated by a non-zero {limit} instead'), text
        assert label(30, 'nvme.cmd.identify.ctrl.fna.fnvmbs').endswith(
            'Broadcast NSID (FFFFFFFFh) not supported')
        assert label(32, 'nvme.cmd.identify.ctrl.fna.fnvmbs').endswith(
            'Broadcast NSID (FFFFFFFFh) supported')
        assert label(34, 'nvme.cmd.identify.ctrl.sgls.sdt').endswith(
            'SGL Descriptor Threshold (SDT): 90')
        assert label(36, 'nvme.cmd.identify.ctrl.nvmeof.fcatt.dcm').endswith(
            'Static controller model')
        assert label(38, 'nvme.cmd.identify.ctrl.nvmeof.fcatt.dcm').endswith(
            'Dynamic controller model')
        assert label(40, 'nvme.cmd.get_logpage.smart.ipm.ipms').endswith(
            'Interval Power Measurement Scale: 0.01 W (0x2)')
        # SMART Reserved is 511:244, after OLEC (232) and IPM.
        rsvd = p.field(40, 'nvme.cmd.get_logpage.smart.rsvd1')
        assert rsvd['size'] == '268'
        assert int(rsvd['pos']) == int(p.field(40, 'nvme.cmd.get_logpage.smart.olec')['pos']) + 12


class TestNvmeMiSlicedContext:
    """A snaplen-sliced request publishes no request context."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 15

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, ('nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.doff == 0 && nvme-mi.admin.dlen == 64'
                 ' && !nvme-mi.admin.truncated && !_ws.short')),
            (2, 'nvme.cmd.identify.ctrl.vid == 0x144d && !nvme-mi.admin.invalid_dlen'),
            # The opcode was captured; no SQE field after it was.
            (3, ('nvme-mi.admin.opcode == 0x06 && !nvme-mi.admin.truncated && _ws.short'
                 ' && !nvme-mi.admin.doff && !nvme-mi.admin.dlen')),
            # No CNS was captured, so no Identify Namespace decode and no DLEN
            # complaint; the data stays raw.
            (4, ('!nvme.cmd.identify.ns.nsze && !nvme.cmd.identify.ns.ncap'
                 ' && !nvme.cmd.identify.ns.nuse && !nvme.cmd.identify.ns.nsfeat'
                 ' && !nvme.cmd.identify.ns.nlbaf && !nvme.cmd.identify.ns.flbas'
                 ' && !nvme.cmd.identify.ns.mc && !nvme-mi.admin.invalid_dlen && nvme-mi.admin.data')),
            (5, ('nvme-mi.mi.opcode == 0x00 && !nvme-mi.mi.truncated && _ws.short'
                 ' && !nvme-mi.mi.rds.dtyp')),
            (6, ('!nvme-mi.mi.subsys.nump && !nvme-mi.mi.subsys.mjr && !nvme-mi.mi.subsys.mnr'
                 ' && nvme-mi.mi.data')),
            (7, 'nvme-mi.mi.opcode == 0x04 && !nvme-mi.mi.truncated && _ws.short'),
            (8, 'nvme-mi.mi.status == 0x00 && !nvme-mi.mi.data && !_ws.expert'),
            # Header only: no opcode is invented, and the responses are honest
            # orphans with raw data.
            (9, ('!nvme-mi.admin.truncated && _ws.short && !nvme-mi.admin.opcode'
                 ' && !nvme-mi.admin.data && !nvme-mi.admin.doff && !nvme-mi.admin.dlen')),
            (10, ('nvme-mi.admin.orphan_response && !nvme-mi.admin.opcode && nvme-mi.admin.data'
                  ' && !nvme.cmd.identify.ns.nsze && !nvme.cmd.identify.ctrl.vid'
                  ' && !nvme-mi.admin.invalid_dlen')),
            (11, ('!nvme-mi.mi.truncated && _ws.short && !nvme-mi.mi.opcode && !nvme-mi.mi.data'
                  ' && !nvme-mi.mi.rds.dtyp')),
            (12, ('nvme-mi.mi.orphan_response && !nvme-mi.mi.opcode && nvme-mi.mi.data'
                  ' && !nvme-mi.mi.subsys.mjr && !nvme-mi.mi.subsys.nump')),
            (13, ('nvme-mi.admin.opcode == 0x09 && !nvme-mi.admin.truncated && _ws.short'
                  ' && !nvme-mi.admin.data')),
            (14, 'nvme-mi.admin.opcode == 0x09 && !nvme-mi.admin.invalid_dlen'),
            # A body shorter than its fixed fields, cut right after byte 0:
            # nothing is left to render raw, and the frame must not throw.
            (15, ('nvme-mi.mi.opcode == 0x04 && nvme-mi.mi.truncated && !_ws.short'
                  ' && !nvme-mi.mi.data')),
            (16, 'nvme-mi.mi.status == 0x00 && !nvme-mi.mi.truncated && !_ws.expert'),
            (17, 'nvme-mi.mi.opcode == 0x04 && !nvme-mi.mi.truncated'),
            (18, ('nvme-mi.mi.status == 0x00 && nvme-mi.mi.truncated && !_ws.short'
                  ' && !nvme-mi.mi.data')),
            (19, ('nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.truncated && !_ws.short'
                  ' && !nvme-mi.admin.data')),
            (20, 'nvme-mi.admin.status == 0x00 && !nvme-mi.admin.truncated'),
            (21, 'nvme-mi.admin.opcode == 0x06 && nvme-mi.admin.dlen == 64'),
            (22, ('nvme-mi.admin.status == 0x00 && nvme-mi.admin.truncated && !_ws.short'
                  ' && !nvme-mi.admin.data')),
            # One byte past the opcode was captured, and it is still shown.
            (23, ('nvme-mi.mi.opcode == 0x04 && nvme-mi.mi.truncated && !_ws.short'
                  ' && nvme-mi.mi.data == 00')),
            (24, 'nvme-mi.mi.status == 0x00 && !nvme-mi.mi.data'),
        ]))
        # The complete MI twin in the types capture still selects its structure.
        assert_frames_match('nvme-mi-types.pcapng', [
            (73, 'nvme-mi.mi.opcode == 0x00 && nvme-mi.mi.rds.dtyp == 0'),
            (74, 'nvme-mi.mi.subsys.mjr == 2 && nvme-mi.mi.subsys.mnr == 1'),
        ])


class TestNvmeMiMicIntegrity:
    """Failed-MIC slot policy, verdicts on throwing bodies and Appendix B payloads."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 8
    # Canonical CRC-32C (Figure 21) over the 4-byte header (84h 20h 00h 00h)
    # plus each payload, computed independently of the generator, and the
    # covered span's length.
    KAT_FRAMES = (
        (12, 0x8862A7EF, 36),   # Figure 200, 32 x 00h
        (13, 0x605B3A06, 36),   # Figure 201, 32 x FFh
        (14, 0x189529BC, 34),   # Figure 202, 30 incrementing
        (15, 0x13CC4A19, 36),   # Figure 203, 32 decrementing
        (16, 0xB2307DC6, 33),   # 29-byte payload, residue 1
        (17, 0x11150329, 35),   # 31-byte payload, residue 3
    )
    LINKS = ('nvme-mi.response_to', 'nvme-mi.response_time', 'nvme-mi.response_in')

    def table(self, fields_table, prefs=None, two_pass=False):
        return section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.type', 'frame.len', '_ws.expert.message', 'nvme-mi.mic',
            'nvme-mi.mic.status', 'nvme-mi.mic_bad', 'nvme-mi.mic_unverified', 'nvme-mi.mctp-ic',
            'nvme-mi.mi.orphan_response',
            'nvme-mi.resp_vendor', 'nvme-mi.resp_reserved', 'nvme-mi.resp_undefined',
            'nvme-mi.control.truncated', *self.LINKS), prefs=prefs, two_pass=two_pass), self.SPAN)

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (3, 'nvme-mi.mic.status == 0 && nvme-mi.mic_bad'),
            # By default a bad-MIC request still opens its slot.
            (4, 'nvme-mi.response_to == 3 && !nvme-mi.mi.orphan_response'),
            # Figure 29: E0h-FFh is Vendor Specific, not the Generic Error
            # layout; the three bytes are resp_vendor.
            (11, 'nvme-mi.mi.status == 0xe0 && nvme-mi.resp_vendor == aa:bb:cc && nvme-mi.mi.data == 11:22'),
            # The verdict is emitted before the body, so a body that cannot be
            # read does not hide it.
            (18, 'nvme-mi.mic.status == 1 && !_ws.short && !_ws.expert'),
            (19, 'nvme-mi.mic.status == 3 && nvme-mi.mic_unverified && !_ws.short && !nvme-mi.mi.truncated'),
            (20, 'nvme-mi.mic.status == 3 && nvme-mi.mic_unverified && _ws.short && !nvme-mi.mi.truncated'),
            # A bad verdict and an undecodable body coexist.
            (21, 'nvme-mi.mic.status == 0 && nvme-mi.mic_bad && nvme-mi.mi.truncated && !_ws.short'),
            (22, ('nvme-mi.control.opcode == 0x03 && nvme-mi.control.cesf == 1'
                  ' && nvme-mi.mic.status == 1 && !_ws.expert')),
            (23, ('nvme-mi.control.status == 0x00 && nvme-mi.control.mes.ssta == 0'
                  ' && nvme-mi.mic.status == 1 && !_ws.expert')),
            # The CP body cut by the capture is short; the verdict survives.
            (24, ('!nvme-mi.control.truncated && nvme-mi.mic && nvme-mi.mic.status == 3'
                  ' && nvme-mi.mic_unverified && _ws.short && nvme-mi.control.opcode == 3'
                  ' && !nvme-mi.control.cpsp')),
        ]))
        # A bad-MIC response answers and closes nothing, but keeps its opcode.
        assert_frames_match(self.FILE, at(self.SPAN, [
            (5, 'nvme-mi.response_in == 7'),
            (6, ('!nvme-mi.response_to && !nvme-mi.response_time && nvme-mi.mic.status == 0'
                 ' && nvme-mi.mic_bad && nvme-mi.mi.opcode == 0x01 && !nvme-mi.mi.orphan_response')),
            (7, 'nvme-mi.response_to == 5 && !nvme-mi.mi.orphan_response && nvme-mi.mic.status == 1'),
        ]), two_pass=True)

    def test_verdicts_and_values(self, fields_table, dissect_pdml):
        t = self.table(fields_table)

        def where(field, value):
            return [n for n, v in column(t, field).items() if v == value]

        assert list(column(t, 'nvme-mi')) == list(range(1, 25))
        # Which integer the field shows is display policy; whether a frame's
        # MIC matches is not, so these sets pin the convention too.
        assert where('nvme-mi.mic.status', '0') == list(column(t, 'nvme-mi.mic_bad')) == [3, 6, 21]
        assert where('nvme-mi.mic.status', '1') == [1, 2, 4, 5, 7, 10, 11, 12, 13, 14, 15, 16,
                                                    17, 18, 22, 23]
        assert where('nvme-mi.mic.status', '3') == [19, 20, 24]
        assert list(column(t, 'nvme-mi.mic')) == [n for n in range(1, 25) if n not in (8, 9)]
        # F3 corrupts F1's MIC, so it should have carried F1's value.
        assert t[3]['_ws.expert.message'] == (
            'Message Integrity Check does not match the computed CRC-32C [should be 0x3677d4d2]')
        assert t[1]['nvme-mi.mic'] == '0x3677d4d2'
        # The IC = 0 pair is shown as sent.
        assert where('nvme-mi.mctp-ic', 'False') == [8, 9]
        assert column(t, 'nvme-mi.mi.orphan_response') == {}
        # F19 and F20 report the same MIC and verdict.
        assert [t[19]['nvme-mi.mic'], t[19]['nvme-mi.mic.status']] == [
            t[20]['nvme-mi.mic'], t[20]['nvme-mi.mic.status']]
        assert list(column(t, 'nvme-mi.resp_vendor')) == [11]
        assert column(t, 'nvme-mi.resp_reserved') == column(t, 'nvme-mi.resp_undefined') == {}
        assert list(column(t, 'nvme-mi.control.truncated')) == []
        vendor = pdml_section(dissect_pdml(self.FILE), self.SPAN).field(11, 'nvme-mi.resp_vendor')
        status = pdml_section(dissect_pdml(self.FILE), self.SPAN).field(11, 'nvme-mi.mi.status')
        assert (vendor['size'], int(vendor['pos']) - int(status['pos'])) == ('3', 1)
        # Appendix B: each NMIMT 4h frame verifies with the reference's MIC
        # over a span of every length residue (16 SLL + 4 MCTP header bytes).
        kat = [n for n, v in column(t, 'nvme-mi.type').items() if int(v, 0) == 4]
        assert {n: (int(t[n]['nvme-mi.mic'], 16), t[n]['nvme-mi.mic.status'],
                    int(t[n]['frame.len']) - 24) for n in kat} == {
            n: (mic, '1', span) for n, mic, span in self.KAT_FRAMES}
        assert {span % 4 for _, _, span in self.KAT_FRAMES} == {0, 1, 2, 3}

    def test_links_with_and_without_mic_checking(self, fields_table):
        """A bad-MIC request still opens its slot; with check_mic off no
        verdict exists, so F6 answers F5 too."""
        def links(t):
            return {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()}

        default = self.table(fields_table, two_pass=True)
        assert links(default) == {2: 1, 4: 3, 7: 5, 9: 8, 11: 10, 23: 22}
        assert list(column(default, 'nvme-mi.response_in')) == [1, 3, 5, 8, 10, 22]
        unchecked = self.table(fields_table, {'nvme-mi.check_mic': 'FALSE'})
        assert links(unchecked) == {2: 1, 4: 3, 6: 5, 9: 8, 11: 10, 23: 22}
        assert [v for v in column(unchecked, 'nvme-mi.mic.status').values() if v in ('0', '1')] == []
        assert column(unchecked, 'nvme-mi.mic_unverified') == {}

    def test_links_are_read_back(self, fields_table, tshark_fields):
        """Decided once on the first pass and recorded per frame: a second
        pass or a selected frame returns it rather than recomputing."""
        one = self.table(fields_table)
        two = self.table(fields_table, two_pass=True)
        for frame in one:
            assert [one[frame][f] for f in self.LINKS[:2]] == [two[frame][f] for f in self.LINKS[:2]]
        fields = ('frame.number', *self.LINKS)
        selected = in_section(tshark_fields, self.SPAN)(
            self.FILE, 'frame.number in {3, 4, 5, 6, 7}', fields=fields, separator='|',
            two_pass=True)
        assert selected.strip().splitlines() == [
            '|'.join([str(n), *(two[n][f] for f in self.LINKS)]) for n in range(3, 8)]


class TestNvmeMiSlotLifecycle:
    """Command Slot handling of responses it should not accept."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 1
    # From the deterministic wire/lifecycle table, not runtime output.
    LINKS = (
        (3, 1), (5, 4), (8, 6), (9, 7), (11, 10), (13, 12), (14, 10), (17, 15),
        (19, 18), (21, 20), (23, 22), (25, 24), (27, 26), (29, 28), (31, 30),
        (34, 33), (36, 32), (37, 35), (40, 39), (42, 38), (43, 41), (46, 45),
        (48, 44), (49, 47), (52, 51), (54, 50), (55, 53), (58, 57), (60, 56),
        (61, 59), (64, 63), (66, 62), (67, 65), (70, 69), (72, 68), (73, 71),
        (78, 74), (79, 77), (84, 80), (85, 83), (88, 87), (90, 86), (91, 89),
        (94, 93), (96, 92), (97, 95), (100, 99), (102, 101), (103, 98),
        (105, 104), (107, 106), (109, 108), (111, 110), (116, 114), (117, 98),
        (119, 118), (122, 120), (124, 123), (126, 120), (130, 129), (134, 133),
        (135, 120), (137, 136), (139, 138), (140, 136), (141, 136), (143, 142),
        (151, 120), (153, 152), (155, 154), (160, 158), (162, 161), (166, 163),
        (169, 167), (171, 170), (172, 168), (175, 173), (177, 176), (178, 174),
    )
    SUPERSEDED = (7, 53, 59, 65, 71, 77, 83, 89, 95, 168)
    REPLAY_OF = ((14, 11), (126, 122), (135, 122), (140, 137), (149, 122), (151, 122))
    SOM_ONLY = frozenset({121, 125, 127, 131, 144, 146, 148, 150, 156, 159, 164})
    ORPHANS = (128, 132, 145, 147, 157, 165)

    def test_decode(self, assert_frames_match):
        conditions = defaultdict(list)

        def need(frame, condition):
            conditions[frame].append(condition)

        # No STATUS, no closure (Figure 28); a status-only response closes.
        need(2, 'nvme-mi.status_absent && _ws.malformed && !nvme-mi.response_to'
                ' && !nvme-mi.response_time')
        need(3, 'nvme-mi.response_to == 1 && !nvme-mi.admin.orphan_response')
        need(5, 'nvme-mi.response_to == 4')
        # A CP response that does not echo the Tag is refused, still decoded.
        need(16, 'nvme-mi.control.tag_mismatch && !nvme-mi.response_to && !nvme-mi.response_time'
                 ' && nvme-mi.control.opcode == 0x03 && nvme-mi.control.tag == 0xb2')
        need(17, 'nvme-mi.response_to == 15 && !nvme-mi.control.tag_mismatch')
        # A replay arrives on the Replay primitive's tag (4.2.1.5).
        need(13, 'nvme-mi.response_to == 12 && nvme-mi.control.opcode == 0x04')
        need(14, '!nvme-mi.mi.orphan_response && nvme-mi.response_to == 10'
                 ' && nvme-mi.replay_of == 11 && nvme-mi.replay_request == 12')
        # Only Success with CPAS 0/1/2 releases occupancy (Figures 29/42).
        for frame, cond in ((34, 'nvme-mi.control.cpas == 0 && nvme-mi.control.status == 0'),
                            (40, 'nvme-mi.control.cpas == 1 && nvme-mi.control.status == 0'),
                            (46, 'nvme-mi.control.cpas == 2 && nvme-mi.control.status == 0'),
                            (52, 'nvme-mi.control.status == 8 && !nvme-mi.control.cpas'),
                            (58, 'nvme-mi.control.status == 2 && !nvme-mi.control.cpas'),
                            (64, 'nvme-mi.control.cpas == 3 && nvme-mi.control.status == 0')):
            need(frame, cond)
        for frame in (35, 41, 47, 174):
            need(frame, '!nvme-mi.req_superseded')
        for frame in self.SUPERSEDED:
            need(frame, 'nvme-mi.req_superseded')
        for base in range(32, 93, 6):
            need(base + 4, f'nvme-mi.response_to == {base}')
        need(70, 'nvme-mi.response_to == 69')
        need(94, 'nvme-mi.response_to == 93')
        # Get State reports the slot state as sent (Figure 43).
        for frame in (102, 105):
            need(frame, 'nvme-mi.control.mes.ssta == 2')
        need(116, 'nvme-mi.response_to == 114')
        # A partial replay is associated, kept raw, and noted once.
        need(135, 'nvme-mi.response_to == 120 && nvme-mi.replay_request == 133'
                  ' && nvme-mi.partial_replay && nvme-mi.replay_data'
                  ' && _ws.expert.severity == 0x00400000 && !nvme-mi.mi.status'
                  ' && !nvme-mi.mi.opcode && !nvme-mi.mic_bad && !nvme-mi.mic_unverified'
                  ' && !nvme-mi.mi.orphan_response')
        # Replay is one-shot and scoped: nothing else borrows its history.
        need(126, 'nvme-mi.response_to == 120 && nvme-mi.replay_of == 122')
        for frame in self.ORPHANS:
            need(frame, 'nvme-mi.mi.orphan_response && !nvme-mi.response_to && !nvme-mi.replay_of')
        need(130, 'nvme-mi.control.rr == 0 && !nvme-mi.mi.orphan_response')
        need(149, 'nvme-mi.mic_bad && !nvme-mi.response_to && nvme-mi.replay_of == 122')
        need(151, 'nvme-mi.response_to == 120 && nvme-mi.replay_of == 122')
        # A replayed MPR is not a second interim.
        need(137, 'nvme-mi.response_to == 136 && nvme-mi.response_is_mpr && nvme-mi.mprt == 10')
        need(140, 'nvme-mi.response_to == 136 && nvme-mi.replay_mpr'
                  ' && !nvme-mi.response_is_mpr && nvme-mi.mprt == 4')
        need(141, 'nvme-mi.response_to == 136 && !nvme-mi.response_is_mpr')
        # A late completion keeps the newer request and the other slot.
        for frame, req in ((169, 167), (172, 168), (175, 173), (178, 174)):
            need(frame, f'nvme-mi.response_to == {req}')
        assert_frames_match(self.FILE, at(self.SPAN, [(f, ' && '.join(c)) for f, c in sorted(conditions.items())]))

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_censuses(self, fields_table, two_pass):
        """Every link, census and response time; the commit decision is taken
        once, so both passes agree."""
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.response_to', 'nvme-mi.response_time', 'nvme-mi.response_in',
            'nvme-mi.status_absent', 'nvme-mi.req_superseded',
            'nvme-mi.control.tag_mismatch', 'nvme-mi.partial_replay',
            'nvme-mi.response_is_mpr', 'nvme-mi.replay_mpr', 'nvme-mi.mi.orphan_response',
            'nvme-mi.admin.orphan_response', 'nvme-mi.mic_bad', 'nvme-mi.replay_of',
            'nvme-mi.mic', 'nvme-mi.mi.opcode', 'nvme-mi.admin.opcode', 'nvme-mi.control.opcode',
            'nvme-mi.response_csi_mismatch'),
            two_pass=two_pass), self.SPAN)

        def frames(field):
            return list(column(t, field))

        links = dict(self.LINKS)
        replays = dict(self.REPLAY_OF)
        assert len(t) == 178
        # Eleven first fragments assemble only at their EOM.
        assert frames('nvme-mi') == [n for n in range(1, 179) if n not in self.SOM_ONLY]
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == links
        # Response Time only where Request In is, from request EOM to
        # response SOM (fragmented replays start earlier); a replay's from
        # its Replay request (1.8.41, 4.2.1.5).
        starts = {122: 121, 126: 125, 151: 150, 160: 159}
        replay_requests = {14: 12, 126: 123, 135: 133, 140: 138, 151: 142}
        assert {n: float(v) for n, v in column(t, 'nvme-mi.response_time').items()} == {
            f: starts.get(f, f) - replay_requests.get(f, req) for f, req in links.items()}
        assert {
            field: frames(field) for field in (
                'nvme-mi.status_absent', 'nvme-mi.req_superseded',
                'nvme-mi.control.tag_mismatch', 'nvme-mi.partial_replay',
                'nvme-mi.response_is_mpr', 'nvme-mi.replay_mpr', 'nvme-mi.mi.orphan_response',
                'nvme-mi.mic_bad', 'nvme-mi.response_csi_mismatch')} == {
            'nvme-mi.status_absent': [2],
            # Occupancy is per endpoint, not per tag (1.8.15, 4.2).
            'nvme-mi.req_superseded': list(self.SUPERSEDED),
            'nvme-mi.control.tag_mismatch': [16, 76, 115],
            'nvme-mi.partial_replay': [135],
            'nvme-mi.response_is_mpr': [103, 137],
            'nvme-mi.replay_mpr': [140],
            'nvme-mi.mi.orphan_response': list(self.ORPHANS),
            'nvme-mi.mic_bad': [82, 87, 113, 149],
            # Still paired by TAG; Pause and Resume name no slot (4.2.1.1-2).
            'nvme-mi.response_csi_mismatch': [19, 21, 23, 70, 109]}
        assert all(not t[n]['nvme-mi.response_csi_mismatch'] for n in (25, 27, 29, 31))
        # No frame both links and calls itself unusable.
        assert [n for n, r in t.items() if r['nvme-mi.response_to'] and (
            r['nvme-mi.status_absent'] or r['nvme-mi.control.tag_mismatch']
            or r['nvme-mi.mi.orphan_response'] or r['nvme-mi.admin.orphan_response'])] == []
        assert {n: int(v) for n, v in column(t, 'nvme-mi.replay_of').items()} == replays
        # An RRO 1 replay carries the original MIC, not a CRC over its suffix.
        assert len({t[n]['nvme-mi.mic'] for n in (122, 126, 135, 151)} - {''}) == 1
        if two_pass:
            # Replay never overwrites Response In; an MPR never installs one.
            assert {n: int(v) for n, v in column(t, 'nvme-mi.response_in').items()} == {
                req: rsp for rsp, req in self.LINKS if rsp not in replays and rsp not in (103, 137)}
        else:
            opcodes = {n: [int(r[f], 0) for f in ('nvme-mi.mi.opcode', 'nvme-mi.admin.opcode',
                                                  'nvme-mi.control.opcode') if r[f]]
                       for n, r in t.items()}
            assert {n for n, v in opcodes.items() if v} == (
                set(range(1, 179)) - self.SOM_ONLY - set(self.ORPHANS) - {135})
            assert all(len(v) <= 1 for v in opcodes.values())
            assert {f: opcodes[f][0] for f in (14, 19, 21, 23, 126, 140, 149, 151)} == {
                14: 1, 19: 2, 21: 3, 23: 4, 126: 5, 140: 1, 149: 5, 151: 5}

    def test_capture_ends_at_replay_response(self, tshark_fields):
        """The Replay of frame 142 is still outstanding when the capture ends;
        a second pass does not give it to an earlier response."""
        got = tshark_fields(self.FILE, 'nvme-mi.replay_request', two_pass=True, separator='|',
                            fields=('frame.number', 'nvme-mi.replay_request'),
                            args=('-c', '143'))
        assert got.split() == ['14|12', '126|123', '135|133', '140|138']


class TestNvmeMiResetOwedNothing:
    """A Reset NVM Subsystem is owed no response, whatever follows byte 11 (MI 2.2 5.9)."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 8
    EVENTS_SPAN = (75, 204)   # TestNvmeMiMiEventsConfig's section

    def test_sliced(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'frame.cap_len', 'frame.len', 'nvme-mi.mi.opcode',
            'nvme-mi.mi.truncated', 'nvme-mi.prev_no_response', 'nvme-mi.req_superseded',
            'nvme-mi.response_to', '_ws.malformed.expert')), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 10))
        assert {n: (r['frame.cap_len'], r['frame.len']) for n, r in t.items()
                if r['frame.cap_len'] != r['frame.len']} == {1: ('32', '40'), 4: ('31', '40')}
        # Every Reset's opcode was captured; F1 and F4 are cut by the capture,
        # F7's reported body is short.
        assert list(column(t, 'nvme-mi.mi.truncated')) == [7]
        assert {n: t[n]['nvme-mi.mi.opcode'] for n in (1, 4, 7)} == dict.fromkeys(
            (1, 4, 7), '0x07')
        assert column(t, 'nvme-mi.prev_no_response') == {2: '1'}
        assert list(column(t, 'nvme-mi.req_superseded')) == [5, 8]
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == {
            3: 2, 6: 5, 9: 8}
        assert column(t, '_ws.malformed.expert') == {}

    def test_body_disabled(self, tshark_fields):
        fields = ('frame.number', 'nvme-mi', 'nvme-mi.mi', 'nvme-mi.prev_no_response',
                  'nvme-mi.req_superseded')
        out = tshark_fields(self.FILE, fields=fields, two_pass=True,
                            args=('--disable-protocol', 'nvme-mi.mi'))
        rows = {}
        for line in out.splitlines():
            number, *values = line.split('\t')
            rows[int(number)] = dict(zip(fields[1:], values))
        assert column(rows, 'nvme-mi') and column(rows, 'nvme-mi.mi') == {}
        # As with the body: TestNvmeMiMiEventsConfig F1-F9 (RSTTYP 00h, 01h,
        # 02h) and this class's section.
        for span in (self.EVENTS_SPAN, self.SPAN):
            t = section(rows, span)
            assert column(t, 'nvme-mi.prev_no_response') == {2: '1'}, span
            assert list(column(t, 'nvme-mi.req_superseded')) == [5, 8], span


class TestNvmeMiMiEventsConfig:
    """Reset validity and Management Endpoint Buffer routing."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 2
    FIELDS = (
        'nvme-mi', 'nvme-mi.ror', '_ws.expert', '_ws.expert.message', 'nvme-mi.mi.rds.dtyp',
        'nvme-mi.mi.reserved_dtyp', 'nvme-mi.mi.reserved_value', 'nvme-mi.prev_no_response',
        'nvme-mi.req_superseded', 'nvme-mi.meb',
        'nvme-mi.mi.meb_routed', 'nvme-mi.mi.request_data_length',
        'nvme-mi.mi.response_data_length', 'nvme-mi.mic_bad', 'nvme-mi.mi.truncated',
        'nvme-mi.mi.data_routing', 'nvme-mi.response_to', 'nvme-mi.response_in',
        'nvme-mi.response_time', 'nvme-mi.mi.orphan_response', 'nvme-mi.admin.orphan_response',
        'nvme-mi.mi.opcode', 'nvme-mi.admin.opcode', 'nvme-mi.mi.port.cmeaddr',
        'nvme-mi.mi.port.mebs')

    def test_decode(self, assert_frames_match):
        # MEB routing needs both sources (DTYP 05h list and non-zero MEBS),
        # the matching port and membership, at request time (4.2.3).
        controls = (19, 23, 27, 47, 49, 53, 59, 66, 72, 78, 84, 90, 96, 102, 106, 112, 118)
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, 'nvme-mi.prev_no_response == 1'),
            # A Reserved Reset is an ordinary unanswered predecessor.
            (5, 'nvme-mi.req_superseded && !nvme-mi.prev_no_response'),
            (8, 'nvme-mi.req_superseded && !nvme-mi.prev_no_response'),
            # Responses to a Reset NVM Subsystem pair as usual.
            (11, 'nvme-mi.response_to == 10 && nvme-mi.mi.status == 0x00'),
            (17, 'nvme-mi.response_to == 16 && nvme-mi.mi.status == 0x02'),
            # Capability-free MEB requests raise no routing expert (F14 is
            # also exempt by 5.2.4); the inline data really is there.
            (12, ('nvme-mi.meb == 1 && nvme-mi.admin.dlen == 8 && nvme-mi.admin.opcode == 0x09'
                  ' && nvme-mi.admin.data == 41:42:43:44:45:46:47:48')),
            (14, 'nvme-mi.meb == 1 && nvme-mi.mi.opcode == 0x03'),
            (21, 'nvme-mi.mi.cmdlist.numcmd == 3 && nvme-mi.response_to == 20'),
            (29, 'nvme-mi.mi.port.mebs == 4096 && nvme-mi.response_to == 28'),
            # Section 4.2.3: on a proven MEB route the data belongs in the
            # buffer, so data carried inline is flagged (F30 request, F35
            # response); it is still shown, raw.
            (30, ('nvme-mi.mi.meb_routed && nvme-mi.mi.opcode == 6'
                  ' && nvme-mi.mi.meb_inline_data && !nvme-mi.mi.unexpected_request_data')),
            (32, 'nvme-mi.mi.meb_routed && !nvme-mi.mi.data && !nvme-mi.mi.vpd.data'),
            (35, ('nvme-mi.mi.meb_routed && nvme-mi.response_to == 34'
                  ' && nvme-mi.mi.data == 41:42:43:44:45:46:47:48 && !nvme-mi.mi.vpd.data'
                  ' && nvme-mi.mi.meb_inline_data')),
            (37, '!nvme-mi.mi.meb_inline_data'),
            (37, 'nvme-mi.mi.meb_routed && !nvme-mi.mi.data && !nvme-mi.mi.vpd.data'),
            *[(f, '!nvme-mi.mi.meb_routed && nvme-mi.mi.vpd.data')
              for f in (*controls, 38, 41)],
            (43, '!nvme-mi.mi.meb_routed'),
            (44, ('nvme-mi.meb == 1 && nvme-mi.mi.config.cid == 4 && nvme-mi.mi.ae.numaee == 2'
                  ' && !nvme-mi.mi.meb_routed')),
            (123, 'nvme-mi.mi.meb_routed'),
        ]))

    def test_check_mic_off_does_not_invent_capability(self, fields_table):
        t = section(fields_table(self.FILE, ('nvme-mi.mi.meb_routed',),
                         prefs={'nvme-mi.check_mic': 'FALSE'}), self.SPAN)
        assert column(t, 'nvme-mi.mi.meb_routed') == {}


class TestNvmeMiMebPortLists:
    """DTYP 05h MEB Command Support Lists per port (MI 2.2 Figure 112)."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 9

    def test_routing(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.meb', 'nvme-mi.mi.rds.portid', 'nvme-mi.mi.port.mebs',
            'nvme-mi.mi.cmdlist.numcmd', 'nvme-mi.mi.data_routing', 'nvme-mi.mi.meb_routed',
            'nvme-mi.response_to', '_ws.expert')), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 33))
        # Every capability read was admitted: MEBS from Port Info, and each
        # port's list, for the port its request named.
        assert {n: int(v) for n, v in column(t, 'nvme-mi.mi.port.mebs').items()} == dict.fromkeys(
            (2, 10, 18, 30), 4096)
        assert {n: (t[n - 1]['nvme-mi.mi.rds.portid'], v)
                for n, v in column(t, 'nvme-mi.mi.cmdlist.numcmd').items()} == {
            4: ('7', '3'), 6: ('8', '1'), 12: ('8', '1'), 14: ('7', '3'),
            20: ('7', '1'), 22: ('8', '3'), 26: ('7', '3'), 28: ('8', '1')}
        assert [n for n, v in column(t, 'nvme-mi.meb').items() if v == 'True'] == [7, 15, 23, 31]
        # Port 7's own list decides: another port's list neither hides it
        # (F7, F31) nor stands in for it (F23).
        assert list(column(t, 'nvme-mi.mi.meb_routed')) == [7, 8, 15, 16, 31, 32]
        assert {n: t[n]['nvme-mi.mi.data_routing'] for n in (7, 8, 15, 16, 23, 24, 31, 32)} == {
            7: '2', 8: '2', 15: '2', 16: '2', 23: '0', 24: '0', 31: '2', 32: '2'}
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == {
            f: f - 1 for f in range(2, 33, 2)}
        assert column(t, '_ws.expert') == {}


class TestNvmeMiSubsystemInformation:
    """NVM Subsystem Information responses, well formed and malformed (Figure 115)."""

    FILE = 'nvme-mi-transactions.pcapng'
    SECTION = 2
    FIELDS = (
        'frame.interface_id', 'mctp.src', 'mctp.dst',
        'nvme-mi.mi.subsys.mjr', 'nvme-mi.mi.subsys.mnr', 'nvme-mi.mi.subsys.sre',
        'nvme-mi.mi.chds.cs.tcida', 'nvme-mi.mi.port.ciaps', 'nvme-mi.mi.port.aems',
        'nvme-mi.mic.status', 'nvme-mi.response_to', 'nvme-mi.response_in', '_ws.expert',
        '_ws.short', 'nvme-mi.mi.response_data_length', 'nvme-mi.mi.truncated')

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # NNSC bit 0 is conformant under 2.1 and 2.2; only its meaning
            # differs, so neither admitted advertisement is flagged.
            (4, 'nvme-mi.mi.subsys.sre == 1 && nvme-mi.mic.status == 1 && !_ws.expert'),
            (6, 'nvme-mi.mi.subsys.sre == 1 && nvme-mi.mic.status == 1 && !_ws.expert'),
            # A bad-MIC response renders but answers nothing.
            (17, '!nvme-mi.response_in'),
            (18, ('nvme-mi.mic.status == 0 && nvme-mi.mic_bad && !nvme-mi.response_to'
                  ' && !nvme-mi.response_time && nvme-mi.mi.subsys.mjr == 2'
                  ' && !nvme-mi.mi.orphan_response')),
            # Refused advertisements still render whatever they safely select.
            (22, 'nvme-mi.mi.response_data_length && nvme-mi.mic.status == 1 && !nvme-mi.mi.subsys.mnr'),
            (26, 'nvme-mi.mi.status == 0x02 && !nvme-mi.mi.subsys.mjr'),
            (29, 'nvme-mi.mi.orphan_response && !nvme-mi.mi.subsys.mjr && !nvme-mi.mi.subsys.mnr'),
            (31, 'nvme-mi.mi.chds.cs.tcida == 1'),
            (33, 'nvme-mi.mic.status == 3 && nvme-mi.mi.subsys.mnr == 2'),
            (41, 'nvme-mi.mi.rds.rdl == 4 && nvme-mi.mi.subsys.mnr == 2'),
            (49, 'nvme-mi.mi.rds.rdl == 32 && nvme-mi.mi.subsys.mnr == 2'),
            (53, ('nvme-mi.mi.rds.rdl == 0 && !nvme-mi.mi.subsys.mnr'
                  ' && len(nvme-mi.mi.response_surplus) == 32')),
            # M: the request's MIC is bad, though its DTYP was parsed.
            (56, 'nvme-mi.mic.status == 0 && nvme-mi.mi.rds.dtyp == 0'),
            (57, 'nvme-mi.mic.status == 1 && nvme-mi.response_to == 56 && nvme-mi.mi.subsys.mnr == 2'),
            # N: no DTYP, so no structure to choose; refusing to retain (F66)
            # and refusing to decode (F61) are different refusals.
            (60, ('!nvme-mi.mi.truncated && _ws.short && !nvme-mi.mi.rds.dtyp'
                  ' && nvme-mi.mi.opcode == 0x00')),
            (61, ('nvme-mi.response_to == 60 && nvme-mi.mi.data && !nvme-mi.mi.subsys.mjr'
                  ' && !nvme-mi.mi.subsys.mnr')),
            (66, ('nvme-mi.mi.rds.rdl == 32 && nvme-mi.mi.subsys.mjr == 2'
                  ' && nvme-mi.mi.subsys.mnr == 2')),
        ]))

    def test_bad_mic_request_and_response_links(self, fields_table):
        """F17 is the only request left unanswered by its bad-MIC response."""
        t = section(fields_table(self.FILE, self.FIELDS, two_pass=True), self.SPAN)
        assert list(column(t, 'nvme-mi.response_in')) == [
            1, 3, 5, 7, 9, 11, 13, 15, 19, 21, 23, 25, 27, 30, 32, 34, 36, 38, 40, 42, 44, 46,
            48, 50, 52, 54, 56, 58, 60, 62, 65, 67]


class TestNvmeMiNmimtRange:
    """Every Message Type is named from Figure 20 by the header, Info column and command lists."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 7
    HEADER_TYPES = ((1, 0x2), (2, 0x2), (3, 0x3), (4, 0x4), (5, 0x4), (6, 0x5), (7, 0x6),
                    (8, 0xF), (9, 0x1), (10, 0x1))
    INFO_PREFIXES = (
        (1, 'NVMe-MI NVMe Admin Command Request'), (2, 'NVMe-MI NVMe Admin Command Response'),
        (3, 'NVMe-MI Reserved Request'), (4, 'NVMe-MI PCIe Command Request'),
        (5, 'NVMe-MI PCIe Command Response'), (6, 'NVMe-MI Asynchronous Event'),
        (7, 'NVMe-MI Reserved Request'), (8, 'NVMe-MI Reserved Request'),
        (9, 'NVMe-MI Command Request'), (10, 'NVMe-MI Command Response'))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', 'nvme-mi.type', '_ws.col.info', 'nvme-mi.mi.cmdlist.numcmd',
            'nvme-mi.mi.cmdlist.nmimt', 'nvme-mi.reserved_type', 'nvme-mi.req_superseded',
            'nvme-mi.response_in', 'nvme-mi.response_to'), two_pass=True), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 11))
        assert {n: int(r['nvme-mi.type'], 0) for n, r in t.items()} == dict(self.HEADER_TYPES)
        # The framing layer's own Info text; an AEM has no direction word, and
        # the old private wording "Reserved type" is gone.
        for frame, prefix in self.INFO_PREFIXES:
            assert t[frame]['_ws.col.info'].startswith(prefix), frame
            assert 'Unknown' not in t[frame]['_ws.col.info'], frame
        assert [t[n]['_ws.col.info'] for n in (3, 7, 8)] == ['NVMe-MI Reserved Request'] * 3
        assert not any('Reserved type' in r['_ws.col.info'] for r in t.values())
        assert t[10]['nvme-mi.mi.cmdlist.numcmd'] == '6'
        assert [int(v, 0) for v in t[10]['nvme-mi.mi.cmdlist.nmimt'].split(',')] == [
            0x2, 0x3, 0x4, 0x5, 0x6, 0xF]
        assert list(column(t, 'nvme-mi.reserved_type')) == [3, 7, 8]
        # Reserved types and the AEM own no Command Slot.
        assert column(t, 'nvme-mi.req_superseded') == {}
        assert {n: (r['nvme-mi.response_in'], r['nvme-mi.response_to']) for n, r in t.items()} == {
            1: ('2', ''), 2: ('', '1'), 3: ('', ''), 4: ('5', ''), 5: ('', '4'), 6: ('', ''),
            7: ('', ''), 8: ('', ''), 9: ('10', ''), 10: ('', '9')}


class TestNvmeMiControlCoverage:
    """The Control Primitive value domain."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 13

    def test_cmnics_name(self, dissect_pdml):
        # NVMe-MI 2.2 Figure 43.
        assert 'Command Message to non-Idle Command Slot (CMNICS)' in pdml_section(dissect_pdml(
            self.FILE), self.SPAN).shownames(14, 'nvme-mi.control.mes.cmnics')[0]

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, 'nvme-mi.control.opcode == 0x01 && nvme-mi.control.tag == 0x11 && nvme-mi.control.cpsp == 0x0000'),
            (2, ('nvme-mi.control.opcode == 0x01 && nvme-mi.control.status == 0x00'
                 ' && nvme-mi.control.tag == 0x11 && nvme-mi.control.cpsr == 0x0000')),
            # Resume's reserved words are rendered raw and never read through
            # another primitive's layout.
            *[(n, (f'nvme-mi.control.{word} == 0xffff'
                   ' && !nvme-mi.control.cesf && !nvme-mi.control.rro && !nvme-mi.control.cpas'
                   ' && !nvme-mi.control.rr && !nvme-mi.control.mes.ssta'))
              for n, word in ((3, 'cpsp'), (4, 'cpsr'))],
            (11, 'nvme-mi.control.cesf == 0'),
            (13, 'nvme-mi.control.cesf == 1'),
            # Transmit rides with BMICE so the neighbouring bits are exercised.
            (14, 'nvme-mi.control.mes.bmice == 1 && nvme-mi.control.mes.pflg == 0'),
            (15, 'nvme-mi.control.rro == 0'),
            (17, 'nvme-mi.control.rro == 7'),
            # Only a Success Response has Tag and CPSR (Figures 39/40); 08h
            # takes Figure 30's Reserved bytes.
            (19, 'nvme-mi.control.opcode == 0x02 && nvme-mi.control.tag == 0x11'),
            (20, ('nvme-mi.control.status == 0x08 && nvme-mi.resp_reserved == 0'
                  ' && !nvme-mi.control.tag && !nvme-mi.control.cpsr && !_ws.expert')),
            (33, 'nvme-mi.control.opcode == 0x05 && nvme-mi.control.reserved_opcode'),
            (34, 'nvme-mi.control.opcode == 0xef && nvme-mi.control.reserved_opcode'),
            (35, 'nvme-mi.control.opcode == 0xf0'),
            (37, 'nvme-mi.control.opcode == 0xff'),
            # A vendor opcode has no CPSR layout: raw, nothing decoded.
            *[(n, (f'nvme-mi.control.cpsr == {cpsr} && !nvme-mi.control.cpas'
                   ' && !nvme-mi.control.rr && !nvme-mi.control.mes.ssta'))
              for n, cpsr in ((36, '0xbeef'), (38, '0xc0de'))],
        ]))


class TestNvmeMiSpecRevisions:
    """Values NVMe-MI 2.2, NVMe Base 2.4 and NVM Command Set 1.3 assigned or renamed."""

    FILE = 'nvme-mi-admin-features.pcapng'
    SECTION = 6

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            *[(n, f'nvme-mi.mi.opcode == {op} && !nvme-mi.mi.reserved_opcode')
              for n, op in ((1, 0x0d), (3, 0x0e), (5, 0x0f))],
            (7, 'nvme-mi.mi.opcode == 0x10 && nvme-mi.mi.reserved_opcode'),
            (8, 'nvme-mi.mi.aeo.aeoi == 0x0f'),
            (10, 'nvme-mi.mi.vpd.ff == 0x5c'),
            (19, 'nvme-mi.admin.opcode == 0x2a'),
            *[(n, f'nvme.cqe.status.sct == 1 && nvme.cqe.status.sc == {sc}')
              for n, sc in ((22, 0x42), (24, 0x43), (26, 0x44), (28, 0x45))],
            *[(n, f'nvme.cmd.get_logpage.dword10.id == {lid}')
              for n, lid in ((29, 0x24), (31, 0x27), (33, 0x28))],
            *[(n, f'nvme.cmd.set_features.dword10.fid == {fid}')
              for n, fid in ((35, 0x26), (37, 0x27), (39, 0x28))],
            (36, 'nvme.cqe.status.sct == 0 && nvme.cqe.status.sc == 0x2d'),
            (38, 'nvme.cqe.status.sct == 0 && nvme.cqe.status.sc == 0x2e'),
            (41, 'nvme.features.cdp.perid == 0x03'),
            (43, 'nvme.features.cdp.perid == 0xc5'),
            (46, 'nvme.features.cdp.perid == 0x02'),
            (47, 'nvme.cmd.get_logpage.dword14.csi == 0x30'),
            (50, 'nvme.cmd.get_logpage.errinf.cmdset == 0x30'),
            (52, 'nvme.cmd.identify.ctrl.nvscc == 0x01'),
            (54, ('nvme.cmd.identify.pcc.crt == 0x03'
                  ' && nvme.cmd.identify.pcc.crt.vqrs == 1'
                  ' && nvme.cmd.identify.pcc.crt.virs == 1')),
            (55, 'nvme.cmd.get_features.dword10.fid == 0x7a'),
            (57, 'nvme.cmd.get_features.dword10.fid == 0x78'),
            (59, 'nvme-mi.admin.opcode == 0x15'),
            (62, 'nvme.cqe.status.sct == 0 && nvme.cqe.status.sc == 0x01'),
            (64, 'nvme-mi.mi.nshds.ctemp == 0x80'),
            (66, 'nvme-mi.mi.port.mvpdfreq == 0x04'),
            (68, 'nvme.cmd.get_logpage.cmd_feat_lockdown.cfila.ss == 3'),
        ]))

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for frame, name, text in (
                (1, 'nvme-mi.mi.opcode', 'NVMe-MI PDA Read (0x0d)'),
                (3, 'nvme-mi.mi.opcode', 'NVMe-MI PDA Write (0x0e)'),
                (5, 'nvme-mi.mi.opcode', 'NVMe-MI PDA Write Zeroes (0x0f)'),
                (7, 'nvme-mi.mi.opcode', 'Reserved (0x10)'),
                (8, 'nvme-mi.mi.aeo.aeoi', 'Voltage Threshold Event (0x0f)'),
                (10, 'nvme-mi.mi.vpd.ff', 'PCIe, E2 - (SFF-TA-1042) 9.5 mm (0x5c)'),
                (19, 'nvme-mi.admin.opcode', 'Manage Exported NVM Subsystem Receive'),
                (21, 'nvme-mi.admin.opcode', 'Manage Exported NVM Subsystem Send'),
                (22, 'nvme.cqe.status.sc', 'Controller Active'),
                (24, 'nvme.cqe.status.sc', 'Invalid Exported Association'),
                (26, 'nvme.cqe.status.sc', 'Invalid Exported Configuration State'),
                (28, 'nvme.cqe.status.sc', 'Reserved'),
                (36, 'nvme.cqe.status.sc', 'Failed to Restore Configuration'),
                (38, 'nvme.cqe.status.sc', 'Failed to Apply Configuration'),
                (29, 'nvme.cmd.get_logpage.dword10.id', 'Manufacturer Default Configuration Status'),
                (31, 'nvme.cmd.get_logpage.dword10.id', 'Voltage Measurement'),
                (33, 'nvme.cmd.get_logpage.dword10.id', 'Rate Limiting'),
                (35, 'nvme.cmd.set_features.dword10.fid', 'Voltage Threshold'),
                (37, 'nvme.cmd.set_features.dword10.fid', 'Voltage Measurement'),
                (39, 'nvme.cmd.set_features.dword10.fid', 'Rate Limiting'),
                (41, 'nvme.features.cdp.perid',
                 'Revert to Subsystem Manufacturing Settings Personality (0x03)'),
                (43, 'nvme.features.cdp.perid', 'Vendor Specific (0xc5)'),
                (46, 'nvme.features.cdp.perid', 'Lockdown Persistence Personality (0x02)'),
                (47, 'nvme.cmd.get_logpage.dword14.csi', 'Vendor Specific (0x30)'),
                (50, 'nvme.cmd.get_logpage.errinf.cmdset', 'Vendor Specific (0x30)'),
                (52, 'nvme.cmd.identify.ctrl.nvscc',
                 'I/O Command Set Vendor Specific Command Configuration (ICSVSCC)'),
                (52, 'nvme.cmd.identify.ctrl.nvscc.std',
                 'Same NVM Vendor Specific Command Format (SNVSCF)'),
                (54, 'nvme.cmd.identify.pcc.crt', 'Controller Resource Types (CRT)'),
                (54, 'nvme.cmd.identify.pcc.rsvd', 'Reserved'),
                (55, 'nvme.cmd.get_features.dword10.fid', 'Reserved for Management Features (0x7a)'),
                (57, 'nvme.cmd.get_features.dword10.fid',
                 'Embedded Management Controller Address (0x78)'),
                (59, 'nvme-mi.admin.opcode', 'Namespace Attachment'),
                (62, 'nvme.cqe.status.sc', 'Invalid Command Opcode'),
                (64, 'nvme-mi.mi.nshds.ctemp', 'Temperature data is more than 5 s old'),
                (66, 'nvme-mi.mi.port.mvpdfreq', 'Reserved (0x04)'),
                (68, 'nvme.cmd.get_logpage.cmd_feat_lockdown.cfila.ss',
                 'Management Interface Command Set opcodes (0x3)'),
                (11, 'nvme-mi.mi.nshsp.ccf', 'Clear Change Flags (CCF)'),
                (12, 'nvme-mi.mi.nshds.ccsf', 'Composite Controller Status Flags (CCSF)'),
                (12, 'nvme-mi.mi.hsf.csf', 'Controller Status Change Flag (CSF)'),
                (13, 'nvme-mi.mi.chsp.ccf', 'Clear Change Flags (CCF)'),
                (13, 'nvme-mi.mi.chsp.csc', 'Select on Controller Status Change (CSC)'),
                (14, 'nvme-mi.mi.chds.chscf', 'Controller Health Status Changed Flags (CHSCF)'),
                (14, 'nvme-mi.mi.hsf.tcida',
                 'Telemetry Controller-Initiated Data Available Flag (TCIDAF)'),
                (14, 'nvme-mi.mi.chds.cs.tcida', 'obsolete in MI 2.2, shall be 1'),
                (16, 'nvme-mi.mi.subsys.sre', 'obsolete in MI 2.2, shall be 1'),
                (18, 'nvme-mi.mi.port.ciaps', 'obsolete in MI 2.2, shall be 1')):
            assert text in p.field(frame, name)['showname'], (frame, name)
        pcc_reserved, = p.fields(54, 'nvme.cmd.identify.pcc.rsvd')
        assert (pcc_reserved.get('size'), pcc_reserved.get('value')) == ('27', ''.join(
            f'{value:02x}' for value in range(1, 28)))
        # Frames 1/3/5 carry PDA DFORMAT 0h, Reserved in MI 2.2 Figure 107.
        # Frames 19/39/57/59 send DLEN 0h where the command dwords define
        # a data transfer (MI 2.2 Figure 139).
        assert p.frames_with('_ws.expert') == [1, 3, 5, 7, 19, 22, 24, 26, 28,
                                               36, 38, 39, 47, 57, 59, 62]
        for frame in (1, 3, 5):
            assert p.fields(frame, 'nvme-mi.mi.reserved_value')


class TestNvmeMiSpecRevisionFields:
    """Bits and bytes NVMe Base 2.4, NVM Command Set 1.3 and NVMe-MI 2.2
    added to structures that earlier revisions already defined."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 16
    IC = 'nvme.cmd.identify.ctrl.'
    LD = 'nvme.cmd.get_logpage.cmd_feat_lockdown.enh.'

    def test_decode(self, assert_frames_match):
        i, ld = self.IC, self.LD
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, (f'{i}chsi.chs == 1 && {i}rmdca == 0x05 && {i}rmdca.rdscs == 1'
                f' && {i}rmdca.rdncs == 0 && {i}rmdca.rdccs == 1'
                f' && {i}mnens == 16 && {i}mnecpens == 4 && {i}mensnn == 256'
                f' && {i}ensa.ensts == 1 && {i}ensa.ensms == 1'
                f' && {i}endsfs.enf0 == 1 && {i}endsfs.enf1 == 0'
                f' && {i}vsen1.vsrs == 3 && {i}vsen1.vsrv == 10 && {i}vsen1.volss == 2'
                f' && {i}vsen1.pisl == 1 && {i}vsen1.pisv == 240'
                f' && {i}vsen2.volss == 1 && {i}vsen2.pisv == 66 && {i}vsen3 == 0'
                f' && {i}msvmt == 30 && {i}psds.psd.miiell == 5')),
            (4, ('nvme.cmd.identify.nvm_ctrl.rla.hls == 1 && nvme.cmd.identify.nvm_ctrl.rla.sls == 1'
                ' && nvme.cmd.identify.nvm_ctrl.rla.rsvd == 0 && nvme.cmd.identify.nvm_ctrl.slmc == 3')),
            (5, 'nvme.cmd.sanitize.dword10.preq == 1 && nvme.cmd.sanitize.dword10.rsvd == 0'),
            (7, 'nvme.cmd.sanitize_ns.preq == 1'),
            (10, 'nvme.cmd.get_logpage.sanitize.sstat.prgd == 1'),
            (11, 'nvme.cmd.set_features.dword11.aec.rlccn == 1'),
            (13, 'nvme.cmd.set_features.dword11.pm.iiell == 5'),
            (16, 'nvme.cqe.dword0.get_features.pm.iiell == 20'),
            (18, ('nvme.features.hostid == 30:31:32:33:34:35:36:37'
                 ' && nvme.features.hostid.rsvd == a0:a1:a2:a3:a4:a5:a6:a7')),
            (20, ('nvme.features.hostid == 40:41:42:43:44:45:46:47:48:49:4a:4b:4c:4d:4e:4f'
                 ' && !nvme.features.hostid.rsvd')),
            (21, 'nvme.cmd.lockdown.dword10.csel == 1 && nvme.cmd.lockdown.dword14.css == 5'),
            *[(n, 'nvme.cmd.get_logpage.lsp.elpf == 1') for n in (23, 25, 27)],
            (24, (f'{ld}ver == 1 && {ld}cfia.ss == 0 && {ld}cfia.cs == 1'
                 f' && {ld}cntlid == 0xffff && {ld}sze == 28 && {ld}ncfid == 3 && {ld}cfids == 4')),
            (26, f'{ld}cfia.ss == 2 && {ld}ncfid == 2 && {ld}cfids == 1 && !{ld}desc'),
            (28, f'!{ld}ncfid && !{ld}desc'),
            (30, ('nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.ruhs == 1'
                 ' && nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.rsvd == 0'
                 ' && nvme.cmd.get_logpage.feat_sup_and_eff.fids.fsp.cdqscp == 0')),
            (32, ('nvme-mi.mi.port.pdas == 8 && nvme-mi.mi.port.sdformat == 0x0d'
                 ' && nvme-mi.mi.port.sdformat.byte == 1 && nvme-mi.mi.port.sdformat.512b == 0'
                 ' && nvme-mi.mi.port.sdformat.4kib == 1 && nvme-mi.mi.port.sdformat.rsvd == 1')),
            (34, 'nvme-mi.mi.port.pdas == 0 && nvme-mi.mi.port.sdformat == 0'),
        ]), two_pass=True)

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        i, ld = self.IC, self.LD
        for frame, name, text in (
                (2, i + 'vsen1.vsrs', '100 microseconds (0x03)'),
                (2, i + 'vsen1.volss', '0.01 V (0x2)'),
                (2, i + 'vsen2.volss', '0.001 V (0x1)'),
                (2, i + 'vsen3.volss', 'Reserved (0x0)'),
                (2, i + 'msvmt', '30 minutes'),
                (2, i + 'psds.psd.miiell', '5 (500 us)'),
                (4, 'nvme.cmd.identify.nvm_ctrl.slmc', '3 (4)'),
                (13, 'nvme.cmd.set_features.dword11.pm.iiell', '5 (500 us)'),
                (16, 'nvme.cqe.dword0.get_features.pm.iiell', '20 (2000 us)'),
                (21, 'nvme.cmd.lockdown.dword10.csel', 'Specific Controller (0x1)'),
                (23, 'nvme.cmd.get_logpage.dword11.lsi', 'Controller Identifier (CNTLID)'),
                (24, ld + 'cntlid', '0xffff (NVM subsystem-wide)'),
                (24, ld + 'desc.cfi', '0x06 (Identify)'),
                (26, ld + 'cfia.ss', 'Feature Identifiers (0x2)'),
                (32, 'nvme-mi.mi.port.pdas', '8 (2^8 = 256 bytes)'),
                (34, 'nvme-mi.mi.port.pdas', '0 (No NVMe-MI PDA)')):
            assert text in p.label(frame, name), (frame, name, p.label(frame, name))
        for name, text in (('vsen1.pisv', '240 (12.00 V)'), ('vsen2.pisv', '66 (3.30 V)')):
            assert p.label(2, i + name).endswith(decimal_forms(text)), p.label(2, i + name)
        # Every PSD carries MIIELL; only PSD 0 sets it.
        assert p.values(2, i + 'psds.psd.miiell') == [5] + [0] * 31
        # Descriptor reserved bytes follow CFIDS; the window decodes no list
        # when CFIDS cannot hold a descriptor.
        assert [f.get('showname') for f in p.fields(24, ld + 'desc')] == [
            f'Command and Feature Identifier Descriptor {n}' for n in range(3)]
        assert p.shows(24, ld + 'desc.cfi') == ['0x06', '0x09', '0x24']
        assert p.values(24, ld + 'desc.cfia.acntl') == [1, 0, 1]
        assert [f.get('value') for f in p.fields(24, ld + 'desc.rsvd')] == [
            '0000', 'aabb', '0000']
        assert p.sizes(18, 'nvme.features.hostid') == [8]
        assert p.sizes(20, 'nvme.features.hostid') == [16]
        assert p.experts(26) == [
            "CFIDS 1 is smaller than the 2-byte descriptor (NVMe Base 'Command and Feature Identifier Descriptor')"]
        assert p.shows(28, 'nvme.window_decode_skipped') == [SKIP_RAW]
        assert p.experts(28) == []
        # MI 2.2 Figure 148 prohibits the Host Identifier Set.
        assert p.experts(11) == [
            ('Set Features of this Feature is prohibited on NVMe-MI Management'
            " Endpoints (NVMe-MI 'Management Endpoint - Feature Support')")]
        assert p.frames_with('_ws.expert') == [11, 26]


class TestNvmeMiVoltage:
    """Device Voltage Monitor over NVMe-MI: Base 2.4 FID 26h/27h, LID 27h
    and the NVMe-MI 2.2 Voltage Threshold Event AE (0Fh)."""

    FILE = 'nvme-mi-admin-features.pcapng'
    SECTION = 5
    F = 'nvme.features.'
    VM = 'nvme.cmd.get_logpage.vm.'

    def test_decode(self, assert_frames_match):
        f, vm = self.F, self.VM
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, (f'{f}voltage.vsens == 2 && {f}voltage.evt == 1 && {f}voltage.ovt == 300'
                f' && {f}voltage.uvt == 200 && {f}voltage.rsvd == 0')),
            (3, f'{f}voltage.vsens == 2 && !{f}voltage.ovt && !{f}voltage.evt'),
            (4, (f'{f}voltage.vsens == 2 && {f}voltage.evt == 1 && {f}voltage.ovt == 300'
                f' && {f}voltage.uvt == 200')),
            (5, (f'{f}vmeas.act == 1 && {f}vmeas.rsvd == 0 && {f}vmeas.lvolta.vssel == 1'
                f' && {f}vmeas.lvolta.vmlt == 1 && {f}vmeas.lvolta.rsvd == 0'
                f' && {f}vmeas.svmt == 10 && {f}vmeas.lvolt.luvt == 180'
                f' && {f}vmeas.lvolt.lovt == 330 && {f}vmeas.lvolt.rsvd0 == 0'
                f' && {f}vmeas.lvolt.rsvd1 == 0 && len({f}vmeas.rsvd_data) == 4088')),
            (7, f'{f}vmeas.act == 1'),
            (8, (f'{f}vmeas.act == 1 && {f}vmeas.lvolta.vssel == 1 && {f}vmeas.svmt == 10'
                f' && {f}vmeas.lvolt.lovt == 330 && !{f}vmeas.rsvd_data')),
            (9, f'{f}vmeas.act == 2'),
            (12, (f'{vm}vmgn == 3 && {vm}vma.vme == 1 && {vm}vma.ivolts == 1'
                 f' && {vm}vma.vsm == 1 && {vm}vma.vmc == 1 && {vm}vma.rsvd == 0'
                 f' && {vm}vsi.vssv == 240 && {vm}vsi.vssl == 1 && {vm}vsi.vsss == 1'
                 f' && {vm}vmlsz == 72 && {vm}nvmds == 4 && {vm}nvmde == 2 && {vm}svmtr == 7'
                 f' && {vm}svmts.tstmp == 1000 && {vm}svmts.sync == 1 && {vm}svmts.tstmpo == 1'
                 f' && {vm}cntlid == 1 && {vm}vlvss == 4'
                 f' && {vm}ovol.movv == 12600 && {vm}ovol.ovv == 1 && {vm}ovc == 3'
                 f' && {vm}ovlt == 12500 && {vm}ovts.tstmp == 2000 && {vm}iovpe == 2'
                 f' && {vm}uvol.muvv == 11400 && {vm}uvol.uvv == 1 && {vm}uvc == 5'
                 f' && {vm}uvlt == 11500 && {vm}uvts.tstmp == 3000 && {vm}iuvpe == 255'
                 f' && {vm}vlvs == de:ad:be:ef')),
            (14, f'{vm}nvmds == 1 && {vm}nvmde == 2 && !{vm}vlvs'),
            (15, ('nvme-mi.mi.aeo.aeoi == 0x0f && nvme-mi.mi.aeosi.pwril == 1'
                 ' && nvme-mi.mi.aeosi.pwriv == 240 && nvme-mi.mi.aeosi.vsent == 2'
                 ' && nvme-mi.mi.aeosi.vtht == 0 && nvme-mi.mi.aeosi.volv == 12500')),
            (16, 'nvme-mi.mi.aeo.aeosil == 1 && !nvme-mi.mi.aeosi.volv'),
        ]), two_pass=True)

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        f, vm = self.F, self.VM
        for frame, name, text in (
                (1, f + 'voltage.vsens', 'Voltage Sensor 3 (VSEN3) (0x2)'),
                (5, f + 'vmeas.act', 'Start Voltage Measurements (0x1)'),
                (5, f + 'vmeas.svmt', '10 minutes'),
                (9, f + 'vmeas.act', 'Clear Overvoltage Valid and Undervoltage Valid (0x2)'),
                (12, vm + 'vsi.vsss', '0.001 V (0x1)'),
                (12, vm + 'iovpe', '2%'),
                (12, vm + 'iuvpe', 'Not reported (255)'),
                (15, 'nvme-mi.mi.aeosi.vtht', 'Overvoltage Threshold (0x0)')):
            assert text in p.label(frame, name), (frame, name, p.label(frame, name))
        for frame, name in ((12, vm + 'vsi.vssv'), (15, 'nvme-mi.mi.aeosi.pwriv')):
            assert p.label(frame, name).endswith(decimal_forms('240 (12.00 V)')), (
                frame, name, p.label(frame, name))
        assert p.values(12, vm + 'ivolm.volv') == [12000, 12100]
        assert p.values(12, vm + 'ivolm.ncvm') == [0, 1]
        assert p.values(14, vm + 'ivolm.volv') == [12000, 12100]
        assert p.experts(14) == ["NVMDE 2 exceeds NVMDS 1 (NVMe Base 'Voltage Measurement Log Page')"]
        assert p.experts(16) == [
            ("NVMe-MI 'AE Occurrence Specific Info Data Structure' defines 4"
             ' Specific Info bytes for AE 0xf, not 1')]
        # ACT 2h transfers no data (Base 2.4 5.2.30.1.30); DLEN 0h is correct.
        assert p.experts(9) == []
        assert p.frames_with('_ws.expert') == [14, 16]


class TestNvmeMiRateLimiting:
    """Rate Limiting over the NVMe-MI Admin tunnel: NVM CS 1.3 FID 28h
    (Figures 106-108) and LID 28h (Figures 117-121)."""

    FILE = 'nvme-mi-admin-features.pcapng'
    SECTION = 4
    F = 'nvme.features.ratelim.'
    L = 'nvme.cmd.get_logpage.rl.'

    def test_decode(self, assert_frames_match):
        f, lp = self.F, self.L
        data = (f'{f}rlc.rle == 1 && {f}rlc.rlm == 1 && {f}rlc.rsvd == 0 && {f}bwsf == 1'
                f' && {f}tbwv == 300 && {f}wbwv == 100 && {f}tiops == 500000'
                f' && {f}wiops == 200000 && {f}wriopsr.riopsr == 1 && {f}wrbwr.rbwr == 1'
                f' && {f}wrbwr.wbwr == 2 && {f}vs[0] == 5a && len({f}vs) == 512'
                f' && len({f}rsvd1) == 476')
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, f'{f}tgt == 0 && {f}tid == 1 && {f}rsvd == 0 && {f}wriopsr.wiopsr == 3 && ' + data),
            (3, f'{f}tgt == 0 && {f}tid == 1 && !{f}rlc'),
            (4, f'{f}wriopsr.wiopsr == 3 && ' + data),
            (5, f'{f}tgt == 192 && {f}tid == 7 && {f}wriopsr.wiopsr == 0'),
            (8, (f'{lp}np == 0 && {lp}lpl == 477 && {lp}gc == 9 && {lp}nst == 1'
                f' && {lp}port_off == 5 && {lp}port.portid == 0 && {lp}port.nc == 1'
                f' && {lp}port.abwsf == 3 && {lp}port.arbwv == 10 && {lp}port.awbwv == 8'
                f' && {lp}port.ariops == 2000000 && {lp}port.awiops == 500000'
                f' && {lp}vs[0] == a5 && len({lp}pad) == 2')),
            (10, (f'{lp}np == 1 && {lp}port.portid == 1 && {lp}ctrl.cntlid == 2'
                 f' && {lp}nsma.sc == 0 && !{lp}tgt && !{lp}pad')),
            (12, f'{lp}lpl == 477 && {lp}port_off == 5 && !{lp}port && !{lp}tgt'),
        ]), two_pass=True)

    def test_log_graph(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        lp = self.L
        assert p.values(8, lp + 'ctrl_off') == [263, 345]
        assert p.values(8, lp + 'ctrl.cntlid') == [0, 1]
        assert p.values(8, lp + 'nnsmad') == [2, 0, 1, 0, 2]
        assert p.values(8, lp + 'nsma_off') == [427, 443, 460, 427, 443]
        assert p.values(8, lp + 'nsma.sc') == [2, 2, 3]
        assert p.values(8, lp + 'nsma.si') == [1, 2, 5]
        assert p.values(8, lp + 'rlma.mbsf') == [3, 2, 1, 1, 1, 2]
        assert p.values(8, lp + 'rlma.mrbwv') == [14, 140, 50, 50, 50, 140]
        assert p.values(8, lp + 'rlma.mwiops') == [1000000, 500000, 250000, 250000,
                                                  250000, 500000]
        assert p.values(8, lp + 'tgt') == [0, 192]
        assert [x.get('showname') for x in p.fields(8, lp + 'nsma')] == [
            'Non-Volatile Storage Medium Access Descriptor at byte 1708',
            'Non-Volatile Storage Medium Access Descriptor at byte 1772',
            'Non-Volatile Storage Medium Access Descriptor at byte 1840']
        assert p.sizes(8, lp + 'port') == [1032]
        assert p.sizes(8, lp + 'ctrl') == [328, 328]
        assert p.sizes(8, lp + 'nsma') == [64, 68, 64]
        assert p.values(10, lp + 'port_off') == [2, 6]
        assert p.values(10, lp + 'ctrl_off') == [264, 264]
        assert p.values(10, lp + 'nsma_off') == [345, 345]
        assert len(p.fields(10, lp + 'ctrl')) == 1
        assert len(p.fields(10, lp + 'nsma')) == 1

    def test_experts(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert p.experts(5) == [
            ('A Write to Read IOPS or Bandwidth Ratio portion is 0h; '
            "each shall be non-zero (NVM Command Set 'Rate Limiting - Data Buffer')")]
        assert p.experts(10) == [
            "Offset 2 dwords is outside the Rate Limiting Data field (NVM Command Set 'Rate Limiting Log Page')",
            "NNSMAD shall be 0h for the NVM subsystem scope (NVM Command Set 'Non-Volatile Storage Medium Access Descriptor')",
            ('The 4-entry Supported Target list at byte 1448 runs past the Log Page Length'
            " (NVM Command Set 'Rate Limiting Log Page')")]
        assert p.frames_with('_ws.expert') == [5, 10, 14]

    def test_supported_targets_after_unreferenced_data(self, dissect_pdml):
        """Figure 117: the Rate Limiting Data can end in bytes that no offset
        refers to; PAD fills the list's last dword, so LPL gives the position."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        lp = self.L
        # The first nvme.data is the whole page.
        assert {n: (p.sizes(n, 'nvme.data')[1:], p.values(n, lp + 'tgt'), p.sizes(n, lp + 'pad'))
                for n in (8, 20, 22, 24, 26)} == {
            8: ([], [0, 192], [2]), 20: ([8], [0, 200], [2]),
            22: ([4], [192], [3]), 24: ([], [0], [11]),
            26: ([4], [3, 0, 0, 0, 0], [3])}

    def test_overlapping_lists_are_read_once(self, dissect_pdml):
        """200 Port descriptors a dword apart each list 65536 offsets to the
        end of the 4096 bytes.  Each dword is read as an offset once: the first
        list reads its 564, the 199 others overlap it.  Before, every list
        was read to the end, 90 thousand reads."""
        experts = pdml_section(dissect_pdml(self.FILE), self.SPAN).experts(14)
        outside = [e for e in experts if 'outside the Rate Limiting Data' in e]
        overlap = [e for e in experts if 'overlaps one already read' in e]
        # Each list is also declared 65536 entries, past the page length.
        assert (len(outside), len(overlap), len(experts)) == (564, 199, 963)

    def test_other_csi_stays_raw(self, assert_frames_match):
        """LID 28h uses CSI (NVM CS 1.3 Figure 109) and Figure 117 is the NVM
        Command Set layout.  F16 (CSI 02h) and F18 (CSI 01h) stay raw; F12
        holds F18's bytes under CSI 00h and is decoded."""
        lp = self.L
        note = 'nvme.window_decode_skipped contains "CSI 00h (NVM Command Set) only"'
        assert_frames_match(self.FILE, at(self.SPAN, [
            (12, f'{lp}lpl == 477 && {lp}port_off == 5 && !nvme.window_decode_skipped'),
            (15, 'nvme.cmd.get_logpage.dword14.csi == 2'),
            (16, f'!{lp}np && !{lp}lpl && !{lp}gc && !{lp}nst && {note} && !_ws.expert'),
            (17, 'nvme.cmd.get_logpage.dword14.csi == 1'),
            (18, f'!{lp}np && !{lp}lpl && !{lp}port_off && {note}'),
        ]), two_pass=True)


class TestNvmeMiMfrDefaults:
    """Restore Manufacturing Default Settings (TP4195) and the Lockdown
    Persistence Personality (TP4200): Base 2.4 LID 24h (Figure 304), FID 22h
    PERID 02h CDW11 and CQE Dword 1 (Figures 518-519), and the restore
    operations of Namespace Management and Capacity Management."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 14
    M = 'nvme.cmd.get_logpage.mdcs.'

    def test_decode(self, assert_frames_match):
        m = self.M
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, (f'{m}mdcsv == 0 && {m}mdcs == 0x05 && {m}dscs == 1 && {m}dncs == 0'
                f' && {m}dccs == 1 && {m}rsvd == 0')),
            (4, (f'!{m}mdcsv && {m}mdcs == 0xfe && {m}dscs == 0 && {m}dncs == 1'
                f' && {m}dccs == 1 && {m}rsvd == 0x1f')),
            (5, ('nvme.features.cdp.perid == 2 && nvme.features.cdp.chps == 1'
                ' && nvme.features.cdp.ldpe == 1 && nvme.features.cdp.ldp_rsvd == 0')),
            (8, ('nvme.features.cdp.perid == 2 && nvme.features.cdp.pmdss == 0'
                ' && nvme-mi.admin.cqe_dw1 == 1 && nvme.cqe.dword1.cdp.ldps == 1'
                ' && nvme.cqe.dword1.cdp.rsvd == 0')),
            (10, ('nvme.features.cdp.perid == 1 && nvme-mi.admin.cqe_dw1 == 1'
                 ' && !nvme.cqe.dword1.cdp.ldps')),
            (12, 'nvme-mi.admin.cqe_dw1 == 1 && !nvme.cqe.dword1.cdp.ldps'),
            (14, 'nvme.cqe.status.sc == 0x02 && !nvme.cqe.dword1.cdp.ldps'),
            (15, ('nvme.features.cdp.perid == 3 && !nvme.features.cdp.ldpe'
                 ' && nvme.cmd.dword11 == 1')),
            (17, 'nvme.cmd.ns_mgmt.sel == 2'),
            (19, 'nvme.cmd.cap_mgmt.oper == 5'),
            (20, 'nvme.cqe.status.sct == 0 && nvme.cqe.status.sc == 0x2d'),
            # LDPS for SEL 0h-2h only; 011b and Reserved 4h-7h keep DW1 raw.
            *((n, 'nvme-mi.admin.cqe_dw1 == 1 && nvme.cqe.dword1.cdp.ldps == 1')
              for n in (22, 24)),
            *((n, 'nvme-mi.admin.cqe_dw1 == 1 && !nvme.cqe.dword1.cdp.ldps')
              for n in (26, 28, 30, 32)),
            *((n, 'nvme.cmd.get_features.sel_reserved') for n in (25, 27, 29, 31)),
        ]), two_pass=True)


class TestNvmeMiCsiLidNames:
    """I/O Command Set specific Get Log Page names are chosen by CDW14.CSI
    (Base 2.4 Figure 31, MI 2.2 Figure 144): 82h-84h Computational
    Programs, 85h Subsystem Local Memory, BFh Zoned Namespace. Under any
    other CSI the generic name stays."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 15
    CS = 'nvme.cmd.get_logpage.cs_name'

    def test_decode(self, assert_frames_match):
        cs = self.CS
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, f'{cs} == "Program List" && nvme.cmd.get_logpage.dword14.csi == 4'),
            (3, f'{cs} == "Downloadable Program Types List"'),
            (5, f'{cs} == "Memory Range Set List"'),
            (7, (f'{cs} == "Host Addressable Namespaces"'
                ' && nvme.cmd.get_logpage.dword14.csi == 3')),
            (9, f'{cs} == "Changed Zone List" && nvme.cmd.get_logpage.dword14.csi == 2'),
            (11, f'!{cs} && nvme.cmd.get_logpage.dword10.id == 0x85'),
            (13, f'!{cs} && nvme.cmd.get_logpage.dword14.csi == 3'),
            (15, f'!{cs} && nvme.cmd.get_logpage.dword10.id == 0xbf'),
        ]), two_pass=True)


class TestNvmeMiIdentifyUnderlying:
    """Identify CNS 21h Get Underlying Controller List (a Controller List,
    Base 2.4 section 5.2.14.3.1) and CNS 22h Exported NVM Subsystem Template
    UUID List (Figure 359); CNS 23h stays reserved (Figure 336)."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 13
    I = 'nvme.cmd.identify.'

    def test_decode(self, assert_frames_match):
        i = self.I
        e1 = '10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f'
        e2 = 'a0:a1:a2:a3:a4:a5:a6:a7:a8:a9:aa:ab:ac:ad:ae:af'
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, ('nvme.cmd.identify.dword10.cns == 0x21'
                ' && nvme.cmd.identify.dword10.cntid == 5')),
            (2, (f'{i}ctrl_list.num == 2 && {i}ctrl_list.id == 5 && {i}ctrl_list.id == 7'
                ' && !nvme.identify.cns_reserved')),
            (4, (f'{i}enst.rsvd == 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00'
                f' && {i}enst.uuid == {e1} && {i}enst.uuid == {e2}'
                ' && !nvme.identify.cns_reserved')),
            (6, (f'!{i}enst.rsvd && {i}enst.uuid == {e2} && !({i}enst.uuid == {e1})'
                ' && nvme.window.partial == 18:19:1a:1b:1c:1d:1e:1f')),
            (8, (f'{i}enst.rsvd == ee:ee:ee:ee:ee:ee:ee:ee:ee:ee:ee:ee:ee:ee:ee:ee'
                f' && {i}enst.uuid == {e1}')),
            (10, 'nvme.identify.cns_reserved && !nvme.cmd.identify.enst.uuid'),
        ]), two_pass=True)

    def test_counts_and_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert len(p.shownames(2, self.I + 'ctrl_list.id')) == 2
        assert len(p.shownames(4, self.I + 'enst.uuid')) == 2
        assert len(p.shownames(6, self.I + 'enst.uuid')) == 1
        assert 'Get Underlying Controller List (0x21)' in \
            p.label(1, 'nvme.cmd.identify.dword10.cns')
        assert 'Exported NVM Subsystem Template UUID List (0x22)' in \
            p.label(3, 'nvme.cmd.identify.dword10.cns')


class TestNvmeMiPda:
    """NVMe-MI PDA Read, Write and Write Zeroes (NVMe-MI 2.2 section 5.7,
    Figures 106-111): DFORMAT, unit-scaled DOFST/DLEN and data extents."""

    FILE = 'nvme-mi-admin-features.pcapng'
    SECTION = 7
    P = 'nvme-mi.mi.pda.'

    def test_decode(self, assert_frames_match):
        p = self.P
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, (f'{p}dformat == 3 && {p}dofst == 16 && {p}dlen == 8'
                f' && {p}byte_offset == 16 && {p}byte_length == 8'
                ' && !nvme-mi.mi.reserved && !nvme-mi.mi.reserved_value')),
            (2, (f'{p}data == 01:02:03:04:05:06:07:08'
                ' && nvme-mi.mi.nmresp_reserved == 0'
                ' && !nvme-mi.mi.response_data_length')),
            (3, (f'{p}dformat == 2 && {p}byte_offset == 1024'
                f' && {p}byte_length == 512')),
            (4, f'len({p}data) == 512 && !nvme-mi.mi.response_data_length'),
            (5, f'{p}dformat == 1 && {p}dlen == 0 && {p}byte_length == 0'),
            (6, f'!{p}data && !nvme-mi.mi.response_data_length'),
            (7, f'{p}byte_length == 8'),
            (8, f'nvme-mi.mi.response_data_length && len({p}data) == 6'),
            (9, (f'{p}dformat == 0 && nvme-mi.mi.reserved_value'
                f' && !{p}byte_length')),
            (10, f'len({p}data) == 4 && !nvme-mi.mi.response_data_length'),
            (11, (f'{p}data == de:ad:be:ef'
                 ' && !nvme-mi.mi.request_data_length')),
            (12, '!nvme-mi.mi.response_data_length && !nvme-mi.mi.data'),
            (13, f'{p}data == de:ad:be && nvme-mi.mi.request_data_length'),
            (14, 'nvme-mi.mi.status == 0x06'),
            (15, (f'{p}dformat == 3 && !{p}dofst && !{p}dlen'
                 ' && nvme-mi.mi.nmd0_reserved == 0x1234'
                 ' && nvme-mi.mi.nmd1_reserved == 0x5678')),
            (16, 'nvme-mi.mi.status == 0 && !nvme-mi.mi.response_data_length'),
            (17, f'{p}dofst == 0xffffff00 && {p}byte_offset == 0xffffff00'),
            (18, 'nvme-mi.mi.status == 0x04 && nvme-mi.pel.byte == 8'),
            (19, 'nvme-mi.mi.truncated && !nvme-mi.mi.pda.dformat'),
            # Conservative DLEN ceilings: 4096 for 1h and Write 3h, 512 for
            # 2h, none for Read 3h (Figures 109/111).
            (20, f'{p}dlen_max && {p}byte_length == 16781312'),
            (22, f'!{p}dlen_max'),
            (24, f'{p}dlen_max'),
            (26, f'!{p}dlen_max && {p}byte_length == 4097'),
            (28, f'{p}dlen_max && !nvme-mi.mi.request_data_length'),
            (30, '!_ws.expert'),
            (32, f'{p}dlen_max && nvme-mi.mi.request_data_length'),
            (34, f'!{p}dlen_max && nvme-mi.mi.request_data_length'),
            (36, f'{p}dlen_max && nvme-mi.mi.request_data_length'),
            (38, f'{p}dlen_max && nvme-mi.mi.request_data_length'),
            (40, f'{p}dlen_max && {p}byte_length == 262656'),
            (42, f'!{p}dlen_max && {p}byte_length == 262144'),
            (44, f'{p}dlen_max && nvme-mi.mi.request_data_length'),
            (46, f'!{p}dlen_max && nvme-mi.mi.request_data_length'),
        ]), two_pass=True)

    def test_experts(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.frames_with(self.P + 'dlen_max') == [
            20, 24, 28, 32, 36, 38, 40, 44]
        assert p.frames_with('nvme-mi.mi.request_data_length') == [
            13, 32, 34, 36, 38, 44, 46]
        for frame, dlen in ((32, 4097), (36, 4097), (38, 4096), (44, 513)):
            messages = p.experts(frame)
            assert len(messages) == 2, frame
            assert sum(m.startswith(f'DLEN {dlen} (') for m in messages) == 1, frame
            assert sum(m.startswith('Request Data length is') for m in messages) == 1, frame
        assert p.experts(20) == [
            ('DLEN 4097 (DFORMAT 4KiB) exceeds the conservative maximum 4096'
            " (NVMe-MI 'NVMe-MI PDA Read NVMe Management Dword 1')")]
        assert p.experts(28) == [
            ('DLEN 4097 (DFORMAT Byte Level) exceeds the conservative maximum'
            " 4096 (NVMe-MI 'NVMe-MI PDA Write NVMe Management Dword 1')")]
        assert p.experts(40) == [
            ('DLEN 513 (DFORMAT 512B) exceeds the conservative maximum 512'
            " (NVMe-MI 'NVMe-MI PDA Read NVMe Management Dword 1')")]
        assert p.experts(42) == []
        assert any(m.startswith('DLEN 513 (DFORMAT 512B) exceeds the'
                                ' conservative maximum 512 (NVMe-MI'
                                " 'NVMe-MI PDA Write NVMe Management Dword 1')") for m in p.experts(44))


class TestNvmeMiRorTagOwner:
    """NVMe-MI 2.2 Figure 20 (TP6042): ROR set on a message that arrives as
    a request is dropped by the Responder; ROR must agree with the MCTP Tag
    Owner bit, and a message where it does not takes no part in pairing."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 16

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_decode(self, assert_frames_match, two_pass):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, '!nvme-mi.ror_tag_owner'
                + (' && nvme-mi.response_in == 3' if two_pass else '')),
            (2, ('nvme-mi.ror == 1 && mctp.tag.to == 1 && nvme-mi.ror_tag_owner'
                ' && !nvme-mi.response_to && nvme-mi.mi.orphan_response')),
            (3, ('!nvme-mi.ror_tag_owner && nvme-mi.response_to == 1'
                ' && nvme-mi.mi.opcode == 0x01')),
            (4, ('nvme-mi.ror == 0 && mctp.tag.to == 0 && nvme-mi.ror_tag_owner'
                ' && !nvme-mi.response_in')),
            (5, '!nvme-mi.ror_tag_owner && !_ws.expert'),
        ]), two_pass=two_pass)


CP_FLAG = '{} set to 1 is prohibited in a Control Primitive'
CP_INVALID = ('; the Management Endpoint returns an Invalid Parameter Error'
              ' Response with PEL indicating {}')
CP_FIG20 = " (NVMe-MI 'NVMe-MI Message Fields')"


class TestNvmeMiFrameRules:
    """Header and MI command field rules (NVMe-MI 2.2 Figures 20, 29 and
    61-64; IPMI FRU 1.0r1.3 Table 16-2): each violation is flagged and its
    conformant control stays silent."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 14
    DATA = ('Request Data on a command that defines none; a Responder returns'
            " Invalid Command Size (NVMe-MI 'Response Message Status Values', 05h)")
    EXPERTS: ClassVar = {
        1: [('MEB set to 1 is prohibited outside a Command Message'
            " (NVMe-MI 'NVMe-MI Message Fields')")],
        5: [DATA],
        7: [DATA],
        19: ["AEOLHL shall be set to 7h (NVMe-MI 'AE Occurrence List Data Structure')",
             "AELHLEN shall be set to 9h (NVMe-MI 'AE Occurrence Data Structure')"],
        20: [('The most-significant byte of AEOPID shall be cleared to 0h when'
             " AEOPT is 1 (NVMe-MI 'AE Occurrence Scope ID Info Field Format')")],
        21: ["AE Occurrence ID 0x20 is Reserved (NVMe-MI 'Asynchronous Events')"],
        22: ["AE Occurrence Scope 0x7 is Reserved (NVMe-MI 'AE Occurrence Data Structure')"],
        24: [CP_FLAG.format('CIAP') + CP_INVALID.format('CIAP') + CP_FIG20],
        25: [CP_FLAG.format('MEB') + CP_INVALID.format('MEB') + CP_FIG20],
        26: [CP_FLAG.format('CIAP') + CP_INVALID.format('CIAP') + CP_FIG20,
             CP_FLAG.format('MEB') + CP_INVALID.format('MEB') + CP_FIG20],
        28: [CP_FLAG.format('MEB') + CP_FIG20],
        **{n: [('Response Data has 4 bytes; ' + name + ' declares 0 bytes;'
                ' the fixed data structure requires exactly 0 bytes')]
           for n, name in ((30, 'SMBus/I2C Frequency'), (32, 'MCTP Transmission Unit Size'),
                           (34, 'SMBus/I2C Frequency'), (36, 'Health Status Change'),
                           (38, 'MCTP Transmission Unit Size'))},
        42: [('Response Data shall be minimally sized, but goes on for 1 byte after'
              " the AE Supported List (NVMe-MI 'Asynchronous Event')")],
        43: [('The AE Occurrence List shall be minimally sized, but 2 bytes come after it'
              " (NVMe-MI 'AE Occurrence List Data Structure', section 4.4.4)")],
        44: [('An overflowed AE Occurrence List shall have no body, but has 10 bytes after'
              " its header (NVMe-MI 'AE Occurrence List Data Structure', section 4.4.4)")],
        47: [('The AE Occurrence List shall be minimally sized, but 1 byte comes after it'
              " (NVMe-MI 'AE Occurrence List Data Structure', section 4.4.4)")],
    }

    def test_experts(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert len(p.packets) == 47
        for frame in p.packets:
            assert p.experts(frame) == self.EXPERTS.get(frame, []), frame
        assert p.frames_with('nvme-mi.aem_header') == [1]
        assert p.frames_with('nvme-mi.mi.unexpected_request_data') == [5, 7]
        assert p.frames_with('nvme-mi.mi.aeo_field_invalid') == [19, 20, 43, 44, 47]
        assert p.frames_with('nvme-mi.mi.aes.field_invalid') == [42]
        assert p.frames_with('nvme-mi.mi.reserved_value') == [21, 22]
        assert p.frames_with('nvme-mi.cp_csi') == []
        assert p.values(4, 'nvme-mi.csi') == [1]
        assert p.frames_with('nvme-mi.response_csi_mismatch') == []

    def test_control_primitive_flags(self, dissect_pdml):
        """Figure 20: one Warning per set CIAP or MEB bit, on that bit."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        flags = 'nvme-mi.control_header_flags'
        assert p.frames_with(flags) == [24, 25, 26, 28]
        assert p.values(28, 'nvme-mi.response_to') == [frame_in(self.SPAN, 27)]
        for frame, bits in ((24, ('ciap',)), (25, ('meb',)),
                            (26, ('ciap', 'meb')), (28, ('meb',))):
            for bit in ('ciap', 'meb'):
                item = p.fields(frame, f'nvme-mi.{bit}')[0]
                experts = item.findall(f".//field[@name='{flags}']/..")
                assert len(experts) == (bit in bits), (frame, bit)
                for expert in experts:
                    assert int(expert.find("./field[@name='_ws.expert.severity']")
                               .get('show')) == 0x600000  # Warning
        assert not any('Invalid Parameter' in m for m in p.experts(28))

    def test_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.label(1, 'nvme-mi.ror') == 'Request (not applicable to AEMs)'
        assert p.label(2, 'nvme-mi.ror') == 'Request (not applicable to AEMs)'
        assert p.label(3, 'nvme-mi.ror') == 'Request'
        assert p.values(3, 'nvme-mi.csi') == [1]
        assert p.values(13, 'nvme-mi.mi.chsp.maxrent') == [0]
        assert p.label(13, 'nvme-mi.mi.chsp.maxrent') == '0 (1 entry)'
        assert [n.split(': ', 1)[1] for n in p.shownames(16, 'nvme-mi.mi.vpd.rti')] == [
            'DC Output (0x01)', 'Reserved (NVMe) (0x0e)', 'Reserved (0x20)', 'OEM (0xc0)']
        assert p.shownames(18, 'nvme-mi.pel.bit')[0].endswith('Bit Location (BITLOC): 3')
        assert p.shownames(18, 'nvme-mi.pel.byte') == ['Byte Location (BYTLOC): 4']
        assert p.shows(19, 'nvme-mi.mi.aeo.hdr_unknown') == ['aa', 'bb']


class TestNvmeMiCsiCandidate:
    """A response CSI that names an empty slot while the other slot holds an
    unanswered same-type request is a possible mismatch (NVMe-MI 2.2
    Figure 20): noted from a first-pass snapshot, never paired."""

    FILE = 'nvme-mi-csi-candidate.pcapng'
    CAND = 'nvme-mi.response_csi_candidate'
    UNLINKED = (' && !nvme-mi.response_to && !nvme-mi.response_time'
                ' && !nvme-mi.response_csi_mismatch')

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_lifecycle(self, assert_frames_match, two_pass):
        c = self.CAND
        cases = [
            (2, f'{c} && nvme-mi.mi.orphan_response && !nvme-mi.mi.opcode' + self.UNLINKED),
            (3, (f'nvme-mi.response_to == 1 && !{c} && !nvme-mi.response_csi_mismatch'
                ' && !nvme-mi.mi.orphan_response')),
            (4, '!nvme-mi.req_superseded'),
            (5, f'nvme-mi.response_to == 4 && !{c}'),
            (7, f'{c} && nvme-mi.admin.orphan_response' + self.UNLINKED),
            (8, f'nvme-mi.response_to == 6 && !{c} && !nvme-mi.admin.orphan_response'),
            (10, f'{c}' + self.UNLINKED),
            (11, f'nvme-mi.response_to == 9 && !{c}'),
            (13, f'!{c} && nvme-mi.admin.orphan_response'),
            (14, f'!{c} && nvme-mi.mi.orphan_response'),
            (16, f'!{c} && nvme-mi.mi.orphan_response'),
            (19, f'!{c} && nvme-mi.mi.orphan_response'),
            (21, f'!{c} && nvme-mi.mic_bad && nvme-mi.mi.orphan_response'),
            (22, f'nvme-mi.response_to == 20 && !{c}'),
        ]
        if two_pass:
            cases.append((1, 'nvme-mi.response_in == 3'))
        else:
            cases.append((1, '!nvme-mi.response_in'))
        assert_frames_match(self.FILE, cases, two_pass=two_pass)


class TestNvmeMiDecodeCorrectness:
    """PCC CRT bit order (Base 2.4 Fig 360), SMART / Health INFW (Fig 213)
    and Telemetry TCDA wording (Figs 221/223)."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 16
    S = 'nvme.cmd.get_logpage.smart.'

    def test_decode(self, assert_frames_match):
        s = self.S
        assert_frames_match(self.FILE, at(self.SPAN, [
            (2, ('nvme.cmd.identify.pcc.crt == 0x01'
                ' && nvme.cmd.identify.pcc.crt.vqrs == 1'
                ' && nvme.cmd.identify.pcc.crt.virs == 0')),
            (4, ('nvme.cmd.identify.pcc.crt == 0x02'
                ' && nvme.cmd.identify.pcc.crt.vqrs == 0'
                ' && nvme.cmd.identify.pcc.crt.virs == 1')),
            (6, (f'{s}infw == 0x01 && {s}infw.vlthw == 1 && {s}infw.rsvd == 0'
                f' && {s}rsvd0[0] == 0x5a')),
            (8, f'{s}infw == 0xff && {s}infw.vlthw == 1 && {s}infw.rsvd == 0x7f'),
            (10, f'{s}infw == 0x00 && {s}infw.vlthw == 0'),
            (12, 'nvme.cmd.get_logpage.telemetry.da == 1'),
            (14, 'nvme.cmd.get_logpage.telemetry.da == 0'),
        ]), two_pass=True)

    def test_identify_management_interface_window(self, fields_table):
        """Figure 338 bytes 255:253, in a window that starts at byte 252."""
        c = 'nvme.cmd.identify.ctrl.'
        t = section(fields_table(self.FILE, (c + 'mi', c + 'mi.nvmsr', c + 'mi.vwci', c + 'mi.mec',
                                     'nvme.window.partial', c + 'mi.vwci.vwcr_invalid'),
                         two_pass=True), self.SPAN)
        assert {n: tuple(t[n].values()) for n in (16, 18)} == {
            16: ('00038503', '0x03', '0x85', '0x03', '00', ''),
            18: ('00030503', '0x03', '0x05', '0x03', '00', '1')}

    def test_status_codes_of_other_commands(self, dissect_pdml):
        """A Reserved code belongs to no command, so there is none to name."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        sc = 'nvme.cqe.status.sc'
        assert {n: p.label(n, sc) for n in (40, 42, 46, 48)} == {
            40: '0x04 (Reserved)', 42: '0x17 (Reserved)',
            46: '0x9d (Reserved)', 48: '0xb5 (Reserved)'}
        assert [n for n in range(40, 53, 2) if p.fields(n, sc + '.undefined_for_cmd')] == [44, 50, 52]
        assert "(Zoned Namespace Command Set Specification)" in p.experts(50)[1]
        assert p.experts(52)[1].endswith(
            "(NVMe Base 'Status Code - Command Specific Status Values, I/O Command Set Specific')")

    def test_raw_feature_dwords(self, fields_table):
        """The raw dword shows the Reserved bits that no field covers."""
        t = section(fields_table(self.FILE, ('nvme.cmd.dword11', 'nvme.cmd.dword12',
                                             'nvme.cqe.dword0'),
                         two_pass=True), self.SPAN)
        ones = '0xffffffff'
        assert {n: tuple(t[n].values()) for n in (65, 67, 68, 69, 71, 72)} == {
            65: (ones, ones, ''), 67: (ones, ones, ''), 68: ('', '', ones),
            69: ('', ones, ''), 71: (ones, '', ''), 72: ('', '', ones)}


class TestNvmeMiAdminTransfer:
    """Admin DLEN against the data the command dwords define (MI 2.2
    Figure 139, Base 2.4 Figure 92), Response Data on opcodes that return
    none, the CID (Figure 141) and Error Response surplus (Figures 30-34)."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 17
    DLEN = 'nvme-mi.admin.invalid_dlen'

    @staticmethod
    def exact(dlen, required, what):
        return (f'Data Length {dlen} does not equal the {required} bytes of'
                f' NVMe Request Data the {what} requires')

    @staticmethod
    def some(what):
        return f'Data Length is zero; the {what} defines a data transfer'

    def test_request_dlen_rules(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        expected = {
            1: self.exact(8, 16, 'Firmware Image Download NUMD'),
            5: self.exact(8, 4096, 'Namespace Attachment Controller List'),
            9: self.exact(0, 4096, 'Namespace Management Create data structure'),
            11: ('Data Length 4 is nonzero; the Namespace Management Delete or'
                 ' Restore transfers no data'),
            15: self.some('Manage Exported NVM Subsystem Receive SEL'),
            19: self.some('Manage Exported NVM Subsystem Send SEL'),
            23: self.some('Manage Exported NVM Subsystem Send SEL'),
            25: self.some('Manage Exported Namespace SEL'),
            27: self.some('Manage Exported Port SEL'),
            29: self.exact(8, 16, 'Security Send Transfer Length'),
            33: self.some('Security Receive Allocation Length'),
            37: self.some('Get LBA Status MNDW'),
            39: self.exact(0, 8, 'Set Features FID'),
            41: self.some('Get Features FID and SEL'),
            47: self.some('Get Features FID and SEL'),
        }
        # F56 is the Excess Data response, below; F73+ test Features.
        assert [f for f in p.frames_with(self.DLEN) if f < 73] == \
            sorted(set(expected) | {56})
        for frame, message in expected.items():
            assert p.experts(frame) == [message], frame
            # On the visible Data Length item.
            dlen = p.fields(frame, 'nvme-mi.admin.dlen')[0]
            assert dlen.get('hide') is None
            assert dlen.find(f".//field[@name='{self.DLEN}']") is not None
        # Undecidable or no-data dwords: reserved SELs, ESUBIDV set, TL/AL
        # 0h, Get Features SEL 011b.
        for frame in (3, 7, 13, 17, 21, 31, 35, 43):
            assert p.experts(frame) == [], frame
        # Set Features HMB transfers no data; MI prohibits the Set (Figure 148).
        assert p.experts(45) == [
            ('Set Features of this Feature is prohibited on NVMe-MI Management'
            " Endpoints (NVMe-MI 'Management Endpoint - Feature Support')")]
        assert p.experts(53) == [
            ("Reserved or unlisted Admin opcode (NVMe Base 'Opcodes for Admin Commands';"
            " NVMe-MI 'List of NVMe Admin Commands Supported using the Out-of-Band"
            " Mechanism')")]
        for frame in range(2, 49, 2):
            assert p.experts(frame) == [], frame

    def test_features_transfer(self, dissect_pdml):
        # Features DLEN/DOFST against the FID, SEL and dwords (MI 2.2
        # Figure 139, Base 2.4 Figure 466, NVM CS 1.3 Figure 92).
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        get, setf = 'Get Features FID and SEL', 'Set Features FID'
        none = 'Data Length 4 is nonzero; the {} transfers no data'
        outside = 'Data Offset {} is outside the {}-byte ' + get + ' completion data'
        exceeds = ('Data Offset {} plus Data Length {} exceeds the {}-byte '
                   + get + ' completion data')
        flagged = {
            73: self.exact(4, 8, setf),
            75: outside.format(8, 8),
            79: ('Data Offset 4 is nonzero for an Admin command that does not'
                 ' transfer Response Data'),
            85: none.format(get),
            87: ('Data Offset 4 is nonzero; the Get Features FID and SEL returns'
                 ' no Response Data'),
            99: outside.format(16, 16),
            107: none.format(setf),
            113: none.format(setf),
            115: self.exact(8, 4096, setf),
            121: outside.format(4096, 4096),
            123: self.exact(512, 1024, setf),
            129: exceeds.format(1020, 8, 1024),
            135: self.exact(0, 4096, setf),
            137: exceeds.format(4092, 8, 4096),
            139: none.format(setf),
            143: none.format(get),
            83: ('Data Length 8 is nonzero; the Get Features FID and SEL'
                 ' transfers no data'),
        }
        for frame, message in flagged.items():
            assert p.experts(frame) == [message], frame
        # Select 011b returns capabilities in CQE DW0 and no Response Data
        # (Base 2.4 Figure 201), whatever the FID.
        sel3_dofst = ('Data Offset 4 is nonzero; the Get Features FID and SEL'
                      ' returns no Response Data')
        for frame, dlen in ((157, 8), (159, 16)):
            assert p.experts(frame) == [
                sel3_dofst,
                (f'Data Length {dlen} is nonzero; the Get Features FID and SEL'
                ' transfers no data')], frame
        new_dlen = {73, 83, 85, 107, 113, 115, 123, 129, 135, 137, 139, 143,
                    157, 159, 163, 169, 177, 185, 191, 197, 203, 210}
        assert [f for f in p.frames_with(self.DLEN) if f >= 73] == sorted(new_dlen)
        assert [f for f in p.frames_with('nvme-mi.admin.invalid_dofst')
                if f >= 73] == [75, 79, 87, 99, 121, 157, 159, 165, 167, 179,
                                187, 193, 199, 209]
        # Valid windows, unknown selections and CHPS 0 stay silent.
        for frame in (77, 78, 81, 82, 89, 90, 91, 93, 95, 97, 98, 101, 102,
                      103, 105, 109, 111, 117, 119, 125, 127, 131, 133):
            assert p.experts(frame) == [], frame
        assert p.sizes(78, 'nvme-mi.admin.data') == [4]
        assert p.frames_with('nvme.features.field_invalid') == []
        # Stray Select 011b Response Data stays raw MI data.
        for frame, size in ((84, 8), (158, 8), (160, 16)):
            assert p.experts(frame) == [
                (f'NVMe Response Data is {size} bytes for Get Features with'
                ' Select 011b, which returns capabilities in CQE DW0 and no'
                ' Response Data')], frame
            data = p.fields(frame, 'nvme-mi.admin.data')[0]
            assert data.get('hide') is None and int(data.get('size')) == size
            assert p.fields(frame, 'nvme.data') == []
            assert p.fields(frame, 'nvme.get_features.tst') == []
            assert p.fields(frame, 'nvme.features.hostid') == []
        # Capabilities in DW0 with no window are silent.
        assert p.experts(161) == [] and p.experts(162) == []
        assert p.values(162, 'nvme.cqe.dword0.get_features.caps.svbl') == [1]
        assert p.experts(141) == [
            ("Get Features Select value is reserved (NVMe Base 'Get Features - Command Dword 10');"
            ' completion Dword 0 and data are shown raw')]
        assert p.experts(142) == []
        assert [f for f in p.frames_with('nvme-mi.admin.short_response')
                if f >= 73] == []

    def test_vendor_data_transfer_direction(self, dissect_pdml):
        # Vendor specific commands follow opcode bits 1:0 (Base 2.4 Figure
        # 92); their sizes and options stay unknown.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        no_resp = ('Data Offset 4 is nonzero for an Admin command that does'
                   ' not transfer Response Data')
        assert p.experts(163) == [
            ('Data Length 4 is nonzero for an Admin command defined to'
            ' transfer no data')]
        dlen = p.fields(163, 'nvme-mi.admin.dlen')[0]
        assert dlen.get('hide') is None
        assert dlen.find(f".//field[@name='{self.DLEN}']") is not None
        for frame in (165, 167):
            assert p.experts(frame) == [no_resp], frame
            doff = p.fields(frame, 'nvme-mi.admin.doff')[0]
            assert doff.find(
                ".//field[@name='nvme-mi.admin.invalid_dofst']") is not None
        assert p.fields(167, 'nvme-mi.admin.unexpected_request_data') == []
        # DTD 01b without Request Data keeps the carried-length check.
        assert p.experts(169) == [
            'Data Length 4 must equal the 0-byte NVMe Request Data field']
        # Response-bearing directions keep DOFST and raw Response Data.
        for frame in (164, 166, 168, 170, 171, 172, 173, 174, 175):
            assert p.experts(frame) == [], frame
        for frame in (172, 174):
            data = p.fields(frame, 'nvme-mi.admin.data')[0]
            assert data.get('hide') is None and int(data.get('size')) == 4
        assert p.experts(176) == [
            ('NVMe Response Data is 4 bytes for an opcode whose data transfer'
            ' bits 1:0 (00b) return no data')]

    def test_maximum_completion_data(self, dissect_pdml):
        # MNDW (NVM CS 1.3 Figure 137) and the SECP 00h-03h AL (SIIS 1.20
        # Table 24) bound the window from above (MI 2.2 Figure 139).
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        lba = 'maximum Get LBA Status completion data'
        al = 'Security Receive Allocation Length'
        assert p.experts(177) == [
            f'Data Offset 8 plus Data Length 8 exceeds the 12-byte {lba}']
        assert p.experts(179) == [f'Data Offset 12 is outside the 12-byte {lba}']
        for first in (185, 191, 197):
            assert p.experts(first) == [
                f'Data Offset 8 plus Data Length 8 exceeds the 12-byte {al}'], first
            assert p.experts(first + 2) == [
                f'Data Offset 12 is outside the 12-byte {al}'], first
        for frame in (203, 210):
            assert p.experts(frame) == [
                f'Data Offset 8 plus Data Length 8 exceeds the 12-byte {al}'], frame
        assert p.experts(209) == [f'Data Offset 12 is outside the 12-byte {al}']
        # An end equal to the maximum, a 64-bit end, SECP EEh, AL 0 and a
        # partial read are silent.
        for frame in (181, 182, 183, 184, 189, 190, 195, 196, 201, 202, 205,
                      207, 212, 213):
            assert p.experts(frame) == [], frame
        # The response keeps its single Security window warning.
        window = 'Security data window [8, 16) exceeds AL 12; payload left raw'
        for frame in (186, 192, 198, 204, 206):
            assert p.experts(frame) == [window], frame
        assert p.experts(211) == ['Command completed with an error status', window]

    def test_prohibited_selectors(self, dissect_pdml):
        # MI 2.2 Figures 144 and 148, flagged on the opcode.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert p.experts(145) == [
            ('Log page is prohibited on NVMe-MI Management Endpoints'
            " (NVMe-MI 'Management Endpoint - Log Page Support')")]
        opc = p.fields(145, 'nvme-mi.admin.opcode')[0]
        assert opc.find(".//field[@name='nvme-mi.admin.prohibited_lid']") is not None
        # 19h is prohibited only on Enclosures; Get of an MI-prohibited Set
        # FID is allowed.
        for frame in range(146, 151):
            assert p.experts(frame) == [], frame

    def test_window_inside_a_field_stays_raw(self, dissect_pdml):
        # A window inside DUR (MI 2.2 Figures 142/143) decodes no field, so
        # the raw Response Data stays visible.
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        raw = p.fields(154, 'nvme-mi.admin.data')[0]
        assert raw.get('hide') is None and int(raw.get('size')) == 8
        assert p.fields(154, 'nvme.cmd.get_logpage.smart.dur') == []
        assert p.fields(156, 'nvme-mi.admin.data')[0].get('hide') == 'yes'
        assert p.fields(156, 'nvme.cmd.get_logpage.smart.dur') != []
        for frame in (153, 154, 155, 156):
            assert p.experts(frame) == [], frame

    def test_response_data_and_cid(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        unexpected = 'nvme-mi.admin.unexpected_response_data'
        assert p.frames_with(unexpected) == [50, 52, 84, 158, 160, 176]
        for frame, size, bits in ((50, 8, '00b'), (52, 4, '00b'),
                                  (176, 4, '00b')):
            assert p.experts(frame) == [
                (f'NVMe Response Data is {size} bytes for an opcode whose data'
                f' transfer bits 1:0 ({bits}) return no data')]
            data = p.fields(frame, 'nvme-mi.admin.data')[0]
            assert data.get('hide') is None and int(data.get('size')) == size
            assert data.find(f".//field[@name='{unexpected}']") is not None
        # A Reserved opcode's transfer direction is unknown.
        assert p.shows(54, 'nvme-mi.admin.data') == ['00:00:00:00']
        assert p.experts(54) == []
        # Excess and short Response Data flag a visible item.
        excess = p.fields(56, 'nvme-mi.admin.data_excess')[0]
        assert excess.get('hide') is None
        assert (int(excess.get('pos')), int(excess.get('size'))) == (44, 4)
        assert excess.find(f".//field[@name='{self.DLEN}']") is not None
        assert p.experts(56) == [
            ("NVMe Response Data is 8 bytes, more than the 4 bytes the request's"
            ' Data Length selected')]
        assert p.fields(58, 'nvme-mi.admin.data')[0].get('hide') == 'yes'
        short = [f for f in p[58].iter('field') if f.get('show') == 'Data'
                 and f.find(".//field[@name='nvme-mi.admin.short_response']")
                 is not None]
        assert len(short) == 1 and short[0].get('hide') is None
        # The CID is cleared to 0h over NVMe-MI.
        assert p.values(60, 'nvme-mi.admin.cqe_dw3.cid') == [5]
        assert p.experts(60) == [
            ('Command Identifier is not 0h; it shall be cleared to 0h'
            " (NVMe-MI 'NVMe Admin Command Response Description')")]
        cid = p.fields(60, 'nvme-mi.admin.cqe_dw3.cid')[0]
        assert cid.find(".//field[@name='nvme-mi.admin.cid_nonzero']") is not None
        assert p.values(72, 'nvme-mi.admin.cqe_dw3.cid') == [0]
        assert p.experts(72) == []
        assert p.frames_with('nvme-mi.admin.cid_nonzero') == [60]

    def test_error_response_surplus(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        surplus = p.fields(62, 'nvme-mi.admin.surplus')[0]
        assert (int(surplus.get('pos')), int(surplus.get('size'))) == (28, 12)
        assert p.experts(62) == ['12 bytes follow the 4-byte Invalid Parameter Response']
        assert surplus.find(".//field[@name='nvme-mi.admin.error_surplus']") is not None
        expert, = p.fields(62, '_ws.expert')
        assert (int(pdml_field(expert, '_ws.expert.group').get('show')),
                int(pdml_field(expert, '_ws.expert.severity').get('show'))) == (
            0x09000000, 0x00600000)   # Protocol, Warning
        assert p[62].find(".//proto[@name='_ws.malformed']") is None
        # Vendor Specific and Reserved Status fix no layout: raw, no surplus
        # expert; only the Reserved Status is flagged (Figure 29).
        assert p.experts(64) == []
        assert p.experts(66) == [
            "Response Message Status is a Reserved value (NVMe-MI 'Response Message Status Values')"]
        for frame in (64, 66):
            assert p.fields(frame, 'nvme-mi.admin.surplus') == []
            assert p.sizes(frame, 'nvme-mi.admin.data') == [12]
        assert p.frames_with('nvme-mi.admin.error_surplus') == [62]


class TestNvmeMiMiStructures:
    """Read NVMe-MI Data Structure response bodies whose shape is under test."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 1
    CTRLINFO = ('nvme-mi.mi.ctrlinfo.portid', 'nvme-mi.mi.ctrlinfo.prii',
                'nvme-mi.mi.ctrlinfo.riv', 'nvme-mi.mi.ctrlinfo.pri',
                'nvme-mi.mi.ctrlinfo.pcivid', 'nvme-mi.mi.ctrlinfo.pcidid',
                'nvme-mi.mi.ctrlinfo.pcisvid', 'nvme-mi.mi.ctrlinfo.pcisdid',
                'nvme-mi.mi.ctrlinfo.pciesn', 'nvme-mi.mi.ctrlinfo.pri.bus',
                'nvme-mi.mi.ctrlinfo.pri.dev', 'nvme-mi.mi.ctrlinfo.pri.fn',
                'nvme-mi.mi.ctrlinfo.pri.arifn', 'nvme-mi.mi.list_surplus', '_ws.expert')

    def test_decode(self, assert_frames_match):
        surplus = 'nvme-mi.mi.list_surplus == de:ad:be:ef:55:aa'
        assert_frames_match(self.FILE, at(self.SPAN, [
            # The declared element still decodes ahead of the surplus.
            (4, ('nvme-mi.mi.ctrllist.numids == 1 && nvme-mi.mi.ctrllist.ctrlid == 0x0001'
                 ' && ' + surplus)),
            (10, ('nvme-mi.mi.cmdlist.numcmd == 1 && nvme-mi.mi.cmdlist.opc == 0x01'
                  ' && nvme-mi.mi.cmdlist.nmimt == 1 && ' + surplus)),
            # Figure 120 has no ARI indication, so by default PRI 7:0 is
            # Device/Function -- meaningless for F14's ARI Function 7Fh.
            (12, ('nvme-mi.mi.ctrlinfo.pri == 0x0a1d && nvme-mi.mi.ctrlinfo.pri.bus == 0x0a'
                  ' && nvme-mi.mi.ctrlinfo.pri.dev == 0x03 && nvme-mi.mi.ctrlinfo.pri.fn == 0x05'
                  ' && nvme-mi.mi.ctrlinfo.riv == 1')),
            (14, ('nvme-mi.mi.ctrlinfo.pri == 0x0b7f && nvme-mi.mi.ctrlinfo.pri.bus == 0x0b'
                  ' && nvme-mi.mi.ctrlinfo.pri.dev == 0x0f && nvme-mi.mi.ctrlinfo.pri.fn == 0x07')),
            (58, ('nvme-mi.mi.ctrlinfo.pri == 0x0a1d && nvme-mi.mi.ctrlinfo.pri.dev == 0x03'
                  ' && nvme-mi.mi.ctrlinfo.pri.fn == 0x05 && nvme-mi.mi.response_data_length')),
        ]))

    def test_bounded_fields_and_tails(self, dissect_pdml):
        """A partial CHDS stays raw, PTSP stops at byte 32, and declared or
        structural surplus stays outside the decoded structure."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        for frame, ids in {16: [1, 2], 18: [1], 20: [1], 22: [1], 24: [2, 1], 28: [1, 2]}.items():
            assert p.values(frame, 'nvme-mi.mi.chds.ctlid') == ids, frame
        assert p.field(22, 'nvme-mi.mi.data')['value'] == 'aa'
        assert p.fields(44, 'nvme-mi.mi.nshds.nss') == []
        # Whole field-bearing prefixes decode even without the reserved tail.
        assert [p.values(34, 'nvme-mi.mi.subsys.mjr')[0], p.values(36, 'nvme-mi.mi.subsys.mjr')[0],
                p.values(58, 'nvme-mi.mi.ctrlinfo.portid')[0]] == [2, 2, 1]
        # The MI layer starts with the 4-byte response header.
        for frame, size, data, selected in (
                (20, 16, None, 16), (38, 6, 'deadbeef55aa', 32), (46, 1, 'aa', 8),
                (52, 2, '5566', 4), (60, 6, 'deadbeef55aa', 32), (62, 6, 'deadbeef55aa', 4)):
            surplus, = p.fields(frame, 'nvme-mi.mi.response_surplus')
            assert int(surplus.get('size')) == size, frame
            if data is not None:
                assert surplus.get('value') == data, frame
            assert int(surplus.get('pos')) == (
                int(p.field(frame, 'nvme-mi.mi.status')['pos']) + 4 + selected), frame
        for frame in (38, 40):
            raw, = p.fields(frame, 'nvme-mi.mi.data')
            assert (int(raw.get('pos')), int(raw.get('size'))) == (
                int(p.field(frame, 'nvme-mi.mi.port.prttyp')['pos']) + 8, 24)
        assert p.fields(62, 'nvme-mi.mi.list_surplus') == []
        for frame, size in ((50, '4'), (52, '4'), (54, '2'), (66, '4')):
            assert [f.get('size') for f in p.fields(frame, 'nvme-mi.mi.vpd.data')] == [size]

    def test_port_prefixes_remain_visible_and_bounded(self, dissect_pdml):
        """MI 2.2 Figures 117-119: decode whole prefixes, never a partial PTSP."""
        p = pdml_section(dissect_pdml(self.FILE, dfilter=to_capture(self.SPAN, 'frame.number in {68,70,72,74}')), self.SPAN)
        assert sorted(p.packets) == [68, 70, 72, 74]
        for frame, length in ((68, 9), (70, 14), (72, 12), (74, 13)):
            packet = p[frame]
            assert p.fields(frame, 'nvme-mi.mi.port.mmtus')
            assert bool(p.fields(frame, 'nvme-mi.mi.port.pcie.pn')) == (frame == 70)
            assert bool(p.fields(frame, 'nvme-mi.mi.port.nvmebm')) == (frame == 74)
            covered = set()
            for field in packet.iter('field'):
                if not field.get('name', '').startswith('nvme-mi.mi.') or field.get('hide') == 'yes':
                    continue
                pos, size = int(field.get('pos', 0)), int(field.get('size', 0))
                if pos >= 28 and size:
                    assert pos + size <= 28 + length, (frame, field.attrib)
                    covered.update(range(pos, pos + size))
            assert covered == set(range(28, 28 + length)), frame
            experts = packet.findall(".//field[@name='_ws.expert']")
            assert len(experts) == 1
            assert experts[0].find("./field[@name='nvme-mi.mi.response_data_length']") is not None

    def test_ari_preference(self, fields_table):
        """With nvme-mi.ctrlinfo_ari, PRI 7:0 is one Function Number (Figure 120)."""
        default = section(fields_table(self.FILE, self.CTRLINFO), self.SPAN)
        ari = section(fields_table(self.FILE, self.CTRLINFO, prefs={'nvme-mi.ctrlinfo_ari': 'TRUE'}), self.SPAN)
        assert column(default, 'nvme-mi.mi.ctrlinfo.pri.arifn') == {}
        assert list(column(default, 'nvme-mi.mi.ctrlinfo.pri.dev')) == [12, 14, 58]
        assert list(column(default, 'nvme-mi.mi.ctrlinfo.pri.fn')) == [12, 14, 58]
        assert {n: [ari[n][f] for f in ('nvme-mi.mi.ctrlinfo.pri', 'nvme-mi.mi.ctrlinfo.pri.bus',
                                        'nvme-mi.mi.ctrlinfo.pri.arifn')]
                for n in column(ari, 'nvme-mi.mi.ctrlinfo.pri')} == {
            12: ['0x0a1d', '0x000a', '0x001d'], 14: ['0x0b7f', '0x000b', '0x007f'],
            58: ['0x0a1d', '0x000a', '0x001d']}
        assert column(ari, 'nvme-mi.mi.ctrlinfo.pri.dev') == {}
        assert column(ari, 'nvme-mi.mi.ctrlinfo.pri.fn') == {}
        unchanged = self.CTRLINFO[:10] + ('nvme-mi.mi.list_surplus', '_ws.expert')
        assert ({n: [r[f] for f in unchanged] for n, r in default.items()}
                == {n: [r[f] for f in unchanged] for n, r in ari.items()})


class TestNvmeMiNullTreeParity:
    """Response semantics must not depend on whether a tree is built."""

    #: (capture, section)
    NVME_MI_FILES = (('nvme-mi-security.pcapng', (59, 70)),
                     ('nvme-mi-mi-commands.pcapng', (419, 458)),
                     ('nvme-mi-transactions.pcapng', (259, 287)),
                     ('nvme-mi-types.pcapng', (796, 833)), ('nvme-mi-mi-commands.pcapng', (1, 74)))

    @pytest.mark.parametrize(('capture', 'span'), NVME_MI_FILES)
    def test_recovery_and_passes(self, fields_table, capture, span):
        """Opcode recovery and the orphan expert partition responses, in both passes."""
        fields = ('nvme-mi.ror', 'nvme-mi.type', 'nvme-mi.control.truncated', '_ws.expert.message',
                  'nvme-mi.admin.opcode', 'nvme-mi.admin.orphan_response', 'nvme-mi.mi.opcode',
                  'nvme-mi.mi.orphan_response', 'nvme-mi.control.opcode',
                  'nvme-mi.control.orphan_response')
        t = fields_table(capture, fields)
        t = section(t, span)
        for nmimt, opcode, orphan in ((2, 'nvme-mi.admin.opcode', 'nvme-mi.admin.orphan_response'),
                                      (1, 'nvme-mi.mi.opcode', 'nvme-mi.mi.orphan_response'),
                                      (0, 'nvme-mi.control.opcode', 'nvme-mi.control.orphan_response')):
            responses = [r for r in t.values() if r['nvme-mi.ror'] == 'True'
                         and r['nvme-mi.type'] and int(r['nvme-mi.type'], 0) == nmimt
                         and not (nmimt == 0 and r['nvme-mi.control.truncated'])]
            assert all(bool(r[opcode]) != bool(r[orphan]) for r in responses), (capture, opcode)
        two = fields_table(capture, fields, two_pass=True)
        two = section(two, span)
        assert column(t, '_ws.expert.message') == column(two, '_ws.expert.message')

    def test_admission_experts_are_mode_independent(self, dissect_pdml):
        """Admission refusals are framing-layer decisions, raised once each."""
        p = pdml_section(dissect_pdml('nvme-mi-transactions.pcapng'), (1, 178))
        messages = [m for n in p.packets for m in p.experts(n)]
        assert sum('no Status byte' in m for m in messages) == 1
        assert sum('does not echo the request tag' in m for m in messages) == 3


class TestNvmeLogpageWindows:
    """Windowed log pages whose records carry their own length."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 5

    def test_decode(self, assert_frames_match):
        # NLRD is BASE_DEC_HEX, so it is compared by value.
        assert_frames_match(self.FILE, at(self.SPAN, [
            (8, 'nvme.cmd.get_logpage.lba_status.nel.ne.nlrd == 2'),
            (10, 'nvme.cmd.get_logpage.lba_status.nel.ne.nlrd == 2'),
            # Base 2.3 Figure 220: no Host-Initiated Data Generation Number.
            (23, 'nvme.cmd.get_logpage.dword10.id == 0x08'),
            (24, ('nvme.cmd.get_logpage.telemetry.li == 0x08'
                  ' && nvme.cmd.get_logpage.telemetry.scope == 2'
                  ' && nvme.cmd.get_logpage.telemetry.da == 0'
                  ' && nvme.cmd.get_logpage.telemetry.dgn == 0x5a'
                  ' && !nvme.cmd.get_logpage.telemetry.hdgn')),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.malformed', '_ws.expert.message', 'nvme.window_decode_skipped',
            'nvme.cmd.get_logpage.ana.chcnt', 'nvme.cmd.get_logpage.ana.ngd',
            'nvme.cmd.get_logpage.ana.grp.id', 'nvme.cmd.get_logpage.ana.grp.nns',
            'nvme.cmd.get_logpage.ana.grp.nsid',
            'nvme.cmd.get_logpage.lba_status.lslplen', 'nvme.cmd.get_logpage.lba_status.nlslne',
            'nvme.cmd.get_logpage.lba_status.nel.ne.neid',
            'nvme.cmd.get_logpage.lba_status.nel.ne.ratype',
            'nvme.cmd.get_logpage.lba_status.nel.ne.rd.rslba',
            'nvme.cmd.get_logpage.window_misaligned',
            'nvme.cmd.get_logpage.discovery.dlpf', 'nvme.cmd.get_logpage.discovery.dlpf.extend',
            'nvme.cmd.get_logpage.discovery.dlpf.portlcl',
            'nvme.cmd.get_logpage.discovery.dlpf.allsub',
            'nvme.cmd.get_logpage.discovery.dlpf.rsvd', 'nvme.cmd.get_logpage.discovery.tdlpl',
            'nvme.cmd.get_logpage.discovery.numrec', 'nvme.cmd.get_logpage.discovery.rcrd',
            'nvme.cmd.get_logpage.discovery.rcrd.trtype',
            'nvme.cmd.get_logpage.discovery.rcrd.portid',
            'nvme.cmd.get_logpage.discovery.rcrd.cntlid',
            'nvme.cmd.get_logpage.discovery.rcrd.tel',
            'nvme.cmd.get_logpage.discovery.rcrd.numexat',
            'nvme.cmd.get_logpage.discovery.rcrd.exat.type',
            'nvme.cmd.get_logpage.discovery.rcrd.exat.len')), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        assert list(column(t, 'nvme-mi')) == list(range(1, 25))
        # Every transfer here is legal; some just cannot be placed.
        assert column(t, '_ws.malformed') == {}
        # ANA: the full page and the Descriptor 0 boundary decode both
        # descriptors; mid-descriptor bytes (A5h fill) are not read as one.
        ana = ('nvme.cmd.get_logpage.ana.grp.id', 'nvme.cmd.get_logpage.ana.grp.nns',
               'nvme.cmd.get_logpage.ana.grp.nsid')
        assert row(2, 'nvme.cmd.get_logpage.ana.chcnt', 'nvme.cmd.get_logpage.ana.ngd') == [
            '72623859790382856', '2']
        for frame in (2, 4):
            assert row(frame, *ana) == ['0x00000011,0x00000022', '1,1', '0x00000101,0x00000202']
        assert row(6, *ana) == ['', '', '']
        # Only F4 walks descriptors without the header's count.
        assert note_frames(t, SKIP_ANA_COUNT) == [4]
        assert expert_frames(t, SKIP_ANA_COUNT) == []
        # LBA Status: DOFST 32 is a Range Descriptor whose RSLBA would read as
        # NEID 2Ah; DOFST 36 is dword-aligned, so legal (Figure 203), not
        # misaligned.
        lba = ('nvme.cmd.get_logpage.lba_status.nel.ne.neid',
               'nvme.cmd.get_logpage.lba_status.nel.ne.ratype',
               'nvme.cmd.get_logpage.lba_status.nel.ne.rd.rslba')
        assert row(8, 'nvme.cmd.get_logpage.lba_status.lslplen',
                   'nvme.cmd.get_logpage.lba_status.nlslne') == ['64', '1']
        for frame in (8, 10):
            assert row(frame, *lba) == ['0x0000002a', '0x10',
                                        '0x000000000000002a,0x0123456789abcdef']
        for frame in (12, 14):
            assert row(frame, *lba) == ['', '', '']
        assert column(t, 'nvme.cmd.get_logpage.window_misaligned') == {}
        # Exactly the interior windows say why they are not decoded.
        assert note_frames(t, SKIP_RAW) == [6, 12, 14, 22]
        assert expert_frames(t, SKIP_RAW) == []
        # Discovery header: DLPF (byte 18) and TDLPL (23:20) are fields, and
        # read zero rather than absent on a legacy page.
        assert row(16, 'nvme.cmd.get_logpage.discovery.dlpf',
                   'nvme.cmd.get_logpage.discovery.dlpf.extend',
                   'nvme.cmd.get_logpage.discovery.dlpf.portlcl',
                   'nvme.cmd.get_logpage.discovery.dlpf.allsub',
                   'nvme.cmd.get_logpage.discovery.dlpf.rsvd',
                   'nvme.cmd.get_logpage.discovery.tdlpl') == [
            '0x07', 'True', 'True', 'True', '0x00', '3328']
        assert row(18, 'nvme.cmd.get_logpage.discovery.dlpf',
                   'nvme.cmd.get_logpage.discovery.dlpf.extend',
                   'nvme.cmd.get_logpage.discovery.tdlpl') == ['0x00', 'False', '0']
        # Extended entries are TEL apart (Figure 312), not 1,024; the
        # attributes walk by EXATLEN (Figure 533).
        assert row(16, 'nvme.cmd.get_logpage.discovery.numrec',
                   'nvme.cmd.get_logpage.discovery.rcrd.trtype',
                   'nvme.cmd.get_logpage.discovery.rcrd.portid',
                   'nvme.cmd.get_logpage.discovery.rcrd.cntlid',
                   'nvme.cmd.get_logpage.discovery.rcrd.tel',
                   'nvme.cmd.get_logpage.discovery.rcrd.numexat',
                   'nvme.cmd.get_logpage.discovery.rcrd.exat.type',
                   'nvme.cmd.get_logpage.discovery.rcrd.exat.len') == [
            '2', '0x03,0x01', '0x1000,0x1001', '0x2000,0x2001', '1152,1152', '2,2',
            '0x0001,0x0002,0x0003,0xff01', '16,96,20,80']
        # Legacy entries keep the 1,024 stride and have no TEL (Figure 310).
        assert row(18, 'nvme.cmd.get_logpage.discovery.rcrd.trtype',
                   'nvme.cmd.get_logpage.discovery.rcrd.portid',
                   'nvme.cmd.get_logpage.discovery.rcrd.tel') == [
            '0x03,0x01', '0x3000,0x3001', '']
        # DOFST 2048 is Entry 1's fixed position; DOFST 1536 is mid-entry.
        assert row(20, 'nvme.cmd.get_logpage.discovery.rcrd.trtype',
                   'nvme.cmd.get_logpage.discovery.rcrd.portid') == ['0x01', '0x3001']
        assert row(22, 'nvme.cmd.get_logpage.discovery.rcrd',
                   'nvme.cmd.get_logpage.discovery.rcrd.trtype') == ['', '']

    def test_extents_and_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        # Telemetry: 361 Reserved bytes, then the scope byte at 381.
        reserved = p.field(24, 'nvme.cmd.get_logpage.telemetry.rsvd2')
        assert reserved['size'] == '361'
        assert int(p.field(24, 'nvme.cmd.get_logpage.telemetry.scope')['pos']) == (
            int(reserved['pos']) + 361)
        # The Discovery header's Reserved run is 1023:24 once DLPF/TDLPL are out.
        assert p.field(16, 'nvme.cmd.get_logpage.discovery.rsvd')['size'] == '1000'
        # Entry items are sibling TEL-sized (or 1,024-byte legacy) records.
        for frame, size in ((16, 1152), (18, 1024)):
            records = p.fields(frame, 'nvme.cmd.get_logpage.discovery.rcrd')
            assert [r.get('size') for r in records] == [str(size)] * 2
            assert int(records[1].get('pos')) - int(records[0].get('pos')) == size
            assert len(set(field_depths(p[frame], 'nvme.cmd.get_logpage.discovery.rcrd'))) == 1
        # FF01h is named from the FF00h-FFFFh Vendor Specific range.
        labels = [f.get('showname')
                  for f in p.fields(16, 'nvme.cmd.get_logpage.discovery.rcrd.exat.type')]
        assert len(labels) == 4
        for label, name in zip(labels, ('Host Identifier', 'Admin label ASCII',
                                        'Admin label UTF-8', 'Vendor Specific')):
            assert name in label, label


class TestNvmeMiAdminWindow:
    """The NVMe-MI Admin window's own contracts."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 3

    def test_decode(self, assert_frames_match):
        # The whole entries carry the partial windows' bytes as a prefix.
        assert_frames_match(self.FILE, at(self.SPAN, [
            (10, ('nvme.cmd.identify.nvmset.num == 1'
                  ' && nvme.cmd.identify.nvmset.id == 0x0101'
                  ' && nvme.cmd.identify.nvmset.endgid == 0x0202')),
            (12, ('nvme.cmd.identify.scl.num == 1'
                  ' && nvme.cmd.identify.scl.scid == 0x0111'
                  ' && nvme.cmd.identify.scl.pcid == 0x0222'
                  ' && nvme.cmd.identify.scl.nvi == 0x0555')),
        ]))

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            'nvme-mi', '_ws.malformed', '_ws.expert.message', '_ws.expert.severity',
            'nvme.cmd.get_logpage.lba_status.lslplen', 'nvme.cmd.get_logpage.lba_status.nlslne',
            'nvme.cmd.get_logpage.lba_status.estulb', 'nvme.cmd.get_logpage.lba_status.lsgc',
            'nvme-mi.admin.data_excess', 'nvme-mi.admin.invalid_dlen',
            'nvme-mi.admin.short_response',
            'nvme.cmd.identify.ctrl.mn', 'nvme.cmd.identify.ctrl.sn',
            'nvme.cmd.identify.nvmset.num', 'nvme.cmd.identify.nvmset.id',
            'nvme.cmd.identify.nvmset.endgid', 'nvme.cmd.identify.scl.num',
            'nvme.cmd.identify.scl.scid', 'nvme.cmd.identify.scl.pcid',
            'nvme.cmd.identify.scl.nvi',
            'nvme.set_features.lbart.type', 'nvme.set_features.lbart.slba',
            'nvme.set_features.lbart.nlb', 'nvme.set_features.apst',
            'nvme.cmd.get_logpage.smart.cw', 'nvme.cmd.get_logpage.smart.ct',
            'nvme.cmd.identify.ctrl.vid', 'nvme.cmd.identify.ctrl.ssvid',
            'nvme.data.wrong_direction',
            'nvme.cqe.dword0', 'nvme.cqe.dword0.set_features.nq.ncqa',
            'nvme.cqe.dword0.set_features.nq.nsqa', 'nvme.cqe.dword0.get_features.pm.ps',
            'nvme.cqe.dword0.get_features.pm.wh', 'nvme.cmd.get_logpage.numd',
            'nvme-mi.admin.cqe_dw3', 'nvme-mi.admin.cqe_dw3.cid',
            'nvme.cmd.set_features.dword11.erec.tler', 'nvme.cmd.set_features.dword11.erec.dulbe',
            'nvme.cmd.set_features.dword11.erec.rsvd',
            'nvme.cmd.set_features.dword11.rsrvn.rsvd0',
            'nvme.cmd.set_features.dword11.rsrvn.regpre',
            'nvme.cmd.set_features.dword11.rsrvn.resrel',
            'nvme.cmd.set_features.dword11.rsrvn.respre',
            'nvme.cmd.set_features.dword11.rsrvn.rsvd1',
            'nvme.cmd.identify.ctrl.psds', 'nvme.cmd.identify.ctrl.psds.psd.mp',
            'nvme.cmd.identify.ctrl.psds.psd.enlat', 'nvme.cmd.identify.ctrl.psds.psd.exlat',
            'nvme.cmd.identify.ctrl.psds.psd.mbws',
            'nvme.cmd.identify.ctrl.nvmeof.ioccsz', 'nvme.cmd.identify.ctrl.nvmeof.iorcsz',
            'nvme.cmd.identify.ctrl.nvmeof.msdbd', 'nvme.cmd.identify.ctrl.nvmeof.ccrl',
            'nvme.cmd.identify.ctrl.nvmeof.rsvd', 'nvme.cmd.identify.ctrl.vs')), self.SPAN)

        def row(frame, *names):
            return [t[frame][n] for n in names]

        assert list(column(t, 'nvme-mi')) == list(range(1, 61))
        # The partial Identify entries used to throw; nothing here may.
        assert column(t, '_ws.malformed') == {}
        # DLEN 8 selects LSLPLEN and NLSLNE only (NVM CS 1.2 Figure 109); the
        # surplus is flagged and kept as its own item.  F4 is the full window.
        lba = ('nvme.cmd.get_logpage.lba_status.lslplen',
               'nvme.cmd.get_logpage.lba_status.nlslne',
               'nvme.cmd.get_logpage.lba_status.estulb',
               'nvme.cmd.get_logpage.lba_status.lsgc',
               'nvme-mi.admin.data_excess', 'nvme-mi.admin.invalid_dlen')
        assert row(2, *lba)[:4] == ['64', '1', '', '']
        assert t[2]['nvme-mi.admin.invalid_dlen'] != ''
        assert row(4, *lba) == ['64', '1', '153', '0x0077', '', '']
        assert list(column(t, 'nvme-mi.admin.data_excess')) == [2]
        # F60: DOFST 24 / DLEN 40 answered with 16 bytes.  MN (63:24) is cut
        # and SN (23:4) is before the window.
        assert row(60, '_ws.expert.message', '_ws.expert.severity',
                   'nvme.cmd.identify.ctrl.mn', 'nvme.cmd.identify.ctrl.sn') == [
            ("NVMe Response Data is 16 bytes, fewer than the 40 bytes the"
             " request's Data Length selected"),
            '4194304', '', '']   # PI_NOTE
        # F20 answers F19, a Get Log Page that carries Request Data, with no data.
        assert list(column(t, 'nvme-mi.admin.short_response')) == [20, 60]
        # Partial entries keep the fields inside the bytes present.
        assert row(6, 'nvme.cmd.identify.nvmset.num', 'nvme.cmd.identify.nvmset.id',
                   'nvme.cmd.identify.nvmset.endgid') == ['1', '0x0101', '0x0202']
        assert row(8, 'nvme.cmd.identify.scl.num', 'nvme.cmd.identify.scl.scid',
                   'nvme.cmd.identify.scl.pcid', 'nvme.cmd.identify.scl.nvi') == [
            '1', '0x0111', '0x0222', '1365']
        # DOFST 4 into 64-byte LBA Range Type entries: entries 1 and 2 whole.
        assert row(14, 'nvme.set_features.lbart.type', 'nvme.set_features.lbart.slba',
                   'nvme.set_features.lbart.nlb') == [
            '0x03,0x04', '0x0000000000002000,0x0000000000003000',
            '511,767']
        assert row(16, 'nvme.set_features.lbart.type', 'nvme.set_features.lbart.slba') == [
            '0x02,0x03,0x04', '0x0000000000001000,0x0000000000002000,0x0000000000003000']
        assert t[18]['nvme.set_features.apst'] == '0x0011223344556677,0x8899aabbccddeeff'
        # Get Log Page and Identify data is controller-to-host only; Set
        # Features request data (F23) is legitimate.
        assert row(19, 'nvme.cmd.get_logpage.smart.cw', 'nvme.cmd.get_logpage.smart.ct') == [
            '', '']
        assert row(21, 'nvme.cmd.identify.ctrl.vid', 'nvme.cmd.identify.ctrl.ssvid') == ['', '']
        assert row(23, 'nvme.set_features.lbart.type', 'nvme.set_features.lbart.slba') == [
            '0x02', '0x0000000000001000']
        assert list(column(t, 'nvme.data.wrong_direction')) == [19, 21]
        # SCT 1h / SC 0h (F26) and SC 6h (F30) fail: Dword 0 stays raw.  The
        # successful twins decode (NCQA/NSQA export the 0's based value).
        nq = ('nvme.cqe.dword0', 'nvme.cqe.dword0.set_features.nq.ncqa',
              'nvme.cqe.dword0.set_features.nq.nsqa')
        pm = ('nvme.cqe.dword0', 'nvme.cqe.dword0.get_features.pm.ps',
              'nvme.cqe.dword0.get_features.pm.wh')
        assert row(26, *nq) == ['0x000f000f', '', '']
        assert row(28, *nq)[1:] == ['15', '15']
        assert row(30, *pm) == ['0x0000001f', '', '']
        assert row(32, *pm)[1:] == ['0x0000001f', '0x00000000']
        # The raw NUMD is the wire value; only its annotation could wrap.
        assert [t[n]['nvme.cmd.get_logpage.numd'] for n in (33, 35, 37)] == [
            '4294967295', '0', '4294967294']
        # The CQE Command Id is shown as sent.
        assert t[40]['nvme-mi.admin.cqe_dw3'] != ''
        assert t[40]['nvme-mi.admin.cqe_dw3.cid'] == '0x00001234'
        assert t[42]['nvme-mi.admin.cqe_dw3.cid'] == '0x00000000'
        # Reserved runs reach bit 31 (NVM CS 1.2 Figure 96, Base 2.3 Figure 468).
        assert row(43, 'nvme.cmd.set_features.dword11.erec.tler',
                   'nvme.cmd.set_features.dword11.erec.dulbe',
                   'nvme.cmd.set_features.dword11.erec.rsvd') == [
            '0x00001234', 'True', '0x00007fff']
        assert row(45, 'nvme.cmd.set_features.dword11.rsrvn.rsvd0',
                   'nvme.cmd.set_features.dword11.rsrvn.regpre',
                   'nvme.cmd.set_features.dword11.rsrvn.resrel',
                   'nvme.cmd.set_features.dword11.rsrvn.respre',
                   'nvme.cmd.set_features.dword11.rsrvn.rsvd1') == [
            '0x00000001', 'True', 'True', 'True', '0x0fffffff']
        # Identify Controller tail windows: a descriptor renders when whole.
        assert row(48, 'nvme.cmd.identify.ctrl.psds.psd.mp',
                   'nvme.cmd.identify.ctrl.psds.psd.enlat',
                   'nvme.cmd.identify.ctrl.psds.psd.exlat',
                   'nvme.cmd.identify.ctrl.psds.psd.mbws') == ['4097', '101', '201', '0x03']
        assert t[50]['nvme.cmd.identify.ctrl.psds.psd.mp'] == '4096'
        assert t[52]['nvme.cmd.identify.ctrl.psds.psd.mp'] == ','.join(
            str(4096 + i) for i in range(16))
        assert t[58]['nvme.cmd.identify.ctrl.psds.psd.mp'] == '4096,4097'
        assert list(column(t, 'nvme.cmd.identify.ctrl.psds.psd.mp')) == [48, 50, 52, 58]
        # F54 ends at 2048: the whole Fabric Specific block, no table.
        assert row(54, 'nvme.cmd.identify.ctrl.nvmeof.ioccsz',
                   'nvme.cmd.identify.ctrl.nvmeof.iorcsz',
                   'nvme.cmd.identify.ctrl.nvmeof.msdbd',
                   'nvme.cmd.identify.ctrl.nvmeof.ccrl',
                   'nvme.cmd.identify.ctrl.nvmeof.rsvd', 'nvme.cmd.identify.ctrl.psds') == [
            '4', '1', '16', '4', '00' * 240, '']
        # F58 holds only the block's Reserved tail, so no block field.
        assert row(58, 'nvme.cmd.identify.ctrl.nvmeof.rsvd',
                   'nvme.cmd.identify.ctrl.nvmeof.ccrl') == ['', '']
        assert t[56]['nvme.cmd.identify.ctrl.vs'] == '08090a0b0c0d0e0f1011121314151617'

    def test_extents_and_labels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        def extent(frame, name):
            f = p.field(frame, name)
            return f['pos'], f['size']

        def items(frame, name, *attrs):
            return [tuple(f.get(a) for a in attrs) for f in p.fields(frame, name)]

        assert p.field(2, 'nvme-mi.admin.data_excess')['size'] == '8'
        # LBA Range Type records: two whole 64-byte siblings named by their own
        # index; Type 4h is "Page or swap file" (NVM CS 1.2 Figure 95).
        assert items(14, 'nvme.set_features.lbart', 'size') == [('64',), ('64',)]
        records = p.fields(14, 'nvme.set_features.lbart')
        assert int(records[1].get('pos')) - int(records[0].get('pos')) == 64
        assert len(set(field_depths(p[14], 'nvme.set_features.lbart'))) == 1
        assert 'LBA Range Structure 1' in records[0].get('showname')
        assert 'LBA Range Structure 2' in records[1].get('showname')
        labels = [s for (s,) in items(16, 'nvme.set_features.lbart.type', 'showname')]
        assert len(labels) == 3
        for label, name in zip(labels, ('RAID', 'Cache', 'Page or swap file')):
            assert name in label, label
        assert items(18, 'nvme.set_features.apst', 'size') == [('8',), ('8',)]
        # NUMD is 0's based dwords; FFFFFFFFh is 16 GiB, not 0.
        for frame, size in ((33, '17179869184 bytes'), (35, '4 bytes'),
                            (37, '17179869180 bytes')):
            assert size in p.field(frame, 'nvme.cmd.get_logpage.numd')['showname']
        # Power State Descriptor table and block items fit the window.
        assert items(48, 'nvme.cmd.identify.ctrl.psds.psd', 'showname', 'pos', 'size') == [
            ('Power State 1 Descriptor (PSD1)', '40', '32')]
        assert extent(48, 'nvme.cmd.identify.ctrl.psds') == ('40', '32')
        assert items(50, 'nvme.cmd.identify.ctrl.psds.psd', 'showname') == [
            ('Power State 0 Descriptor (PSD0)',)]
        assert extent(50, 'nvme.cmd.identify.ctrl.psds') == ('40', '48')
        assert extent(52, 'nvme.cmd.identify.ctrl.psds') == ('40', '512')
        assert extent(54, 'nvme.cmd.identify.ctrl.nvmeof') == ('296', '256')
        assert extent(58, 'nvme.cmd.identify.ctrl.nvmeof') == ('40', '48')
        assert extent(58, 'nvme.cmd.identify.ctrl.psds') == ('88', '80')
        assert items(58, 'nvme.cmd.identify.ctrl.psds.psd', 'showname', 'pos') == [
            ('Power State 0 Descriptor (PSD0)', '88'),
            ('Power State 1 Descriptor (PSD1)', '120')]
        vs = p.field(56, 'nvme.cmd.identify.ctrl.vs')
        assert (vs['pos'], vs['size']) == ('40', '16')
        assert vs['showname'].endswith('(offset 8)'), vs['showname']


class TestNvmeMiStructureLayouts:
    """Controller lists, AE Occurrence layouts, VPD records and bounded strings."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 4

    def test_controller_lists(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        name = 'nvme.controller_list.count_invalid'
        assert {f: len(pdml.fields(packet, name)) for f, packet in p.packets.items()
                if pdml.fields(packet, name)} == {8: 1, 10: 1, 18: 1}
        assert pdml.values(p[2], 'nvme-mi.mi.ctrllist.ctrlid') == [1, 3]
        assert pdml.values(p[8], 'nvme-mi.mi.ctrllist.ctrlid') == list(range(1, 2049))
        assert pdml.values(p[18], 'nvme.cmd.identify.ctrl_list.id') == list(range(1, 2048))
        # More identifiers than a list holds: the list runs short.
        assert pdml.fields(p[10], 'nvme-mi.mi.truncated')
        assert pdml.fields(p[10], 'nvme-mi.mi.data')[-1].get('value') == 'a5'
        assert pdml.values(p[12], 'nvme-mi.mi.ctrllist.numids') == [0]
        assert pdml.fields(p[14], 'nvme-mi.mi.list_surplus')[0].get('value') == 'a55a'
        assert pdml.fields(p[24], 'nvme.data')[-1].get('value').endswith('a55a')
        # Descending and repeated lists decode as sent, with a warning.
        assert {f: pdml.shows(p[f], '_ws.expert.message') for f in (4, 16)} == {
            4: ['Identifier 2 follows 3; the list shall be in increasing order'],
            16: ['Identifier 2 follows 2; the list shall be in increasing order']}
        # Below-floor and nonzero-tail lists decode as sent.
        for frame in (6, 20, 22, 24, 26, 28, 30, 32):
            assert not pdml.fields(p[frame], '_ws.expert.message')
        for frame in (28, 30):
            assert not pdml.fields(p[frame], 'nvme.cmd.identify.ctrl_list.num')
            assert not pdml.fields(p[frame], 'nvme.cmd.identify.ctrl_list.id')
            assert pdml.fields(p[frame], 'nvme.data')[-1].get('value') == '0100a55a'

    #: {AE: (scope, {AEOSI field: value})}
    AE_LAYOUTS: ClassVar = {
        0: (1, {'rv': 1}), 1: (1, {'cfsv': 1}),
        2: (2, {'stv': 1, 'ssv': 2}), 3: (1, {'crime': 1, 'cev': 1}),
        6: (2, {'ctv': 37}), 7: (2, {'puv': 50}), 8: (2, {'asv': 99}),
        9: (2, {'cwv': 128}), 11: (4, {'plav': 1}),
        12: (2, {'sfmv': 1}), 13: (0, {'snfmv': 1}),
        14: (1, {'pmt': 12, 'pwrs': 2, 'pwrv': 0x1234, 'pwr_rsvd': 0}),
        15: (1, {'pwril': 2, 'pwriv': 100, 'vsent': 3, 'vtht': 1, 'volv': 3300}),
    }

    def test_ae_layouts(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        occurrences = pdml.fields(pdml[33], 'nvme-mi.mi.aeo.entry')

        def decoded(ae, suffixes):
            entry, = [e for e in occurrences
                      if pdml.values(e, 'nvme-mi.mi.aeo.aeoi') == [ae]]
            return (pdml.values(entry, 'nvme-mi.mi.aeo.aess'),
                    {s: pdml.values(entry, 'nvme-mi.mi.aeosi.' + s) for s in suffixes},
                    pdml.shows(entry, '_ws.expert.message'))
        assert {ae: decoded(ae, checks) for ae, (_, checks) in self.AE_LAYOUTS.items()} == {
            ae: ([scope], {s: [value] for s, value in checks.items()}, [])
            for ae, (scope, checks) in self.AE_LAYOUTS.items()}

    def test_ae_raw_controls(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for entry in pdml.fields(pdml[34], 'nvme-mi.mi.aeo.entry'):
            assert pdml.fields(entry, 'nvme-mi.mi.aeo.aeosi')[0].get('value') == 'a5'
            assert not any(n.get('name', '').startswith('nvme-mi.mi.aeosi.')
                           for n in entry.iter('field'))
        assert len(pdml.fields(pdml[34], 'nvme-mi.mi.aeo_field_invalid')) == 3
        assert len(pdml.fields(pdml[35], 'nvme-mi.mi.aeo_field_invalid')) == 1
        assert not pdml.fields(pdml[35], 'nvme-mi.mi.aeosi.pwrv')

    def test_vpd_records_and_nested_descriptors(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml[37]
        for name, expected in (
                ('ipmiver', [1]), ('mrioff', [1]), ('rti', [11, 12, 238, 13]),
                ('version', [0, 1, 0]), ('pciepn', [7]), ('typ', [2, 4, 3, 5, 7, 238]),
                ('maxpwr', [25]), ('pointer', [2, 2]), ('merim', [5]),
                ('merwmto', [10]), ('mut', [15]), ('mtl', [10])):
            assert pdml.values(p, 'nvme-mi.mi.vpd.' + name) == expected
        assert pdml.fields(p, 'nvme-mi.mi.vpd.tnvmcap')[0].get('value') == (
            123456789).to_bytes(13, 'little').hex()
        assert pdml.fields(p, 'nvme-mi.mi.vpd.lstr')[0].get('show') == 'rack-€'
        assert sum(f.get('value') == 'e282'
                   for f in pdml.fields(p, 'nvme-mi.mi.vpd.raw')) == 2
        assert not pdml.fields(p, '_ws.expert.message')
        assert not pdml.fields(pdml[39], 'nvme-mi.mi.vpd.ipmiver')
        assert not pdml.fields(pdml[39], 'nvme-mi.mi.vpd.rti')
        assert len(pdml.fields(pdml[39], 'nvme-mi.mi.vpd.undecoded')) == 1

    def test_vpd_bounds_and_checksums(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for name, frames in (('bad_checksum', [41, 43, 45]),
                             ('invalid_length', [47, 49, 51])):
            actual = {frame: len(pdml.fields(packet, 'nvme-mi.mi.vpd.' + name))
                      for frame, packet in pdml.packets.items()
                      if pdml.fields(packet, 'nvme-mi.mi.vpd.' + name)}
            assert actual == {frame: 1 for frame in frames}
        for frame in (57, 59, 61, 63):
            assert not pdml.fields(pdml[frame], 'nvme-mi.mi.vpd.lstr')
        assert pdml[61].find(".//proto[@name='_ws.short']") is not None
        assert not pdml.fields(pdml[61], 'nvme-mi.mi.truncated')
        assert not pdml.fields(pdml[59], 'nvme-mi.mi.truncated')
        assert pdml.fields(pdml[85], 'nvme-mi.mi.vpd.undecoded')
        assert not pdml.fields(pdml[85], 'nvme-mi.mi.vpd.ff')

    def test_bounded_strings_and_nqn(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        assert pdml.fields(p[65], 'nvme.set_features.hmd.med.eval')[0].get('show') == ' ~€'
        for frame in (69, 71):
            assert not pdml.fields(p[frame], 'nvme.set_features.hmd.med.eval')
            assert pdml.fields(p[frame], 'nvme.data')
        nqn = 'nvme.cmd.identify.ctrl.subnqn'
        prefix = 'nqn.2026-01.com.example:'
        assert pdml.fields(p[73], nqn)[0].get('show') == prefix + '€😀'
        assert pdml.fields(p[75], nqn)[0].get('value').startswith(
            (prefix.encode() + b'\xe2\x82\0').hex())
        assert pdml.fields(p[77], nqn)[0].get('show') == prefix + 'ok'
        assert pdml.fields(p[77], 'nvme.data')[-1].get('value').startswith('ffc21f7f')
        assert not pdml.fields(p[81], nqn)
        assert len(pdml.fields(p[87], nqn)) == 1
        assert pdml.fields(p[83], 'nvme.cmd.get_logpage.discovery.rcrd.subnqn')[0].get('show') == prefix + '€'
        assert pdml.fields(p[55], 'nvme-mi.mi.vpd.lstr')[0].get('show') == 'ok'
        assert pdml.fields(p[55], 'nvme-mi.mi.vpd.raw')[-1].get('value') == 'ffc21f7f'
        assert not pdml.fields(p[55], '_ws.expert.message')
        for frame, name, raw in (
                (97, 'nvme-mi.mi.vpd.lstr', b'rack-\x7f\0'),
                (99, 'nvme.set_features.hmd.med.eval', b'a\x1fb'),
                (101, nqn, (prefix.encode() + b'\x1f\x7f\0').ljust(256, b'\0'))):
            item, = pdml.fields(p[frame], name)
            assert item.get('value') == raw.hex()
            assert item.get('show')

    def test_partial_nqn_raw(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        for frame in (89, 91, 93, 95):
            packet = pdml[frame]
            assert not pdml.fields(packet, 'nvme.cmd.identify.ctrl.subnqn')
            assert not pdml.fields(packet, 'nvme.cmd.get_logpage.discovery.rcrd.subnqn')
            raw, = [node for name in ('nvme.window.partial', 'nvme.data')
                    for node in pdml.fields(packet, name) if node.get('size') == '4']
            assert raw.get('value') == '1f7fe282'
            assert raw.get('hide') != 'yes'
            assert not pdml.fields(packet, '_ws.expert.message')
        assert pdml.fields(pdml[89], 'nvme.cmd.identify.ctrl.rsvd9')[0].get('size') == '180'
        assert pdml.fields(pdml[91], 'nvme.cmd.identify.ctrl.rsvd5')[0].get('size') == '768'

    def test_selected_window_order_independence(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        selected = pdml_section(dissect_pdml(
            self.FILE, two_pass=True,
            dfilter=to_capture(self.SPAN, 'frame.number in {26,28,30,32,37,39,81,89,91,93,95}')), self.SPAN)
        names = ('nvme.cmd.identify.ctrl_list.num', 'nvme.cmd.identify.ctrl_list.id',
                 'nvme-mi.mi.vpd.ipmiver', 'nvme-mi.mi.vpd.rti',
                 'nvme-mi.mi.vpd.lstr', 'nvme.cmd.identify.ctrl.subnqn',
                 'nvme.cmd.get_logpage.discovery.rcrd.subnqn', 'nvme.data',
                 '_ws.expert.message')
        assert sorted(selected.packets) == [26, 28, 30, 32, 37, 39, 81, 89, 91, 93, 95]
        for frame, packet in selected.packets.items():
            for name in names:
                assert [(n.get('show'), n.get('value')) for n in pdml.fields(packet, name)] == [
                    (n.get('show'), n.get('value')) for n in pdml.fields(pdml[frame], name)]
        assert Counter(n.get('show') for n in pdml.fields(selected[26],
            'nvme.cmd.identify.ctrl_list.id')) == Counter(n.get('show') for n in
            pdml.fields(selected[32], 'nvme.cmd.identify.ctrl_list.id'))


class TestNvmeAdminFieldLayouts:
    """Log page, Admin command, Identify and Feature field layouts:
    nvme-mi-admin-logpage.pcapng F231-F349 (m6_final_vectors)."""

    FILE = 'nvme-mi-admin-logpage.pcapng'
    SECTION = 4

    def test_log_request_layouts(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        prefix = 'nvme.cmd.get_logpage.lsp.'
        for frame, name, expected in (
                (1, 'cthid', 1), (1, 'mcda', 4), (2, 'pel_act', 3),
                (3, 'scope', 3), (3, 'contents', 2),
                (4, 'extdlpe', 1), (4, 'pleo', 1), (4, 'allsube', 1),
                (5, 'rgo', 1), (6, 'reserved', 0x7f)):
            assert pdml.values(p[frame], prefix + name) == [expected]
        assert not pdml.fields(p[6], prefix + 'rmc')
        lsi = pdml.fields(p[7], 'nvme.cmd.get_logpage.dword11.lsi')[0]
        assert int(lsi.get('show'), 0) == 0x1234
        assert 'LSI' in lsi.get('showname')
        assert 'Domain Identifier' in lsi.get('showname')
        assert 'Target Controller' in pdml.fields(p[8], 'nvme.cmd.get_logpage.dword11.lsi')[0].get('showname')
        # Base 2.4 Figures 220, 232 and 274.
        for frame, name, text in (
                (1, 'mcda', 'Data Area 1 through Data Area 4 (4)'),
                (2, 'pel_act', 'Establish Context and Read 512 Bytes of Header (0x3)'),
                (3, 'scope', 'Management Interface Command Set opcodes (0x3)'),
                (3, 'contents', 'Currently prohibited (out-of-band Management Endpoint) (0x2)')):
            assert pdml.label(p[frame], prefix + name) == text
        # LSI is reserved for LID 14h when ELPF is 0 (Base 2.4 Figure 275).
        whole = dissect_pdml(self.FILE)
        assert whole.values(23, 'nvme.cmd.get_logpage.lsp.elpf') == [0]
        assert whole.label(23, 'nvme.cmd.get_logpage.dword11.lsi').endswith(', Reserved')

    def test_capabilities_and_index_origins(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        for name in ('mcdas', 'ecrh', 'extdlpes', 'pleos', 'allsubes', 'allhostes'):
            assert pdml.values(p[10], 'nvme.cmd.get_logpage.supported.' + name) == [1]
        assert pdml.values(p[12], 'nvme.cmd.get_logpage.ana.grp.id') == [0x11223344]
        assert pdml.values(p[16], 'nvme.cmd.get_logpage.reach.id') == [0x10203040]
        assert pdml.values(p[16], 'nvme.cmd.get_logpage.reach.rac') == [2]
        assert pdml.values(p[16], 'nvme.cmd.get_logpage.reach.member') == [0x33445566]
        nqn = 'nqn.2026-01.com.example:m6'
        assert pdml.fields(p[18], 'nvme.cmd.get_logpage.discovery.rcrd.subnqn')[0].get('show') == nqn
        assert pdml.fields(p[20], 'nvme.cmd.get_logpage.hostdisc.hostnqn')[0].get('show') == nqn
        assert pdml.values(p[20], 'nvme.cmd.get_logpage.hostdisc.tel') == [1056]
        for frame in (14, 22):
            assert pdml.shows(p[frame], 'nvme.window_decode_skipped') == [SKIP_RAW]
            assert not any(SKIP_RAW in n.get('show')
                           for n in pdml.fields(p[frame], '_ws.expert.message'))
            assert pdml.fields(p[frame], 'nvme.data')[-1].get('value') == 'a55a1234'
            assert not pdml.fields(p[frame], 'nvme.cmd.get_logpage.ana.grp.id')

    def test_discovery_index_zero_boundaries(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        record = 'nvme.cmd.get_logpage.discovery.rcrd'
        assert not pdml.fields(p[109], record)
        assert not pdml.fields(p[109], record + '.trtype')
        assert not pdml.fields(p[109], record + '.tel')
        assert pdml.fields(p[109], 'nvme.data')[-1].get('value') == '20040000'
        assert pdml.shows(p[109], 'nvme.window_decode_skipped') == [SKIP_RAW]
        assert not any(SKIP_RAW in n.get('show')
                       for n in pdml.fields(p[109], '_ws.expert.message'))

        # The same page with its header and TELs proves both entry boundaries.
        entries = pdml.fields(p[111], record)
        origin = int(pdml.fields(p[111], 'nvme-mi.admin.data')[0].get('pos'))
        assert [(int(f.get('pos')) - origin, int(f.get('size'))) for f in entries] == [
            (1024, 1056), (2080, 1056)]
        assert pdml.values(p[111], record + '.trtype') == [3, 1]
        assert pdml.values(p[111], record + '.portid') == [0x1111, 0x2222]
        assert pdml.values(p[111], record + '.tel') == [1056, 1056]
        assert not pdml.fields(p[111], 'nvme.window_decode_skipped')

        # Without the header, the request's EXTDLPE (Figure 309) still says
        # Entry 0 may be extended, so its TEL is read and gives its end.
        entry, = pdml.fields(p[113], record)
        assert entry.get('size') == '1028'
        assert pdml.values(p[113], record + '.trtype') == [3]
        assert pdml.values(p[113], record + '.tel') == [1056]
        assert pdml.shows(p[113], 'nvme.window_decode_skipped') == [
            'Entry count not seen for this command; the window is walked to its end or to zero fill']

    def test_admin_field_families(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        for frame, name, expected, size in (
                (23, 'ns_mgmt.csi', 2, 4),
                (24, 'virt_mgmt.cntlid', 0x1234, 4),
                (24, 'virt_mgmt.rt', 1, 4),
                (24, 'virt_mgmt.nr', 0x5678, 4),
                (25, 'cap_mgmt.capacity', 0x1122334455667788, 8),
                (26, 'export.ra', 1, 4),
                (27, 'get_lba_status.slba', 0x1122334455667788, 8),
                (27, 'get_lba_status.atype', 0x10, 4),
                (28, 'sanitize_ns.act', 4, 4),
                (28, 'sanitize_ns.emvs', 1, 4)):
            item, = pdml.fields(p[frame], 'nvme.cmd.' + name)
            assert pdml.values(p[frame], 'nvme.cmd.' + name) == [expected]
            assert int(item.get('size')) == size
        assert not pdml.fields(p[29], 'nvme.cmd.export.ra')
        assert not pdml.fields(p[29], 'nvme.cmd.export.subsys_sel')

    def test_identify_fixed_fields_and_raw_controls(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        for frame, name, expected in (
                (31, 'nvm_ns.lbstm', 0x0102030405060708),
                (31, 'nvm_ns.sts', 0x12),
                (31, 'nvm_ns.pif', 3),
                (31, 'nvm_ns.qpif', 1),
                (33, 'nvm_ctrl.dmrsl', 0x12345678),
                (33, 'nvm_ctrl.dmsl', 0x0102030405060708),
                (39, 'domain.id', 0x1234),
                (45, 'underlying.nsid', 0x12345678),
                (45, 'underlying.idx', 0),
                (47, 'underlying.pidup', 0x5678)):
            assert pdml.values(p[frame], 'nvme.cmd.identify.' + name) == [expected]
        assert not pdml.fields(p[33], 'nvme.cmd.identify.nvm_ctrl.vsl')
        assert pdml.values(p[37], 'nvme.cmd.identify.nslist.nsid') == [1, 3]
        assert pdml.values(p[41], 'nvme.cmd.identify.eg.id') == [1, 4, 0x1234]
        assert pdml.values(p[43], 'nvme.cmd.identify.iocsc') == [5, 0]
        assert pdml.values(p[49], 'nvme.cmd.identify.state.version') == [1, 2]
        assert pdml.fields(p[49], 'nvme.cmd.identify.state.uuid')[0].get('value') == bytes(range(16)).hex()
        assert pdml.fields(p[39], 'nvme.cmd.identify.domain.tdc')[0].get('value') == (
            0x010203040506070809).to_bytes(16, 'little').hex()
        assert not pdml.fields(p[35], 'nvme.cmd.identify.nvm_ctrl.vsl')
        assert pdml.fields(p[35], 'nvme.data')[-1].get('value') == 'a55a1234' * 4
        assert not pdml.fields(p[51], 'nvme.cmd.identify.state.uuid')
        assert pdml.fields(p[51], 'nvme.data')[-1].get('value') == 'a55a1234'

    def test_identify_cns09_windows(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        prefix = 'nvme.cmd.identify.ns.'
        origin = int(pdml.fields(p[115], 'nvme.data')[-1].get('pos'))
        for name, expected, offset in (
                ('nsfeat', 0, 0), ('nlbaf', 3, 1), ('flbas', 0, 2), ('mc', 3, 3)):
            item, = pdml.fields(p[115], prefix + name)
            assert pdml.values(p[115], prefix + name) == [expected]
            assert int(item.get('pos')) - origin == offset
            assert item.get('size') == '1'
        for frame in (115, 117, 119):
            for name in ('nsze', 'ncap', 'nuse'):
                assert not pdml.fields(p[frame], prefix + name)
        for frame in (115, 117):
            for name in ('lbafs', 'lbaf'):
                assert not pdml.fields(p[frame], prefix + name)
        # A trailing half of NUSE remains raw; a complete LBAF slot decodes
        # with its index even without NLBAF/NULBAF in the window.
        assert pdml.fields(p[117], 'nvme.data')[-1].get('value') == '00000000'
        assert pdml.values(p[119], prefix + 'lbaf') == [0x00091000]
        assert 'LBAF0: LBADS 9, MS 4096' in pdml.shownames(p[119], prefix + 'lbaf')[0]
        for frame in (117, 119):
            assert not pdml.fields(p[frame], prefix + 'nlbaf')
            assert not pdml.fields(p[frame], prefix + 'mc')

    def test_feature_command_and_completion_families(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        for frame, name, expected in (
                (54, 'metadata.gdhm', 1),
                (56, 'cdq.hp', 0x12345678),
                (56, 'cdq.tpt', 0x55667788),
                (59, 'cdq.id', 0x1234),
                (59, 'cdq.etpt', 1),
                (60, 'power.ptv', 0x1234),
                (63, 'power.pmts', 3),
                (64, 'measurement.act', 1),
                (67, 'measurement.smtr', 0x1234),
                (67, 'measurement.pmgn', 0x56),
                (67, 'measurement.pme', 1),
                (68, 'fdp.fdpcidx', 0x56),
                (71, 'fdp.fdpe', 1),
                (77, 'hmb.hsize', 0x1234),
                (77, 'hmb.hmnare', 1),
                (77, 'hmb.hmnar', 1),
                (78, 'cdp.chps', 1),
                (81, 'cdp.ppsc', 1),
                (81, 'cdp.pmdss', 1),
                (84, 'power.pls', 2),
                (87, 'power.plv', 0x1234)):
            assert pdml.values(p[frame], 'nvme.features.' + name) == [expected]
        assert not pdml.fields(p[81], 'nvme.features.cdp.chps')
        assert not pdml.fields(p[99], 'nvme.features.power.ept')
        assert not pdml.fields(p[101], 'nvme.features.power.ept')
        # Base 2.4 Figure 510: a Set's CDW13 is all TPT, so no raw DWORD13.
        assert not pdml.fields(p[56], 'nvme.cmd.dword13')
        for frame in (57, 69, 73):
            assert not pdml.fields(p[frame], 'nvme.cqe.dword0')

    def test_feature_data_and_unknown_controls(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        p = pdml
        assert pdml.values(p[72], 'nvme.features.fdpe.type') == [1, 2]
        assert pdml.values(p[75], 'nvme.features.fdpe.type') == [1, 2]
        assert pdml.values(p[75], 'nvme.features.fdpe.enabled') == [1, 0]
        assert pdml.values(p[81], 'nvme.features.cdp.security_status') == [2]
        assert pdml.values(p[81], 'nvme.features.cdp.security_supported') == [6]
        assert pdml.fields(p[89], 'nvme.features.nsal')[0].get('show') == 'rack-€'
        assert pdml.fields(p[93], 'nvme.features.emca')[0].get('show') == 'https://bmc.example/'
        assert pdml.fields(p[95], 'nvme.features.hostid')[0].get('value') == bytes(range(16)).hex()
        assert pdml.values(p[97], 'nvme.features.perf.r4karl') == [0x12]
        for frame, absent, raw in (
                (83, 'cdp.security_status', 'a55a1234'),
                (91, 'nsal', 'e2820000'),
                (103, 'power.plv', 'a55a1234')):
            assert not pdml.fields(p[frame], 'nvme.features.' + absent)
            assert pdml.fields(p[frame], 'nvme.data')[-1].get('value') == raw

    def test_selected_index_window_parity(self, dissect_pdml):
        pdml = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        frames = (18, 109, 111, 113, 115, 117, 119)
        selected = pdml_section(dissect_pdml(
            self.FILE, two_pass=True, dfilter='frame.number in {' + ', '.join(
                str(frame_in(self.SPAN, n)) for n in frames) + '}'), self.SPAN)
        assert set(selected.packets) == set(frames)
        for frame, packet in selected.packets.items():
            for name in (
                    'nvme.cmd.get_logpage.discovery.rcrd',
                    'nvme.cmd.get_logpage.discovery.rcrd.subnqn',
                    'nvme.cmd.get_logpage.discovery.rcrd.trtype',
                    'nvme.cmd.get_logpage.discovery.rcrd.tel',
                    'nvme.window_decode_skipped',
                    'nvme.cmd.identify.ns.nlbaf', 'nvme.cmd.identify.ns.mc',
                    'nvme.cmd.identify.ns.nuse', 'nvme.cmd.identify.ns.lbaf', 'nvme.data'):
                assert [(n.get('show'), n.get('value'), n.get('size')) for n in pdml.fields(packet, name)] == [
                    (n.get('show'), n.get('value'), n.get('size')) for n in pdml.fields(pdml[frame], name)]


def list_invalid(present, num, name, total, header_and_entries, data):
    """The AE / AE Occurrence list check's message."""
    return (f'{present} of {num} {name} entries present; Total Length {total},'
            f' header plus entries {header_and_entries}, list data {data} bytes')


def expert_frames(table, text):
    """Frames whose expert messages contain `text`."""
    return [n for n, row in table.items() if text in row['_ws.expert.message']]


def note_frames(table, text):
    """Frames whose window note (not an expert info) contains `text`."""
    return [n for n, row in table.items() if text in row['nvme.window_decode_skipped']]


SKIP_ANA_COUNT = 'Descriptor count not seen for this command'
SKIP_RAW = 'Structure-specific decode skipped; the bytes are shown raw'


def field_depths(packet, name):
    """The number of enclosing <field> elements of each `name` field:
    siblings share a depth, nested repeats increase it."""
    out = []

    def walk(node, depth):
        for child in node:
            is_field = child.tag == 'field'
            if is_field and child.get('name') == name:
                out.append(depth)
            walk(child, depth + 1 if is_field else depth)
    walk(packet, 0)
    return out


#: The NVMe-MI side is build_shared_decode_pcapng's section, F482-F743.
SHARED_MI = 'nvme-mi-mi-commands.pcapng'
SHARED_MI_SPAN = (482, 743)
#: The native twins are build_shared_decode_native's section, F26-F76.
SHARED_NATIVE = 'nvme-tcp-admin.pcapng'
SHARED_NATIVE_SPAN = (26, 76)


def native_twins(dissect_pdml, two_pass):
    """The native twin frames, keyed from 1 as in build_shared_decode_native."""
    first, last = SHARED_NATIVE_SPAN
    return {n - first + 1: p for n, p in dissect_pdml(SHARED_NATIVE, two_pass=two_pass)
            .packets.items() if first <= n <= last}


#: SECP 00h lengths past the body: a window note, not an expert info.  F46's
#: body is shorter than its header, so none of it is decoded.
SHARED_WINDOW_NOTES = [24, 26, 28, 36, 38, 40, 46]


class TestNvmeMiAdminSharedDecode:
    """Admin policy, windows and SECP 00h lengths, against NVMe/TCP twins."""

    def test_get_features_reserved_runs(self, assert_frames_match):
        """Error Recovery and Reservation Notification Mask completions show Reserved."""
        assert_frames_match(SHARED_MI, at(SHARED_MI_SPAN, [
            (108, 'nvme.cqe.dword0.get_features.erec.rsvd == 0'),
            (188, 'nvme.cqe.dword0.get_features.rsrvn.rsvd1 == 0'),
        ]))

    def test_policy_twins_and_expert_anchors(self, dissect_pdml):
        tree = pdml_section(dissect_pdml(SHARED_MI, two_pass=True), SHARED_MI_SPAN).packets
        # The 26 Set-only prohibited FIDs: each Set is flagged on its opcode
        # (F101/F181 also carry invalid_dlen); their Gets decode silently.
        for frame in range(97, 198, 4):
            opc = pdml_field(tree[frame], 'nvme-mi.admin.opcode')
            assert opc.find(".//field[@name='nvme-mi.admin.prohibited_fid']") is not None, frame
        for frame in range(99, 198, 4):
            assert not tree[frame].findall(".//field[@name='_ws.expert.message']"), frame
        # Optional Storage / prohibited Enclosure is not a blanket prohibition.
        for frame in [201, 203, 207] + list(range(219, 232, 2)) + [245, 247]:
            assert not tree[frame].findall(".//field[@name='_ws.expert.message']"), frame
        for frame, name, position, extent in (
                (75, 'nvme-mi.admin.dlen', 52, 4),
                (233, 'nvme-mi.admin.opcode', 24, 1),
                (239, 'nvme-mi.admin.opcode', 24, 1)):
            node = pdml_field(tree[frame], name)
            assert (int(node.get('pos')), int(node.get('size'))) == (position, extent)
            assert len(node.findall(".//field[@name='_ws.expert.message']")) == 1
        assert pdml_field(tree[233], '_ws.expert.message').get('show') == (
            'Admin opcode is prohibited for both NVMe Storage Devices and'
            " NVMe Enclosures (NVMe-MI 'List of NVMe Admin Commands Supported"
            " using the Out-of-Band Mechanism')")
        assert pdml_field(tree[239], '_ws.expert.message').get('show') == (
            "Reserved or unlisted Admin opcode (NVMe Base 'Opcodes for Admin Commands';"
            " NVMe-MI 'List of NVMe Admin Commands Supported using the Out-of-Band"
            " Mechanism')")
        assert pdml_field(tree[75], '_ws.expert.message').get('show') == (
            'Data Length 8 must equal the 4-byte NVMe Request Data field')
        for frame in (75, 233, 239):
            assert int(pdml_field(tree[frame], '_ws.expert.severity').get('show'), 0) == 0x600000
            assert int(pdml_field(tree[frame], '_ws.expert.group').get('show'), 0) == 0x9000000
        for frame in (211, 213):
            assert pdml_field(pdml_field(tree[frame], 'nvme-mi.admin.opcode'),
                         '_ws.expert.message').get('show') == (
                'Log page is prohibited on NVMe-MI Management Endpoints'
                " (NVMe-MI 'Management Endpoint - Log Page Support')"), frame
        # Response-window offsets never relocate Request Data.
        assert pdml_field(tree[87], 'nvme.set_features.tst.ms') is not None
        assert not tree[67].findall(".//field[@name='nvme.cmd.get_logpage.smart']")

    def test_feature_personality_and_fixed_buffer_contracts(self, dissect_pdml):
        tree = pdml_section(dissect_pdml(SHARED_MI, two_pass=True), SHARED_MI_SPAN).packets
        # PERID00 has no data; PERID01 has Response Data. Preserve the wire
        # selectors, windows and response correlation, including bad windows.
        for frame, fid, perid, offset, length in (
                (249, 0x22, 0, 0, 0), (251, 0x22, 1, 0, 8),
                (253, 0x1f, 0, 252, 4), (255, 0x1f, 0, 256, 4),
                (257, 0x13, 0, 508, 8), (259, 0x16, 0, 512, 4),
                (261, 0x21, 0, 508, 8)):
            request, response = tree[frame], tree[frame+1]
            for name, value in (
                    ('nvme.cmd.get_features.dword10.fid', fid),
                    ('nvme.cmd.get_features.dword10.sel', 0),
                    ('nvme.cmd.dword13', perid),
                    ('nvme-mi.admin.doff', offset),
                    ('nvme-mi.admin.dlen', length)):
                assert int(pdml_field(request, name).get('show'), 0) == value
            assert int(pdml_field(response, 'nvme-mi.response_to').get('show')) == frame_in(
                SHARED_MI_SPAN, frame)
            assert int(pdml_field(response, 'nvme-mi.admin.opcode').get('show'), 0) == 10
            assert int(pdml_field(request, 'nvme-mi.response_in').get('show')) == frame_in(
                SHARED_MI_SPAN, frame + 1)
        # Windows are checked against each Feature's size.
        for frame in (249, 250, 251, 252, 253, 254, 256, 258, 260, 262):
            assert not tree[frame].findall(".//field[@name='_ws.expert.message']"), frame
        get = 'Get Features FID and SEL completion data'
        for frame, message in (
                (255, f'Data Offset 256 is outside the 256-byte {get}'),
                (257, f'Data Offset 508 plus Data Length 8 exceeds the 512-byte {get}'),
                (259, f'Data Offset 512 is outside the 512-byte {get}'),
                (261, f'Data Offset 508 plus Data Length 8 exceeds the 512-byte {get}')):
            assert [n.get('show') for n in tree[frame].findall(
                ".//field[@name='_ws.expert.message']")] == [message], frame
        for frame, size in ((252, 8), (254, 4)):
            data = pdml_field(tree[frame], 'nvme.data')
            assert (int(data.get('pos')), int(data.get('size'))) == (40, size)
            assert data.get('value') == '00' * size
            assert data.get('hide') != 'yes'
        # The decoder recognizes PERID01's two dwords; the partial label stays raw.
        assert pdml_field(tree[252], 'nvme.features.cdp.security_status') is not None
        assert pdml_field(tree[252], 'nvme.features.cdp.security_supported') is not None

    def test_security_lengths_residue_capture_and_native_parity(self, dissect_pdml):
        mi = pdml_section(dissect_pdml(SHARED_MI, two_pass=True), SHARED_MI_SPAN).packets
        native = native_twins(dissect_pdml, two_pass=True)
        skipped = [f+1 for f in SHARED_WINDOW_NOTES]
        for name, expected in (('nvme.security.invalid_length', []),
                               ('nvme.window_decode_skipped', skipped)):
            assert [frame for frame, p in native.items()
                    if p.find(f".//field[@name='{name}']") is not None] == expected
        # A declared length past the body: the bytes present are decoded and
        # the length carries one note.
        for frame, length_field, header in (
                (24, 'list_len', 8), (36, 'cert_len', 4),
                (26, 'list_len', 8), (28, 'list_len', 8),
                (38, 'cert_len', 4), (40, 'cert_len', 4)):
            node = pdml_field(mi[frame], 'nvme.security.info.' + length_field)
            assert node.get('show') == '8'  # never silently rewritten as 4
            assert (int(node.get('pos')), int(node.get('size'))) == (40+header-2, 2)
            assert len(node.findall(".//field[@name='nvme.window_decode_skipped']")) == 1
            assert not node.findall(".//field[@name='_ws.expert.message']")
            assert not mi[frame].findall(".//field[@name='nvme.cmd.security.data']")
            if length_field == 'list_len':
                assert len(mi[frame].findall(
                    ".//field[@name='nvme.security.info.protocol']")) == 4
            else:
                assert pdml_field(mi[frame], 'nvme.security.info.cert_data').get(
                    'value') == '000102ee'
        for frame, offset in ((30, 10), (42, 6)):
            node = pdml_field(mi[frame], 'nvme.security.info.residue')
            assert (int(node.get('pos')), int(node.get('size'))) == (40+offset, 2)
            assert node.get('value') == '02ee'
            assert not node.findall(".//field[@name='_ws.expert.message']")
        for frame in (32, 44):
            assert int(pdml_field(mi[frame], 'frame.cap_len').get('show')) < int(
                pdml_field(mi[frame], 'frame.len').get('show'))
            assert mi[frame].find(".//proto[@name='_ws.short']") is not None
        for tree in (mi, native):
            assert not any(p.findall(".//proto[@name='tcg-storage']") for p in tree.values())
        for frame in (22, 34):
            assert not mi[frame].findall(".//field[@name='_ws.expert.message']")
        leaves = {'nvme.security.info.list_len', 'nvme.security.info.protocol',
                  'nvme.security.info.cert_len', 'nvme.security.info.cert_data',
                  'nvme.security.info.residue', 'nvme.cmd.security.data'}
        for frame in range(22, 51, 2):
            a = [(n.get('name'), n.get('show'), n.get('size'), n.get('value'))
                 for n in mi[frame].iter('field') if n.get('name') in leaves]
            b = [(n.get('name'), n.get('show'), n.get('size'), n.get('value'))
                 for n in native[frame+1].iter('field') if n.get('name') in leaves]
            assert a == b, frame
        for frame in (24, 36):
            # One Note, on the MI layer's Data item -- 12 / 8 bytes carried
            # against the DLEN 16 / 12 selected; the SECP 00h length's
            # window note is not an expert info.
            experts = {c.get('name'): n
                       for n in mi[frame].iter('field') if n.get('name') == '_ws.expert'
                       for c in n if not c.get('name').startswith('_ws.expert.')}
            assert set(experts) == {'nvme-mi.admin.short_response'}
            for node in experts.values():
                assert int(pdml_field(node, '_ws.expert.severity').get('show'), 0) == 0x400000
        for frame in (26, 28, 38, 40, 46):
            assert not mi[frame].findall(".//field[@name='_ws.expert']")
        # Selection after the first pass must preserve lengths and diagnostics.
        selected = pdml_section(dissect_pdml(SHARED_MI, two_pass=True, dfilter=to_capture(
            SHARED_MI_SPAN, 'frame.number == 24')), SHARED_MI_SPAN).packets
        assert ET.tostring(pdml_field(selected[24], 'nvme.security.info')) == ET.tostring(
            pdml_field(mi[24], 'nvme.security.info'))


#: reserved_vectors' section of nvme-mi-types.pcapng.
RESERVED_FILE, RESERVED_SPAN = 'nvme-mi-types.pcapng', (620, 669)


class TestNvmeMiReserved:
    """Nonzero Reserved runs in MI bodies are shown shifted by their mask, without an expert."""

    RUNS = (
        (12, 'nvme-mi.mi.subsys.nnsc_reserved', '0x40'),
        (16, 'nvme-mi.mi.port.prtcap_reserved', '0x01'),
        (18, 'nvme-mi.mi.port.pcie.slsv_reserved', '0x01'),
        (20, 'nvme-mi.mi.port.twprt_reserved', '0x01'),
        (22, 'nvme-mi.mi.port.nvmebm_reserved', '0x01'),
        (24, 'nvme-mi.mi.ctrlinfo.prii_reserved', '0x01'),
        (26, 'nvme-mi.mi.nshds.reserved', '0x0100'),
        (30, 'nvme-mi.mi.chds.cs_reserved', '0x0001'),
        (32, 'nvme-mi.mi.chds.reserved', '0001000000'),   # byte 12 of 15:11
        (34, 'nvme-mi.mi.aes.reserved', '0x0000,0x0001'),
        (35, 'nvme-mi.mi.ae.reserved', '0x0002'),
    )

    def test_reserved_runs(self, fields_table):
        t = section(fields_table(RESERVED_FILE, (
            '_ws.expert', '_ws.malformed.expert', 'nvme-mi.mi.reserved', 'nvme-mi.mi.nmresp',
            'nvme-mi.mi.nmresp_reserved', 'nvme-mi.mi.port.pcie.slsv.gts2p5',
            'nvme-mi.mi.port.pcie.slsv.gts5', 'nvme-mi.mi.port.pcie.slsv.gts8',
            'nvme-mi.mi.port.pcie.slsv.gts16', 'nvme-mi.mi.port.pcie.slsv.gts32',
            'nvme-mi.mi.port.pcie.slsv.gts64', *(f for _, f, _ in self.RUNS))), RESERVED_SPAN)
        assert column(t, '_ws.expert') == {}
        assert column(t, '_ws.malformed.expert') == {}
        for frame, name, value in self.RUNS:
            assert t[frame][name] == value, (frame, name)
        # Figure 67: request bytes 07:05 are published.
        assert [t[1]['nvme-mi.mi.reserved'], t[3]['nvme-mi.mi.reserved']] == ['0x000000', '0x005a00']
        # 5.9 and 5.1.2 reserve NMRESP; 5.2.2 does not.
        assert (t[6]['nvme-mi.mi.nmresp_reserved'], t[8]['nvme-mi.mi.nmresp_reserved']) == (
            '0x000100', '0x000001')
        assert (t[10]['nvme-mi.mi.nmresp'], t[10]['nvme-mi.mi.nmresp_reserved']) == ('0x000001', '')
        # Figure 118 byte 09 is a vector: 0Fh supports 2.5 to 16.0 GT/s.
        assert [t[14][f] for f in (
            'nvme-mi.mi.port.pcie.slsv.gts2p5', 'nvme-mi.mi.port.pcie.slsv.gts5',
            'nvme-mi.mi.port.pcie.slsv.gts8', 'nvme-mi.mi.port.pcie.slsv.gts16',
            'nvme-mi.mi.port.pcie.slsv.gts32', 'nvme-mi.mi.port.pcie.slsv.gts64',
            'nvme-mi.mi.port.pcie.slsv_reserved')] == [
            'True', 'True', 'True', 'True', 'False', 'False', '0x00']


@pytest.fixture(scope='module')
def cross_vectors():
    return runpy.run_path(str(Path(__file__).resolve().parents[2]
                             / 'tools/gen-nvme-mi-test-capture.py'))


class TestNvmeMiCrossLayer:
    VERSION = 'mctp-version-state.pcapng'
    TCG = 'nvme-mi-tcg-cross-layer.pcapng'

    def test_version_dropped_before_assembly(self, assert_frames_match, fields_table):
        cases = [
            (2, 'mctp.version.unsupported && !nvme-mi && !mctp.assembly.restarted'),
            (3, ('mctp.reassembled.length == 72 && mctp.fragment == 1 && mctp.fragment == 3'
                ' && mctp.fragment.count == 2 && nvme-mi.admin.opcode == 6'
                ' && nvme-mi.mic.status == 1 && !_ws.expert')),
            (4, 'nvme-mi.response_to == 3 && nvme-mi.admin.opcode == 6 && !_ws.expert'),
            (5, 'mctp.version.unsupported && !nvme-mi'),
            (6, 'mctp.assembly.orphan && !mctp.reassembled.length && !nvme-mi'),
        ]
        for two_pass in (False, True):
            assert_frames_match(self.VERSION, cases, two_pass=two_pass)
            t = fields_table(self.VERSION, ('_ws.expert',), two_pass=two_pass)
            assert frames_with(t, '_ws.expert') == [2, 5, 6]

    def test_replay_and_reserved_tokens_are_observation_only(
            self, cross_vectors, assert_frames_match, fields_table):
        _, frames = cross_vectors['cross_layer_tcg_vectors']()
        secure = 'tcg-storage.packet.secure_data && !tcg-storage.tok.uid && !_ws.expert'
        plain = 'count(tcg-storage.tok.uid) == 2 && !tcg-storage.packet.secure_data && !_ws.expert'
        # A trusted Success resets the ComID even without a captured request.
        cases = [
            (2, ('tcg-storage.comid_mgmt.stack_reset_result == 0'
                 ' && !_ws.expert')),
            (15, ('nvme-mi.replay_of == 2 && nvme-mi.replay_request == 13'
                 ' && nvme-mi.response_to == 1 && nvme-mi.mic.status == 1'
                 ' && tcg-storage.comid_mgmt.stack_reset_result == 0 && !_ws.expert')),
        ]
        warnings = []
        for name in ('same-subpacket', 'cross-subpacket'):
            invalid = frames[name + '-invalid'][0]
            recovery = frames[name + '-next-packet'][0]
            warnings += [invalid, recovery]
            cases += [
                (invalid, ('tcg-storage.tok.reserved_token && count(tcg-storage.tok.uid) == 4'
                          ' && tcg-storage.tok.uid == 0xff04'
                          ' && count(tcg-storage.tok.host_status) == 2')),
                (frames[name + '-victim-plain'][1], plain),
                (frames[name + '-prior-secure'][1], secure),
                (recovery, ('tcg-storage.tok.reserved_token && count(tcg-storage.packet.seq) == 2'
                           ' && tcg-storage.tok.uid == 0xff04')),
                (frames[name + '-recovery-secure'][1], secure),
            ]
        for two_pass in (False, True):
            assert_frames_match(self.TCG, cases, two_pass=two_pass)
            t = fields_table(self.TCG, ('_ws.expert', 'nvme-mi.mic.status'), two_pass=two_pass)
            assert frames_with(t, '_ws.expert') == warnings
            assert [n for n, v in column(t, 'nvme-mi.mic.status').items() if v == '1'] == list(
                range(1, 68))


class TestNvmeMiTcgFailedSend:
    """A Security Send completed with an error (an NVMe-MI error Response, or
    a CQE status other than success) transferred no data (SIIS 1.20 Table 25)
    and the TPer did not act on it (inferred: Core 2.01 3.3.10.2.1 item 3
    describes the state after an IF-SEND completed without error): its call
    gets no response, and the retry and the next call pair with their own.  So does
    one that an Abort answers with CPAS 01b (aborted before it affected the
    NVM Subsystem, NVMe-MI 'Control Primitives').  So does one whose error
    arrives only in a Replay, the original response never having been seen.
    An Abort answer without a verified MIC undoes nothing."""

    FILE = 'nvme-mi-tcg-failed-send.pcapng'

    def test_pairing(self, cross_vectors, assert_frames_match):
        _, frames = cross_vectors['tcg_failed_send_vectors']()
        scenarios = sorted({name for name, _ in frames if name != 'properties'})
        assert scenarios == ['noseq-abort-nomic-retry', 'noseq-abort-retry',
                             'noseq-cqe-err-no-retry', 'noseq-cqe-err-retry',
                             'noseq-mi-err-retry', 'noseq-replay-retry',
                             'seq-abort-retry', 'seq-cqe-err-retry',
                             'seq-mi-err-retry', 'seq-replay-retry']
        back, forward = [], []
        for name in scenarios:
            failed = frames[(name, 'fail')][0]
            if name == 'noseq-abort-nomic-retry':
                # The Abort answer carries no MIC, so it undoes nothing: the
                # first result still pairs with the aborted call.
                forward.append((failed, ('tcg-storage.response_in == '
                                        f'{frames[(name, "result-a")][1]}')))
                continue
            forward.append((failed, '!tcg-storage.response_in'))
            for call, answer, method in (('retry', 'result-a', 'Get'), ('set', 'result-b', 'Set')):
                if (name, call) not in frames:
                    continue
                request, response = frames[(name, call)][0], frames[(name, answer)][1]
                forward.append((request, (f'tcg-storage.response_in == {response}'
                                          ' && !tcg-storage.data')))
                back.append((response, (f'tcg-storage.request_in == {request}'
                                        f' && tcg-storage.response_to == "Anybody.{method}"')))
        assert_frames_match(self.FILE, back)
        assert_frames_match(self.FILE, back + forward, two_pass=True)


class TestNvmeTcpTcgFailedSend:
    """The same over NVMe/TCP: an Admin Security Send answered by a CapsuleResp
    with an error status (SIIS 1.20 Table 25).  A failure undoes only its own
    Send when two end in one TCP segment."""

    FILE = 'nvme-tcp-tcg-failed-send.pcapng'

    def test_pairing(self, cross_vectors, assert_frames_match):
        _, frames = cross_vectors['tcg_failed_send_tcp_vectors']()
        failed, retry = frames['fail'][0], frames['retry'][0]
        data = frames['result'][0] + 1      # the Receive's C2HData PDU
        back = [(data, (f'tcg-storage.request_in == {retry}'
                       ' && tcg-storage.response_to == "Anybody.Get"'))]
        forward = [(failed, '!tcg-storage.response_in'),
                   (retry, f'tcg-storage.response_in == {data}')]
        # Two Sends end in one segment and the first fails: the second's
        # call still pairs with its response.
        back.append((frames['result2'][0] + 1,
                     (f'tcg-storage.request_in == {frames["pair"][0]}'
                     ' && tcg-storage.response_to == "Anybody.Set"')))
        assert_frames_match(self.FILE, back)
        assert_frames_match(self.FILE, back + forward, two_pass=True)


class TestNvmeTcpTcgFailedRecv:
    """An Admin Security Receive over NVMe/TCP whose C2HData came before a
    CapsuleResp with an error.  The data of a failed command is not the
    TPer's response (Base 2.4 4.2.3; SIIS 1.20 Table 25 transfers none on a
    TPer error), so the calls it took are answered by later data, in order,
    and the stream and SeqNumber it advanced are taken back (Core 2.01
    3.2.3.3.1.2: the host never acted on it).  The first pass dissects the
    data before the error, so the failed data still shows the call it took,
    in both passes.  Nothing is taken back once a later Receive's data has
    taken a call, and a session a host Reserved token closed stays closed."""

    FILE = 'nvme-tcp-tcg-failed-recv.pcapng'

    def test_pairing(self, cross_vectors, assert_frames_match):
        _, frames = cross_vectors['tcg_failed_recv_tcp_vectors']()

        def request(name, step='get'):
            return frames[(name, step)][0]

        def data(name, step):
            return frames[(name, step)][0] + 1      # the Receive's C2HData PDU

        def answers(response, call, method='Get'):
            return (response, (f'tcg-storage.request_in == {call}'
                               f' && tcg-storage.response_to == "Locking_GlobalRange.{method}"'))

        def unpaired(response):
            return (response, ('!tcg-storage.request_in && !tcg-storage.response_to'
                               ' && _ws.col.info contains "Status: NOT_AUTHORIZED"'))

        get = request('single')
        back = [answers(data('single', 'failed'), get),
                (frames[('single', 'failed')][1], 'nvme.cqe.status.sc == 0x04'),
                answers(data('single', 'result'), get)]
        forward = [(get, f'tcg-storage.response_in == {data("single", "result")}')]
        get, set_ = request('two-results'), request('two-results', 'set')
        back += [answers(data('two-results', 'result-get'), get),
                 answers(data('two-results', 'result-set'), set_, 'Set')]
        forward += [(get, f'tcg-storage.response_in == {data("two-results", "result-get")}'),
                    (set_, f'tcg-storage.response_in == {data("two-results", "result-set")}')]
        # The next result is read from the stream as it was before the cut.
        get = request('cut-stream')
        back += [answers(data('cut-stream', 'result'), get),
                 (data('cut-stream', 'result'), '!tcg-storage.tok.delimiter')]
        # The result sent again with the failed data's SeqNumber is acted on.
        get = request('numbered')
        back += [answers(data('numbered', 'result'), get),
                 (data('numbered', 'result'), '!(_ws.col.info contains "previously acted-on")')]
        # A second Receive's data took the next call before the first failed.
        get_a, get_b = request('interleaved', 'get-a'), request('interleaved', 'get-b')
        first = frames[('interleaved', 'receives')][0]
        back += [answers(first + 2, get_a), answers(first + 3, get_b),
                 unpaired(data('interleaved', 'result'))]
        forward += [(get_a, f'tcg-storage.response_in == {first + 2}'),
                    (get_b, f'tcg-storage.response_in == {first + 3}')]
        # The Reserved token keeps the Set out of the queue.
        get, set_ = request('reserved-token'), request('reserved-token', 'set')
        back += [answers(data('reserved-token', 'result'), get),
                 (set_, '_ws.col.info contains "session aborted after a reserved token"'),
                 unpaired(data('reserved-token', 'extra'))]
        forward += [(get, f'tcg-storage.response_in == {data("reserved-token", "result")}'),
                    (set_, '!tcg-storage.response_in')]
        assert_frames_match(self.FILE, back)
        assert_frames_match(self.FILE, back + forward, two_pass=True)


class TestNvmeMiAdminCompletions:
    """Admin completion Dword 0, Identify flags and superseded Control Primitives."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 4

    NS_FLAGS = (
        ('nvme.cmd.identify.ns.nsfeat.thinp', 'True'), ('nvme.cmd.identify.ns.nsfeat.nsabp', 'True'),
        ('nvme.cmd.identify.ns.nsfeat.dae', 'True'), ('nvme.cmd.identify.ns.nsfeat.uidreuse', 'True'),
        ('nvme.cmd.identify.ns.nsfeat.optperf', '0x01'), ('nvme.cmd.identify.ns.nsfeat.mam', 'False'),
        ('nvme.cmd.identify.ns.nsfeat.optrperf', 'True'), ('nvme.cmd.identify.ns.flbas.fidxl', '3'),
        ('nvme.cmd.identify.ns.flbas.mtelba', 'True'), ('nvme.cmd.identify.ns.flbas.fidxu', '2'),
        ('nvme.cmd.identify.ns.flbas.rsvd', '0x00'), ('nvme.cmd.identify.ns.mc.mtelbas', 'True'),
        ('nvme.cmd.identify.ns.mc.mtsbs', 'True'), ('nvme.cmd.identify.ns.mc.rsvd', '0x00'),
        ('nvme.cmd.identify.ns.dpc.pit1s', 'True'), ('nvme.cmd.identify.ns.dpc.pit2s', 'True'),
        ('nvme.cmd.identify.ns.dpc.pit3s', 'True'), ('nvme.cmd.identify.ns.dpc.piifb', 'True'),
        ('nvme.cmd.identify.ns.dpc.piilb', 'True'), ('nvme.cmd.identify.ns.dpc.rsvd', '0x00'),
        ('nvme.cmd.identify.ns.dps.pit', '0x01'), ('nvme.cmd.identify.ns.dps.pip', 'True'),
        ('nvme.cmd.identify.ns.dps.rsvd', '0x00'), ('nvme.cmd.identify.ns.nmic.shrns', 'True'),
        ('nvme.cmd.identify.ns.nmic.disns', 'False'), ('nvme.cmd.identify.ns.nmic.rsvd', '0x00'),
        ('nvme.cmd.identify.ns.rescap.ptpls', 'True'), ('nvme.cmd.identify.ns.rescap.wes', 'True'),
        ('nvme.cmd.identify.ns.rescap.eas', 'True'), ('nvme.cmd.identify.ns.rescap.weros', 'True'),
        ('nvme.cmd.identify.ns.rescap.earos', 'True'), ('nvme.cmd.identify.ns.rescap.wears', 'True'),
        ('nvme.cmd.identify.ns.rescap.eaars', 'True'), ('nvme.cmd.identify.ns.rescap.ieks', 'True'),
        ('nvme.cmd.identify.ns.fpi.rfnvm', '25'), ('nvme.cmd.identify.ns.fpi.fpis', 'True'),
        ('nvme.cmd.identify.ns.nsattr.cwp', 'True'), ('nvme.cmd.identify.ns.nsattr.rsvd', '0x00'),
    )

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            # The parents keep their values and filter names.
            (10, ('nvme.cmd.identify.ns.nsfeat == 0x9f && nvme.cmd.identify.ns.flbas == 0x53'
                  ' && nvme.cmd.identify.ns.dps == 0x09 && nvme.cmd.identify.ns.nsattr == 0x01')),
            (15, 'nvme-mi.control.mes.bpopl == 0'),
            # An answer after the slot was emptied still pairs by TAG, late.
            (24, ('nvme-mi.response_to == 21 && nvme-mi.late_control_response'
                  ' && !nvme-mi.control.tag_mismatch')),
        ]), two_pass=True)

    def test_field_values(self, fields_table):
        t = section(fields_table(self.FILE, (
            '_ws.malformed.expert', '_ws.col.info', 'nvme-mi.admin.opcode', 'nvme.cqe.dword0',
            'nvme.cqe.dword0.fw_commit', 'nvme.cqe.dword0.fw_commit.mefwo',
            'nvme.cqe.dword0.fw_commit.asqfwo', 'nvme.cqe.dword0.fw_commit.rsvd',
            'nvme.features.measurement.smtr', 'nvme.features.measurement.pmgn',
            'nvme.features.measurement.pme', 'nvme.cmd.identify.ns.nsfeat',
            'nvme.cmd.identify.ns.flbas', 'nvme.cmd.identify.ns.dpc',
            'nvme.cmd.identify.ns.rescap', *(f for f, _ in self.NS_FLAGS))), self.SPAN)

        def rows(where, *names):
            return {n: [r[f] for f in names] for n, r in t.items() if r[where]}

        assert column(t, '_ws.malformed.expert') == {}
        assert rows('nvme.cqe.dword0.fw_commit', 'nvme.cqe.dword0.fw_commit.mefwo',
                    'nvme.cqe.dword0.fw_commit.asqfwo', 'nvme.cqe.dword0.fw_commit.rsvd') == {
            2: ['True', 'False', '0x00000000'], 4: ['False', 'True', '0x00000000']}
        assert rows('nvme.features.measurement.smtr', 'nvme.features.measurement.smtr',
                    'nvme.features.measurement.pmgn', 'nvme.features.measurement.pme') == {
            6: ['18', '52', 'True']}
        assert [n for n, r in t.items() if r['nvme.cqe.dword0'] and r['nvme-mi.admin.opcode']
                and int(r['nvme-mi.admin.opcode'], 0) == 0x09] == [6, 8]
        assert {f: t[10][f] for f, _ in self.NS_FLAGS} == dict(self.NS_FLAGS)
        # F20's window is bytes 35:28: DPC to FPI, nothing before byte 28.
        assert [t[20][f] for f in (
            'nvme.cmd.identify.ns.nsfeat', 'nvme.cmd.identify.ns.flbas', 'nvme.cmd.identify.ns.dpc',
            'nvme.cmd.identify.ns.dps.pit', 'nvme.cmd.identify.ns.nmic.shrns',
            'nvme.cmd.identify.ns.rescap', 'nvme.cmd.identify.ns.fpi.rfnvm')] == [
            '', '', '0x1f', '0x01', 'True', '0xff', '25']
        assert t[11]['_ws.col.info'].endswith('(Identify) Namespace (Allocated NSID)')

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_superseded_control_primitives(self, fields_table, two_pass):
        t = section(fields_table(self.FILE, ('nvme-mi.control', 'nvme-mi.response_to', 'nvme-mi.response_in',
                                     'nvme-mi.late_control_response',
                                     'nvme-mi.control.tag_mismatch'), two_pass=two_pass), self.SPAN)
        links = {13: ('', '15'), 14: ('', '16'), 15: ('13', ''), 16: ('14', ''), 17: ('', ''),
                 18: ('', ''), 21: ('', '24'), 22: ('', '23'), 23: ('22', ''), 24: ('21', '')}
        if not two_pass:
            # Response In needs the later response.
            links = {n: (to, '') for n, (to, _) in links.items()}
        assert {n: (r['nvme-mi.response_to'], r['nvme-mi.response_in'])
                for n, r in t.items() if r['nvme-mi.control']} == links
        assert list(column(t, 'nvme-mi.late_control_response')) == [15, 24]
        assert list(column(t, 'nvme-mi.control.tag_mismatch')) == [18]


class TestNvmeMiAdminSelectors:
    """MI-allowed Admin commands (NVMe-MI 2.2 Figure 137): selector-dependent
    fields, CQE Dword 0 and Command Specific Status Codes per command
    (NVMe Base 2.4 Figure 104, NVM Command Set 1.3 Figure 19)."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 5

    FIELDS = (
        'nvme.cmd.ns_mgmt.sel', 'nvme.cmd.ns_mgmt.csi', 'nvme.cmd.ns_attach.sel',
        'nvme.cmd.virt_mgmt.act', 'nvme.cmd.virt_mgmt.rt', 'nvme.cmd.cap_mgmt.oper',
        'nvme.cmd.cap_mgmt.capacity', 'nvme.cmd.get_lba_status.mndw',
        'nvme.cmd.get_lba_status.atype', 'nvme.cmd.self_test.dstp', 'nvme.cmd.export.recv_sel',
        'nvme.cmd.export.ra', 'nvme.cmd.dword10', 'nvme.cmd.dword11', 'nvme.cmd.dword12',
        'nvme.cmd.dword13', 'nvme.cmd.dword15', 'nvme.cqe.dword0', 'nvme.cqe.dword0.ns_mgmt.nsid',
        'nvme.cqe.dword0.cap_mgmt.celid', 'nvme.cqe.dword0.virt_mgmt.nrm',
        'nvme.cqe.status.sc', 'nvme.cqe.status.sc.undefined_for_cmd')

    @pytest.fixture
    def table(self, fields_table):
        return section(fields_table(self.FILE, ('_ws.malformed.expert', *self.FIELDS)), self.SPAN)

    def test_decode(self, assert_frames_match):
        assert_frames_match(self.FILE, at(self.SPAN, [
            (1, 'nvme.cmd.ns_mgmt.sel == 0 && nvme.cmd.ns_mgmt.csi == 2 && !nvme.cmd.dword11'),
            (2, 'nvme.cqe.dword0.ns_mgmt.nsid == 5 && !nvme.cqe.dword0'),
            (3, ('nvme.cmd.ns_mgmt.sel == 1 && !nvme.cmd.ns_mgmt.csi'
                ' && nvme.cmd.dword11 == 0x02000000')),
            (4, 'nvme.cqe.dword0 == 5 && !nvme.cqe.dword0.ns_mgmt.nsid'),
            (11, ('nvme.cmd.virt_mgmt.act == 8 && nvme.cmd.virt_mgmt.rt == 1'
                 ' && nvme.cmd.virt_mgmt.cntlid == 0x1234 && nvme.cmd.virt_mgmt.nr == 0x5678'
                 ' && !nvme.cmd.dword10 && !nvme.cmd.dword11 && nvme.cmd.dword12 == 0')),
            (12, 'nvme.cqe.dword0.virt_mgmt.nrm == 16'),
            (14, 'nvme.cqe.dword0 == 0x10 && !nvme.cqe.dword0.virt_mgmt'),
            (17, ('nvme.cmd.cap_mgmt.oper == 3 && nvme.cmd.cap_mgmt.elid == 7'
                 ' && nvme.cmd.cap_mgmt.capacity == 0x1122334455667788'
                 ' && !nvme.cmd.dword11 && !nvme.cmd.dword12')),
            (18, 'nvme.cqe.dword0.cap_mgmt.celid == 9'),
            (19, '!nvme.cmd.cap_mgmt.capacity && nvme.cmd.dword11 == 0x55667788'),
            (20, 'nvme.cqe.dword0 == 9 && !nvme.cqe.dword0.cap_mgmt'),
            # A failed Create returns no Created Element Identifier.
            (24, 'nvme.cqe.dword0 == 9 && !nvme.cqe.dword0.cap_mgmt'),
            (25, ('nvme.cmd.get_lba_status.slba == 0x1122334455667788'
                 ' && nvme.cmd.get_lba_status.mndw == 0 && nvme.cmd.get_lba_status.atype == 2'
                 ' && nvme.cmd.get_lba_status.rl == 16 && !nvme.cmd.dword10'
                 ' && !nvme.cmd.dword13 && nvme.cmd.dword14 == 0')),
            (29, 'nvme.cmd.self_test.dstp == 0xdeadbeef && !nvme.cmd.dword15'),
            (31, '!nvme.cmd.self_test.dstp && nvme.cmd.dword15 == 0x11'),
            (33, 'nvme.cmd.export.recv_sel == 0 && nvme.cmd.export.ra == 1'),
            (35, ('nvme.cmd.export.recv_sel == 1 && !nvme.cmd.export.ra'
                 ' && nvme.cmd.export.rsvd0 == 1')),
            (37, ('nvme.cmd.export.recv_sel == 0xc5 && !nvme.cmd.export.ra'
                 ' && nvme.cmd.export.mos == 0 && nvme.cmd.export.mose == 0')),
        ]), two_pass=True)

    def test_status_codes(self, table):
        assert column(table, '_ws.malformed.expert') == {}
        sc = {n: r['nvme.cqe.status.sc'] for n, r in table.items()
              if r['nvme.cqe.status.sc'] not in ('', '0x0000')}
        assert sc == {8: '0x001a', 16: '0x0021', 22: '0x0026', 24: '0x002d', 32: '0x001d',
                      40: '0x0009', 42: '0x0009', 44: '0x0082', 46: '0x0082', 48: '0x003c',
                      50: '0x003c', 52: '0x0070', 54: '0x0050', 56: '0x0009',
                      62: '0x0001', 64: '0x00ff', 66: '0x0002'}
        # 09h on Identify, 82h and 3Ch on Sanitize; never Directive Specific
        # (70h), Reserved (50h), a vendor specific opcode or Generic status.
        assert list(column(table, 'nvme.cqe.status.sc.undefined_for_cmd')) == [42, 46, 50]

    def test_security_compliance_header(self, assert_frames_match):
        # SECP 00h SPSP 0002h (SPC-5 Security Compliance Information): the
        # 4-byte big-endian length, descriptors raw; SPSP 0003h stays opaque.
        assert_frames_match('nvme-mi-security.pcapng', [
            (24, ('nvme.security.info.compliance_len == 12'
                 ' && nvme.security.info.compliance_desc == 00:01:00:00:00:00:00:04:10:11:12:13'
                 ' && !nvme.security.info.residue && !nvme.cmd.security.data && !_ws.expert')),
        ], two_pass=True)
        assert_frames_match(self.FILE, at(self.SPAN, [
            (58, 'nvme.cmd.security.data && !nvme.security.info'),
        ]), two_pass=True)


class TestNvmeMiStatusAttribution:
    """Command Specific Status codes that NVMe Base 2.4 requires of a command
    outside Figure 104's column: Virtualization Management 38h (Figure 587,
    ACT 9h), Manage Exported NVM Subsystem Send 1Fh (section 5.2.19.1.5) and
    Get Log Page 90h, Discover Restart (Figure 106; NVMe-MI 2.2 Figure 144
    allows the Discovery log pages).  91h stays a fabric value, and the
    controls keep the "not defined" warning."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 9
    RESPONSES = range(2, 15, 2)
    ERR = 'Command completed with an error status'
    BASE = "NVMe Base 'Status Code - Command Specific Status Values'"
    IO = ("NVMe Base 'Status Code - Command Specific Status Values,"
          " I/O Command Set Specific'")
    SC: ClassVar = {
        2: '0x38 (Not Enough Resources)',
        4: '0x1f (Invalid Controller Identifier)',
        6: '0x1f (Invalid Controller Identifier)',
        8: ('0x1b (Undefined for Manage Exported NVM Subsystem Send;'
            ' Thin Provisioning Not Supported for other commands)'),
        10: '0x90 (Discover Restart)',
        12: ('0x91 (Undefined for Get Log Page;'
             ' Maximum Memory Ranges Exceeded for other commands)'),
        14: '0x90 (Undefined for Identify; Invalid Program Type for other commands)',
    }

    def test_experts(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)

        def undefined(sc, name, cmd, figure):
            return f'Command Specific Status {sc} ({name}) is not defined for {cmd} ({figure})'

        expected = {n: [self.ERR] for n in self.RESPONSES}
        expected[8].append(undefined('1Bh', 'Thin Provisioning Not Supported',
                                     'Manage Exported NVM Subsystem Send', self.BASE))
        expected[12].append(undefined('91h', 'Maximum Memory Ranges Exceeded',
                                      'Get Log Page', self.IO))
        expected[14].append(undefined('90h', 'Invalid Program Type', 'Identify', self.IO))
        assert {n: p.experts(n) for n in self.RESPONSES} == expected
        # The requests are well formed.
        assert {n: p.experts(n - 1) for n in self.RESPONSES} == {
            n: [] for n in self.RESPONSES}


class TestNvmeMiIdentifyLabels:
    """Identify labels of NVMe Base 2.4: the Reserved CNS values (Figure 336);
    Reserved CNTRLTYPE, SRS, VSRS and APW values (Figures 338, 339, 740); the
    0h and FFh sentinels of Figures 338 and 340; and the Ports List, whose
    entries Figure 363 numbers from 1."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 7
    ID = 'nvme.cmd.identify.'
    C = 'nvme.cmd.identify.ctrl.'

    def test_reserved_enumerations(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        c = self.C
        assert [p.label(n, c + 'cntrltype') for n in (10, 12, 14)] == [
            'Reserved (0x04)', 'Reserved (0xff)', 'Reserved (not reported) (0x00)']
        assert [p.label(n, c + 'ipmsr.srs') for n in (10, 12)] == [
            'Reserved (0x06)', 'Reserved (0xff)']
        assert [p.label(10, c + f'vsen{i}.vsrs') for i in (1, 2)] == [
            'Reserved (0x07)', 'Not reported (0x00)']
        assert p.label(12, c + 'vsen2.vsrs') == 'Reserved (0xff)'
        for name in ('mntmt', 'mxtmt'):
            assert p.shownames(10, c + name)[0].endswith(
                ': 0 (not reported, or feature not supported)')
        # The first APW is PSD0's.
        assert [p.label(n, c + 'psds.psd.apw') for n in (10, 12, 14)] == [
            'Reserved (0x5)', 'Reserved (0x7)', 'No Workload (0x0)']

    def test_sentinels(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        c = self.C
        names = ('nssl', 'mtfa', 'hmpre', 'fwug', 'kas', 'mptfawr', 'cqt', 'rhiri', 'hirt',
                 'psds.psd.enlat', 'psds.psd.exlat')
        assert {n: p.label(10, c + n) for n in names} == {
            'nssl': '0 (not reported)',
            'mtfa': '0 (undefined)',
            'hmpre': '0x0 (Host Memory Buffer not supported)',
            'fwug': '0 (no granularity information)',
            'kas': '0 (Keep Alive Timer not supported)',
            'mptfawr': '0 (no time estimate reported)',
            'cqt': '0 (not reported)',
            'rhiri': '0 (not reported)',
            'hirt': '0 (not reported)',
            'psds.psd.enlat': '0 (not reported)',
            'psds.psd.exlat': '0 (not reported)'}
        # Non-zero values keep their units.
        assert {n: p.label(12, c + n) for n in names} == {
            'nssl': '1\u00b5s',
            'mtfa': '50 (5000 ms)',
            'hmpre': '0x2000 (33554432 bytes)',
            'fwug': '2 (8 KiB)',
            'kas': '10 (1000 ms granularity)',
            'mptfawr': '25 (2500 ms)',
            'cqt': '1ms',
            'rhiri': '1 day',
            'hirt': '1min',
            'psds.psd.enlat': '1 microsecond',
            'psds.psd.exlat': '2 microseconds'}
        assert p.shownames(14, c + 'fwug') == [
            'Firmware Update Granularity (FWUG): 255 (no restriction)']
        assert p.shownames(14, c + 'kas') == [
            'Keep Alive Support (KAS): 0 (Keep Alive Timer not supported)']
        assert p.values(12, c + 'fwug') == [2]
        assert p.values(12, c + 'kas') == [10]
        # 0h is a real value here: no retry delay, any amount up to HMPRE.
        assert p.label(10, c + 'crdt1') == '0 (0 ms)'
        assert p.label(10, c + 'hmmin') == '0x0 (0 bytes)'
        for n in (10, 12, 14):
            assert not p.experts(n), n


class TestNvmeMiEdgeCases:
    """Edge cases of CP effects, pairing windows, DLEN and MI field values."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 12

    REPLAYS: ClassVar = {5: 2, 10: 7, 15: 12, 30: 27}
    ANA = ('nvme.cmd.get_logpage.ana.grp', 'nvme.cmd.get_logpage.ana.grp.id',
           'nvme.cmd.get_logpage.ana.grp.nns', 'nvme.cmd.get_logpage.ana.grp.chcnt',
           'nvme.cmd.get_logpage.ana.grp.anasa.anas', 'nvme.cmd.get_logpage.ana.grp.rsvd',
           'nvme.cmd.get_logpage.ana.grp.nsid')
    VPD = ('nvme-mi.mi.vpd.pciels.gts64', 'nvme-mi.mi.vpd.pciels.gts32', 'nvme-mi.mi.vpd.rccap.rcs',
           'nvme-mi.mi.vpd.rccap.crcs', 'nvme-mi.mi.vpd.mctps.mctppcievs',
           'nvme-mi.mi.vpd.addri.twaddr', 'nvme-mi.mi.vpd.addri.arpc', 'nvme-mi.mi.vpd.twcap.rst',
           'nvme-mi.mi.vpd.twcap.m2was', 'nvme-mi.mi.vpd.twcap.i3cs', 'nvme-mi.mi.vpd.twcap.ffr',
           'nvme-mi.mi.vpd.twcap.pecs', 'nvme-mi.mi.vpd.twcap.mspd', 'nvme-mi.mi.vpd.rsvd',
           'nvme-mi.mi.vpd.saddri', 'nvme-mi.mi.vpd.saddri.saddr')
    FRU = ('nvme-mi.mi.vpd.addri.twaddr', 'nvme-mi.mi.vpd.addri.arpc', 'nvme-mi.mi.vpd.twcap.rst',
           'nvme-mi.mi.vpd.twcap.i2cwa', 'nvme-mi.mi.vpd.twcap.bfcs', 'nvme-mi.mi.vpd.twcap.mspd',
           'nvme-mi.mi.vpd.mfids')
    PIA = ('nvme-mi.mi.vpd.pia.ipmiver', 'nvme-mi.mi.vpd.pia.palen', 'nvme-mi.mi.vpd.pia.lcode',
           'nvme-mi.mi.vpd.pia.mname', 'nvme-mi.mi.vpd.pia.pname', 'nvme-mi.mi.vpd.pia.ppmn',
           'nvme-mi.mi.vpd.pia.pver', 'nvme-mi.mi.vpd.pia.psn', 'nvme-mi.mi.vpd.pia.at',
           'nvme-mi.mi.vpd.pia.cpia', 'nvme-mi.mi.vpd.pia.pichk', 'nvme-mi.mi.vpd.rti')
    IDENTIFY = ('nvme.window.partial', 'nvme.data', 'nvme.cmd.identify.cs_ind_ns.anagrpid',
                'nvme.cmd.identify.cs_ind_ns.rgrpid', 'nvme.cmd.identify.cs_ind_ns.rsvd2',
                'nvme.cmd.identify.nslist.nsid', 'nvme.cmd.identify.iocsc')
    TOO_SHORT = ("NVMe-MI message is shorter than the four-byte NVMe-MI Message Header, so it"
                 " cannot be a complete NVMe-MI Message (NVMe-MI 'NVMe-MI Message Fields')")

    def table(self, fields_table, two_pass=False, prefs=None):
        return section(fields_table(self.FILE, (
            'frame.protocols', '_ws.col.info', '_ws.expert.message', '_ws.malformed',
            'nvme-mi.replay_of', 'nvme-mi.response_to', 'nvme-mi.response_in',
            'nvme-mi.duplicate_mpr', 'nvme-mi.req_superseded', 'nvme-mi.status', 'nvme-mi.pel.byte',
            'nvme-mi.pel.bit', 'nvme-mi.reserved_type', 'nvme-mi.late_control_response',
            'nvme-mi.control.orphan_response', 'nvme-mi.control.opcode', 'nvme.data.wrong_direction',
            'nvme-mi.admin.data_excess', 'nvme.cqe.dword0', 'nvme.cqe.dword0.fw_commit.asqfwo',
            'nvme.cqe.dword0.fw_commit.mefwo', 'nvme.cmd.set_features.dword11.tt.tmpsel',
            'nvme.cmd.get_features.dword11.tt.tmpsel',
            'nvme-mi.mi.aeosi.cwv', 'nvme-mi.mi.nshds.sw.taut', 'nvme-mi.mi.nshds.sw.st',
            'nvme-mi.mi.nshds.sw_reserved', 'nvme-mi.mi.vpd.raw', 'nvme-mi.mi.vpd.bad_checksum', *self.ANA, *self.VPD,
            'nvme-mi.mi.vpd.twcap.i2cwa', 'nvme-mi.mi.vpd.twcap.bfcs', 'nvme-mi.mi.vpd.mfids',
            *self.PIA, *self.IDENTIFY), two_pass=two_pass, prefs=prefs), self.SPAN)

    def test_decode(self, assert_frames_match):
        # Too short for a header: still nvme-mi, nothing invented.
        assert_frames_match(self.FILE, at(self.SPAN, [
            (n, 'nvme-mi.too_short && !nvme-mi.mctp-mt && !nvme-mi.type') for n in (54, 55)]))

    @pytest.mark.parametrize('prefs', [None, {'nvme-mi.check_mic': 'FALSE'}],
                             ids=['default', 'check_mic_off'])
    def test_control_effects_without_a_verified_mic(self, fields_table, prefs):
        """A CP's effect follows from its Success response, not from a verified MIC."""
        t = self.table(fields_table, True, prefs)
        assert {n: int(v) for n, v in column(t, 'nvme-mi.replay_of').items()} == self.REPLAYS
        assert [t[15]['nvme-mi.response_to'], t[30]['nvme-mi.response_to']] == ['11', '26']
        assert column(t, 'nvme-mi.duplicate_mpr') == {}
        assert list(column(t, 'nvme-mi.req_superseded')) == ([] if prefs else [24])
        # A reserved-NMIMT request with IC 0 is answered and its echo's STATUS
        # decodes (4.1.2); only the request is Reserved, and no link is made.
        assert {n: [t[n][f] for f in ('nvme-mi.status', 'nvme-mi.pel.byte', 'nvme-mi.pel.bit',
                                      'nvme-mi.response_to', 'nvme-mi.response_in')]
                for n in (42, 43)} == {42: ['', '', '', '', ''], 43: ['0x04', '1', '3', '', '']}
        assert list(column(t, 'nvme-mi.reserved_type')) == [42]

    @pytest.mark.parametrize('two_pass', [False, True])
    def test_control_pairing_and_windows(self, fields_table, two_pass):
        t = self.table(fields_table, two_pass)
        # A Replay re-decodes the same ANA window (Figures 227/228).
        for original, replay in ((2, 5), (7, 10)):
            assert [t[original][f] for f in self.ANA] == [t[replay][f] for f in self.ANA]
        for n in (2, 7):
            assert [t[n][f] for f in self.ANA[1:5]] == ['0x00000001', '2', '7', '0x01']
            assert t[n]['nvme.cmd.get_logpage.ana.grp.nsid'] == ''
        # Unable to Abort pairs with the nearest unanswered Abort, never a
        # non-Abort slot; a superseded answer may arrive after the newest.
        assert {n: (t[n]['nvme-mi.response_to'], t[n]['nvme-mi.control.opcode'])
                for n in (34, 35, 37, 38, 41, 46, 47, 50, 51, 52, 53)} == {
            34: ('32', '0x02'), 35: ('33', '0x03'), 37: ('', '0x03'), 38: ('36', '0x03'),
            41: ('40', '0x02'), 46: ('45', '0x03'), 47: ('44', '0x02'), 50: ('49', '0x03'),
            51: ('48', '0x03'), 52: ('', ''), 53: ('', '')}
        assert list(column(t, 'nvme-mi.late_control_response')) == [34, 47, 51]
        assert list(column(t, 'nvme-mi.control.orphan_response')) == [52, 53]
        if two_pass:
            assert {n: t[n]['nvme-mi.response_in'] for n in (32, 33, 36, 39, 40, 44, 45, 48, 49)} == {
                32: '34', 33: '35', 36: '38', 39: '', 40: '41', 44: '47', 45: '46', 48: '51',
                49: '50'}
        # Bytes travelling the wrong way are refused and stay visible.
        assert list(column(t, 'nvme.data.wrong_direction')) == [59, 60]
        # Set Features / Firmware Download (data transfer 01b) return no data
        # to the host (Base 2.4 Figure 92): flagged, left raw, not excess.
        assert {n: (t[n]['_ws.expert.message'], t[n]['nvme-mi.admin.data_excess'])
                for n in (62, 64, 66)} == {
            n: ((f'NVMe Response Data is {size} bytes for an opcode whose data'
                ' transfer bits 1:0 (01b) return no data'), '')
            for n, size in ((62, 8), (64, 8), (66, 20))}
        # Figure 186 Dword 0 on success (MEFWO) and abort (ASQFWO).
        assert {n: [t[n][f] for f in ('nvme.cqe.dword0', 'nvme.cqe.dword0.fw_commit.asqfwo',
                                      'nvme.cqe.dword0.fw_commit.mefwo')] for n in (76, 78)} == {
            76: ['', 'False', 'True'], 78: ['', 'True', 'False']}

    def test_field_values(self, fields_table):
        t = self.table(fields_table)

        def row(frame, *names):
            return [t[frame][f] for f in names]

        # A message shorter than the header is still shown and diagnosed.
        for n, length in ((54, 3), (55, 1)):
            assert row(n, 'frame.protocols', '_ws.col.info', '_ws.expert.message') == [
                'sll:mctp:nvme-mi', f'Bogus length {length}, minimum 4', self.TOO_SHORT]
        assert list(column(t, '_ws.malformed')) == [54, 55]
        # DLEN is checked against the Request Data carried (Figure 139), then
        # against the size the command dwords define (MI 2.2 Figure 139).
        assert [t[n]['_ws.expert.message'] for n in (56, 57, 58)] == [
            ('Data Length 16 does not equal the 8 bytes of NVMe Request Data the'
            ' Set Features FID requires'),
            ('Data Length 8 does not equal the 16 bytes of NVMe Request Data'
            ' the Firmware Image Download NUMD requires'),
            'Data Length 16 must equal the 8-byte NVMe Request Data field']
        # Security Receive moves data controller to host only (Figure 142).
        assert t[59]['_ws.expert.message'] == (
            "Command is not defined to transfer NVMe Request Data (NVMe-MI 'NVMe Admin"
            " Command Request Description'),"
            'Host-to-controller data for Security Receive, which defines data in the'
            ' controller-to-host direction only; no response-side field is decoded from it')
        # Get/Set Features name their Feature in Info (OCP NVMe-MI-13).
        assert [t[n]['_ws.col.info'] for n in (56, 61, 62, 70)] == [
            'NVMe-MI NVMe Admin Command Request (Set Features) Timestamp',
            'NVMe-MI NVMe Admin Command Request (Set Features) Timestamp',
            'NVMe-MI NVMe Admin Command Response (Set Features)',
            'NVMe-MI NVMe Admin Command Request (Get Features) Power Management']
        # Get and Set TMPSEL filter apart (Figure 470).
        for op, want in (('get', {71: 0xf, 72: 0x9}), ('set', {73: 0xf, 74: 0xe})):
            assert {n: int(v, 0) for n, v in column(
                t, f'nvme.cmd.{op}_features.dword11.tt.tmpsel').items() if 71 <= n <= 74} == want
        # CWV is the inverted Critical Warning (Figures 65/105).
        assert row(82, 'nvme-mi.mi.aeosi.cwv', 'nvme-mi.mi.nshds.sw.taut',
                   'nvme-mi.mi.nshds.sw.st') == ['0xfd', 'False', 'True']
        assert t[82]['nvme-mi.mi.nshds.sw_reserved'] == 'True'
        # MultiRecord bit vectors: the 0Ch record, then the NVM Subsystem port;
        # TWCAP: the NVM Subsystem (51h), then the Mux (C2h).  Byte 03 is SADDRI
        # on the NVM Subsystem (3Ah, Figure 194) and TWADDRI on the Mux (E9h).
        assert row(84, *self.VPD) == [
            'False,False', 'True,True', 'False,False', 'True,True', 'True,True', '0x74',
            'False,True', 'False', '2', 'True', 'True', 'True', '1,2', '000000000000,00',
            '0x3a', '0x1d']
        # FRU Information Device: REV 1h and 0h decode, REV 2h stays raw.
        assert t[86]['nvme-mi.mi.vpd.raw'] == '00,a6e109'
        assert row(86, *self.FRU) == ['0x53,0x52', 'False,False', 'True,False', 'True,False',
                                      'True,False', '1,0', '9,8']
        # Identify windows render each byte once: a field, or raw.
        assert {n: row(n, *self.IDENTIFY) for n in (88, 90, 92, 94, 96, 98)} == {
            88: ['', '', '0x00000007', '0x00000003', '0000000000000000', '', ''],
            90: ['', '', '0x00000007', '0x00000003', '0000000000000000', '', ''],
            92: ['0000,0300', '', '', '', '', '', ''],
            94: ['', '0000000000000000', '', '', '', '0x00000001,0x00000003', ''],
            96: ['', '0000000000000000', '', '', '', '0x00000001,0x00000003', ''],
            98: ['04050607,10111213', '', '', '', '', '', '0x0f0e0d0c0b0a0908']}
        # The Product Info Area (8.2.2, IPMI FRU format, Figure 174).
        assert [t[100]['nvme-mi.mi.vpd.raw'], t[104]['nvme-mi.mi.vpd.raw']] == ['beef,00', '']
        assert row(100, *self.PIA) == ['0x01', '6', '0x19', 'ACME', 'NVMe SSD', 'MODEL-123', '01',
                                       'SN0001', '', 'XYZ', '0x98', '0x0c']
        assert row(104, *self.PIA) == ['0x01', '6', '0x19', 'ACME', 'NVMe SSD', 'MODEL-', '', '',
                                       '', '', '', '']
        assert list(column(t, 'nvme-mi.mi.vpd.bad_checksum')) == [102]
        # MRIOFF 0: bytes outside every decoded area are still shown (8.2).
        assert [t[106]['nvme-mi.mi.vpd.raw'], t[108]['nvme-mi.mi.vpd.raw']] == [
            '010119' + '00' * 5, 'aa' * 16]
        assert [row(n, '_ws.expert.message', 'nvme-mi.mi.vpd.pia.ipmiver', 'nvme-mi.mi.vpd.rti')
                for n in (106, 108)] == [['', '', '']] * 2

    def test_labels(self, dissect_pdml):
        q = pdml_section(dissect_pdml(self.FILE), self.SPAN)

        def label(p, frame, name):
            return p.field(frame, name)['showname']

        # Lockdown OFI is named by its Scope (Figure 353); MI opcodes have no
        # table here.
        for p, frame, ofi in ((q, 67, '0x04 (Temperature Threshold)'), (q, 68, '0x84 (Sanitize)'),
                              (q, 69, '0x01'),
                              (dissect_pdml('nvme-mi-admin-identify.pcapng'), 37,
                               '0x09 (Set Features)')):
            assert label(p, frame, 'nvme.cmd.lockdown.dword10.ofi').endswith(
                'Opcode or Feature Identifier (OFI): ' + ofi), frame
        # TMPSEL Fh is All Sensors only for Set; 9h-Eh are Reserved (Figure 407).
        for frame, op, text in ((71, 'get', 'Reserved (0xf)'), (72, 'get', 'Reserved (0x9)'),
                                (73, 'set', 'All Temperature Sensors (0xf)'),
                                (74, 'set', 'Reserved (0xe)')):
            assert label(q, frame, f'nvme.cmd.{op}_features.dword11.tt.tmpsel').endswith(
                'Threshold Temperature Select: ' + text)
        # NUMD is 0's based over 31:00 (Figure 189).
        assert [label(q, n, 'nvme.cmd.fw_download.numd') for n in (57, 79)] == [
            'Number of Dwords (NUMD): 0x3 (4)',
            'Number of Dwords (NUMD): 0xffffffff (4294967296)']
        # SPSP is SPSP1:SPSP0 (Figures 394/398), named per protocol (396, SIIS).
        security, tcg = dissect_pdml('nvme-mi-security.pcapng'), dissect_pdml(
            'nvme-mi-tcg.pcapng')
        for p, frame, spsp, nssf in (
                (q, 80, '0x0001 (Replay Protected Memory Block)', '0x00 (RPMB Target)'),
                (q, 81, '0x0003 (Reserved)', '0x05 (Reserved)'),
                (security, 5, '0x1000 (ComID)', '0x00'), (security, 1, '0x0000', '0x00'),
                (tcg, 400, '0x1000 (Reserved)', '0x00 (Reserved)')):
            assert label(p, frame, 'nvme.cmd.security.dword10.nssf').endswith(
                'NVMe Security Specific Field (NSSF): ' + nssf), frame
            assert label(p, frame, 'nvme.cmd.security.dword10.spsp') == 'SP Specific (SPSP): ' + spsp
        # AE Occurrence Specific values in their units (Figure 65).
        for p, frame, ctv, pmt, pwrs, pwrv in (
                (q, 82, '-40 °C', 'NVM Subsystem total power (0x0)', '0.0001 W (0x1)',
                 '12345 (1.2345 W)'),
                (dissect_pdml('nvme-mi-mi-commands.pcapng'), 350, '37 °C',
                 'Vendor Specific (0xc)', '0.01 W (0x2)', '4660 (46.60 W)')):
            assert label(p, frame, 'nvme-mi.mi.aeosi.ctv') == 'Composite Temperature Value (CTV): ' + ctv
            assert label(p, frame, 'nvme-mi.mi.aeosi.pmt').endswith('Power Measurement Type (PMT): ' + pmt)
            assert label(p, frame, 'nvme-mi.mi.aeosi.pwrs').endswith('Power Scale (PWRS): ' + pwrs)
            assert label(p, frame, 'nvme-mi.mi.aeosi.pwrv').endswith(
                decimal_forms('Power Value (PWRV): ' + pwrv))
        # VPD enumerations (Figures 172/175/176/183/194) and record byte order.
        assert [label(q, 84, n) for n in ('nvme-mi.mi.vpd.bfc', 'nvme-mi.mi.vpd.ff',
                                          'nvme-mi.mi.vpd.pciemlw')] == [
            'Boot Failure Code (BFC): Corrupted Firmware Image (0x08)',
            'Form Factor (FF): PCIe, CEM add in card - Standard Height Half Length (FHHL) (0x22)',
            'PCIe Maximum Link Width (PCIEMLW): PCIe x4 (4)']
        assert label(q, 84, 'nvme-mi.mi.vpd.twcap.m2was').endswith(
            'MCTP over 2-Wire In Aux Power Support (M2WAS): The 2-Wire port supports MCTP during'
            ' the Auxiliary Only power state (2)')
        positions = [int(f.get('pos')) for f in q.fields(84, 'nvme-mi.mi.vpd.record')[0]]
        assert positions == sorted(positions)
        assert label(q, 86, 'nvme-mi.mi.vpd.mfids') == (
            'Maximum FRU Information Device Size (MFIDS): 9 (512 bytes)')
        assert label(q, 100, 'nvme-mi.mi.vpd.pia.tl').startswith('Manufacturer Name Type/Length: 0xc4')
        # TWPME's current name, under the old filter name (Figure 328 byte 255).
        identify = dissect_pdml('nvme-mi-admin-identify.pcapng')
        assert label(identify, 2, 'nvme.cmd.identify.ctrl.mi.mec.smbusme').endswith(
            '2-Wire Port Management Endpoint (TWPME): False')
        # LBA Format RP 25:24 is named (NVM CS 1.2 Figure 116).
        assert [f.get('showname') for f in identify.fields(4, 'nvme.cmd.identify.ns.lbaf')[:4]] == [
            'LBA Format: 0x00090000 (LBAF0: LBADS 9, MS 0, RP Best performance)',
            'LBA Format: 0x010a0001 (LBAF1: LBADS 10, MS 1, RP Better performance)',
            'LBA Format: 0x020b0002 (LBAF2: LBADS 11, MS 2, RP Good performance)',
            'LBA Format: 0x030c0003 (LBAF3: LBADS 12, MS 3, RP Degraded performance)']

    def test_nshds_sw_summary(self, dissect_pdml):
        """SW is inverted (MI 2.2 Figure 105): the parent names no bits."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        children = ('nvme-mi.mi.nshds.sw.ips', 'nvme-mi.mi.nshds.sw.pmre',
                    'nvme-mi.mi.nshds.sw.vmbf', 'nvme-mi.mi.nshds.sw.ro',
                    'nvme-mi.mi.nshds.sw.rd', 'nvme-mi.mi.nshds.sw.taut',
                    'nvme-mi.mi.nshds.sw.st')
        for frame, sw in ((110, 0xff), (112, 0x80), (114, 0xfd)):
            assert p.shownames(frame, 'nvme-mi.mi.nshds.sw') == [f'SMART Warnings (SW): 0x{sw:02x}']
            assert p.values(frame, 'nvme-mi.mi.nshds.sw') == [sw]
            assert p.values(frame, 'nvme-mi.mi.nshds.sw_reserved') == [1]
            labels = [p.label(frame, name) for name in children]
            assert labels == ['Normal' if sw & (0x40 >> i) else 'Warning'
                              for i in range(7)], frame
            assert p.experts(frame) == []

    def test_health_status_reserved_bits(self, dissect_pdml):
        """NSS bit 0 and HSF bits 15:14 and 3 are shown, without an expert
        (MI 2.2 Figures 97/105)."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        defined = ('nvme-mi.mi.hsf.tcida', 'nvme-mi.mi.hsf.cwarn', 'nvme-mi.mi.hsf.spare',
                   'nvme-mi.mi.hsf.pdlu', 'nvme-mi.mi.hsf.ctemp', 'nvme-mi.mi.hsf.csf',
                   'nvme-mi.mi.hsf.fa', 'nvme-mi.mi.hsf.nac', 'nvme-mi.mi.hsf.ceco',
                   'nvme-mi.mi.hsf.nssro', 'nvme-mi.mi.hsf.shst', 'nvme-mi.mi.hsf.cfs',
                   'nvme-mi.mi.hsf.rdy')

        def flags(value):
            masks = (0x2000, 0x1000, 0x0800, 0x0400, 0x0200, 0x0100, 0x0080, 0x0040,
                     0x0020, 0x0010, 0x0004, 0x0002, 0x0001)
            return [int(bool(value & m)) for m in masks]

        for frame, nss, rsvd in ((110, 0x38, 0), (116, 0x39, 1)):
            assert p.values(frame, 'nvme-mi.mi.nshds.nss') == [nss]
            assert p.values(frame, 'nvme-mi.mi.nshds.nss.reserved') == [rsvd]
            assert [p.values(frame, f'nvme-mi.mi.nshds.nss.{f}') for f in (
                'df', 'rnr', 'p0la', 'atf')] == [[1], [1], [1], [0]]
        for frame, ccsf, high, low in ((110, 0x0211, 0, 0), (118, 0xc211, 3, 0),
                                       (120, 0x0219, 0, 1), (122, 0xc008, 3, 1)):
            assert p.values(frame, 'nvme-mi.mi.nshds.ccsf') == [ccsf], frame
            assert p.values(frame, 'nvme-mi.mi.hsf.rsvd_15_14') == [high], frame
            assert p.values(frame, 'nvme-mi.mi.hsf.rsvd_3') == [low], frame
            assert [p.values(frame, f)[0] for f in defined] == flags(ccsf), frame
        chscf = (0x1002, 0xd002, 0x100a, 0xc008)
        assert p.values(124, 'nvme-mi.mi.chds.chscf') == list(chscf)
        assert p.values(124, 'nvme-mi.mi.hsf.rsvd_15_14') == [0, 3, 0, 3]
        assert p.values(124, 'nvme-mi.mi.hsf.rsvd_3') == [0, 0, 1, 1]
        assert [p.values(124, f) for f in defined] == [list(c) for c in zip(
            *(flags(v) for v in chscf))]
        for frame in (110, 116, 118, 120, 122, 124):
            assert p.experts(frame) == [], frame

    def test_pcie_port_pinfo(self, dissect_pdml):
        """PINFO bits 7:1 are Reserved and bit 0 is CPPC (MI 2.2 Figure 176)."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert [p.values(84, f) for f in ('nvme-mi.mi.vpd.pinfo', 'nvme-mi.mi.vpd.pinfo.reserved',
                                          'nvme-mi.mi.vpd.cppc')] == [[0x01], [0], [1]]
        assert [p.values(126, f) for f in (
            'nvme-mi.mi.vpd.pciepn', 'nvme-mi.mi.vpd.pinfo', 'nvme-mi.mi.vpd.pinfo.reserved',
            'nvme-mi.mi.vpd.cppc', 'nvme-mi.mi.vpd.pciels', 'nvme-mi.mi.vpd.pciemlw',
            'nvme-mi.mi.vpd.mctps', 'nvme-mi.mi.vpd.rccap', 'nvme-mi.mi.vpd.portid')] == [
            [0, 1, 2, 3], [0x01, 0xff, 0xfe, 0xff], [0, 0x7f, 0x7f, 0x7f], [1, 1, 0, 1],
            [0x1f] * 4, [4] * 4, [1] * 4, [0x07] * 4, [0, 1, 2, 3]]
        records = [int(f.get('pos')) for f in p.fields(126, 'nvme-mi.mi.vpd.record')]
        for name, offset in (('nvme-mi.mi.vpd.pciepn', 6), ('nvme-mi.mi.vpd.pinfo', 7),
                             ('nvme-mi.mi.vpd.pciels', 8), ('nvme-mi.mi.vpd.portid', 12)):
            assert p.extents(126, name) == [(pos + offset, 1) for pos in records], name
        assert p.experts(126) == []


class TestNvmeMiOverMctpTransports:
    """The NVMe-MI side of the MCTP transport captures."""

    LINKS = ('nvme-mi.response_in', 'nvme-mi.response_to')

    @staticmethod
    def links(table, frames):
        return {n: (table[n]['nvme-mi.response_in'], table[n]['nvme-mi.response_to'])
                for n in frames}

    def test_transport_limits(self, fields_table, assert_frames_match):
        """F93 exceeds DSP0235 7.6's 4,224 bytes and displaces the request before it."""
        f = 'mctp-transport.pcapng'
        t = fields_table(f, ('nvme-mi.message_too_large', 'nvme-mi.req_superseded',
                             'nvme-mi.prev_no_response', '_ws.expert') + self.LINKS,
                         two_pass=True)
        t = {n: row for n, row in t.items() if 88 <= n <= 95}
        assert list(column(t, 'nvme-mi.message_too_large')) == [93]
        assert list(column(t, 'nvme-mi.req_superseded')) == [92, 93]
        for field in ('nvme-mi.prev_no_response',) + self.LINKS:
            assert column(t, field) == {}, field
        assert_frames_match(f, [
            (89, 'nvme-mi.mi.opcode == 0x01 && nvme-mi.mic.status == 1'),
            (92, 'nvme-mi.mic.status == 1'),
            (93, 'nvme-mi.mic.status == 1'),
        ])

    def test_smbus_ingress_pairing(self, fields_table, assert_frames_match):
        """A bad-PEC record remains visible but cannot mutate MCTP state."""
        f, span = 'mctp-smbus.pcapng', (38, 64)  # smbus_ingress_sections()
        fields = ('mctp.smbus', 'nvme-mi.mi.opcode', '_ws.col.protocol') + self.LINKS
        default = section(fields_table(f, fields, two_pass=True), span)
        assert self.links(default, (7, 8)) == {7: ('8', ''), 8: ('', '7')}
        assert (default[2]['nvme-mi.response_to'], default[5]['nvme-mi.response_to'],
                default[18]['nvme-mi.response_to'], default[19]['nvme-mi.response_to']) == (
                    '1', '', '', '17')
        assert_frames_match(f, at(span, [
            (4, 'mctp.assembly.orphan && !nvme-mi && !mctp.reassembled.length'),
            (7, 'nvme-mi.mi.opcode == 0x01'),
        ]))

    def test_smbus_body_that_cannot_finish(self, fields_table, assert_frames_match):
        """An NVM Subsystem Information response with RDL 2 (Figure 115)."""
        f = 'mctp-smbus.pcapng'
        t = fields_table(f, ('nvme-mi.mic.status', 'nvme-mi.mi.response_data_length',
                             '_ws.col.info') + self.LINKS, two_pass=True)
        t = {n: row for n, row in t.items() if 20 <= n <= 27}
        assert [n for n, row in t.items() if row['nvme-mi.mic.status'] == '1'] == [
            20, 21, 24, 26, 27]
        # F21 is an empty HSP response; F27 the short structure.
        assert list(column(t, 'nvme-mi.mi.response_data_length')) == [21, 27]
        assert self.links(t, (26, 27)) == {26: ('27', ''), 27: ('', '26')}
        assert [t[n]['_ws.col.info'] for n in (20, 21)] == [
            '[0x10->0x3a] NVMe-MI Command Request (NVM Subsystem Health Status Poll)',
            '[0x3a->0x10] NVMe-MI Command Response (NVM Subsystem Health Status Poll)']
        assert_frames_match(f, [
            (20, 'nvme-mi.mic.status == 1 && mctp.smbus.pec.status == 1'),
            (21, 'nvme-mi.mic.status == 1'),
            (24, 'nvme-mi.mic.status == 1 && !_ws.expert'),
            (26, ('mctp.smbus.pec.status == 1 && nvme-mi.mic.status == 1 && !_ws.expert'
                  ' && nvme-mi.mi.opcode == 0x00 && nvme-mi.mi.rds.dtyp == 0')),
            (27, ('mctp.smbus.pec.status == 1 && nvme-mi.mic.status == 1'
                  ' && nvme-mi.mi.response_data_length && _ws.malformed && !_ws.short'
                  ' && !nvme-mi.mi.truncated')),
        ])

    def test_ingress_scope_keys(self, fields_table, assert_frames_match):
        """The transaction key carries the I2C ingress scope."""
        f, span = 'mctp-transport.pcapng', (168, 179)  # ingress_scope_section()
        t = section(fields_table(f, ('nvme-mi.req_superseded',) + self.LINKS, two_pass=True), span)
        assert column(t, 'nvme-mi.req_superseded') == {}
        assert self.links(t, (1, 2, 3, 4)) == {
            1: ('4', ''), 2: ('3', ''), 3: ('', '2'), 4: ('', '1')}
        assert_frames_match(f, at(span, [
            (3, '!nvme-mi.admin.orphan_response && nvme-mi.admin.opcode == 0x02'),
            (4, '!nvme-mi.admin.orphan_response && nvme-mi.admin.opcode == 0x06'),
            (11, 'nvme-mi.mi.opcode == 0x01'),
        ]))

    def test_sll2_twins_hold_no_state(self, fields_table):
        t = fields_table('mctp-transport.pcapng', ('nvme-mi.prev_no_response',))
        assert [n for n in frames_with(t, 'nvme-mi.prev_no_response') if n >= 104] == []


class TestNvmeMiUntrustedResponses:
    """A response that cannot be trusted neither answers nor pairs anything."""

    @staticmethod
    def links(cmd_tshark, test_env, path, fields, dfilter):
        out = subprocess.check_output(
            [cmd_tshark, '-2', '-r', str(path), '-Y', dfilter, '-Tfields', '-eframe.number',
             *[f'-e{f}' for f in fields]], encoding='utf-8', env=test_env)
        return [line.split('\t') for line in out.splitlines()]

    def test_control_response_without_status_leaves_the_slot_open(
            self, cross_vectors, cmd_tshark, test_env, tmp_path):
        """A Control Primitive Response starts with STATUS (Figure 40): a
        header-and-MIC-only response is flagged and the real one still pairs."""
        make, ctl = cross_vectors['make_packet'], cross_vectors['NVME_MI_TYPE_CONTROL']
        packets = [
            make(True, ctl, 0, cross_vectors['cp_request_payload'](
                cross_vectors['CP_OPC_ABORT'], tag=3), tag=1),
            make(False, ctl, 0, b'', tag=1),
            make(False, ctl, 0, cross_vectors['cp_response_payload'](0, tag=3), tag=1)]
        path = tmp_path / 'cp-empty.pcapng'
        path.write_bytes(cross_vectors['cross_layer_pcapng'](packets))
        rows = self.links(cmd_tshark, test_env, path,
                          ('nvme-mi.response_to', 'nvme-mi.status_absent'), 'nvme-mi')
        assert [(r[0], r[1]) for r in rows] == [('1', ''), ('2', ''), ('3', '1')]
        assert rows[1][2] == '1'

    def test_bad_mic_tcg_response_does_not_take_the_pending_call(
            self, cmd_tshark, test_env, capture_file, tmp_path):
        """F2721 answers the Locking_GlobalRange.Get call in F2718; with its MIC
        damaged it is not trusted, so the call stays unanswered."""
        data = bytearray(Path(capture_file('nvme-mi-tcg.pcapng')).read_bytes())
        pos = frame = 0
        while pos < len(data):
            btype, blen = struct.unpack_from('<II', data, pos)
            if btype == 6:
                frame += 1
                if frame == 2721:
                    caplen = struct.unpack_from('<I', data, pos + 20)[0]
                    data[pos + 28 + caplen - 1] ^= 0xFF
            pos += blen
        path = tmp_path / 'tcg-bad-mic.pcapng'
        path.write_bytes(data)
        rows = {r[0]: r[1:] for r in self.links(
            cmd_tshark, test_env, path, ('tcg-storage.response_to', 'tcg-storage.response_in'),
            'frame.number >= 2718 && frame.number <= 2731')}
        assert rows.get('2721', ['', ''])[0] == ''
        assert rows.get('2718', ['', ''])[1] == ''
        # The flipped byte is what made the MIC bad.
        assert [r[0] for r in self.links(
            cmd_tshark, test_env, path, (), 'frame.number == 2721 && nvme-mi.mic_bad')] == ['2721']
        # The pairs on either side are unaffected.
        assert rows['2725'][0] != '' and rows['2731'][0] == 'This SP.Random'


class TestNvmeMiObservedStateChecks:
    """Checks that need the request or the endpoint's observed state (NVMe-MI
    2.2 Figures 20, 46, 100 and 103; sections 4.2.3, 5.3.1, 5.4 and 5.5):
    build_k7_checks_pcapng.  Each case is its own endpoint; every control
    stays silent."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 15
    EXPERTS: ClassVar = {
        'nvme-mi.meb_unsupported': [3, 5],
        'nvme-mi.mi.meb_window': [14, 16],
        'nvme-mi.mi.unexpected_request_data': [29, 37],
        'nvme-mi.mi.meb_inline_data': [31, 34],
        'nvme-mi.mi.chsp.selection': [42, 46, 48],
        'nvme-mi.control.rro_range': [51],
        'nvme-mi.control_header_flags': [9],
    }

    def test_expert_census(self, fields_table):
        t = section(fields_table(self.FILE, ('nvme-mi', '_ws.expert', 'nvme-mi.response_to',
                                             'nvme-mi.mi.data_routing', *self.EXPERTS),
                                 two_pass=True), self.SPAN)
        assert list(column(t, 'nvme-mi')) == list(range(1, 56))
        assert {f: list(column(t, f)) for f in self.EXPERTS} == self.EXPERTS
        assert list(column(t, '_ws.expert')) == sorted(
            n for frames in self.EXPERTS.values() for n in frames)
        # Routing as the checks need it: proven on BBh, unknown on BCh.
        assert {n: t[n]['nvme-mi.mi.data_routing'] for n in (29, 31, 33, 35, 37, 39)} == {
            29: '2', 31: '2', 33: '2', 35: '2', 37: '0', 39: '0'}
        # Pairing is unchanged; F55 is the replay of F50.
        assert {n: int(v) for n, v in column(t, 'nvme-mi.response_to').items()} == {
            **{f: f - 1 for f in range(2, 55, 2)}, 55: 49}


class TestNvmeMiAeovsh:
    """AE Occurrence Vendor Specific Info starts with the AE Occurrence Vendor
    Specific Header (AEOVSH) byte, whose bit 7 is vendor specific and bits 6:0
    are AEOVSUI (NVMe-MI 2.2 Figure 62): build_aeovsh_pcapng."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 16

    def test_values(self, fields_table):
        names = ('nvme-mi.mi.aeo.aeovsh', 'nvme-mi.mi.aeo.aeovsh.vs',
                 'nvme-mi.mi.aeo.aeovsui', 'nvme-mi.mi.aeo.aeovs_data', '_ws.expert')
        t = section(fields_table(self.FILE, names, two_pass=True), self.SPAN)
        assert {n: [r[f] for f in names] for n, r in t.items()} == {
            1: ['0x85', 'True', '5', 'dead', ''],
            2: ['0x7f', 'False', '127', '', '']}

    def test_tree(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        for frame, header, vs, ui in (
                (1, '0x85', '1... .... = Vendor specific: True',
                 '.000 0101 = AE Occurrence Vendor Specific UUID Index (AEOVSUI): 5'),
                (2, '0x7f', '0... .... = Vendor specific: False',
                 '.111 1111 = AE Occurrence Vendor Specific UUID Index (AEOVSUI): 127')):
            # AEOVSH sits in AEOVSI and holds both bit fields; the vendor
            # bytes after it are its siblings.
            (vsi,) = p.fields(frame, 'nvme-mi.mi.aeo.aeovsi')
            (vsh,) = p.fields(vsi, 'nvme-mi.mi.aeo.aeovsh')
            assert vsh.get('showname') == (
                'AE Occurrence Vendor Specific Header (AEOVSH): ' + header), frame
            assert p.shownames(vsh, 'nvme-mi.mi.aeo.aeovsh.vs') == [vs], frame
            assert p.shownames(vsh, 'nvme-mi.mi.aeo.aeovsui') == [ui], frame
            assert p.fields(vsh, 'nvme-mi.mi.aeo.aeovs_data') == [], frame
        assert len(p.fields(1, 'nvme-mi.mi.aeo.aeovs_data')) == 1


class TestNvmeMiL4ZeroBasedUnits:
    """0's based counts, sentinels and units: NVM Command Set 1.3 Figure 123
    (NAWUN family, NPWG family, MSRC, KPIODAAG), NVMe Base 2.4 Figure 338
    (VWCI byte 254, MUP/MUPS, MSMT) and Figure 472 (NSQR/NCQR), NVMe-MI 2.2
    Figure 115 (NUMP) and Figure 105 (PDLU).  Abbrevs, types and masks are
    unchanged, so filter and -e values stay the wire values."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 8
    C = 'nvme.cmd.identify.ctrl.'
    NQ = 'nvme.cmd.set_features.dword11.nq.'
    VWCR = ('VPD Write Cycles Remaining shall be 0h when the VPD Write Cycles'
            ' Remaining Valid bit is cleared')
    PROHIBITED = ('Set Features of this Feature is prohibited on NVMe-MI Management'
                  " Endpoints (NVMe-MI 'Management Endpoint - Feature Support')")

    def test_queues_ports_and_life_used(self, dissect_pdml):
        whole = dissect_pdml(self.FILE, two_pass=True)
        p = pdml_section(whole, self.SPAN)
        # FFFFh is above Figure 472's maximum, not 65536 queues; F44 is 0h.
        assert [p.label(7, self.NQ + f) for f in ('nsqr', 'ncqr')] == [
            '0xffff (exceeds the 0xfffe maximum)'] * 2
        assert [whole.label(44, self.NQ + f) for f in ('nsqr', 'ncqr')] == ['0x0 (1)'] * 2
        # NUMP FFh is not supported; PDLU 255 stands for more than 254%.
        assert p.label(10, 'nvme-mi.mi.subsys.nump') == '255 (not supported)'
        assert [p.label(n, 'nvme-mi.mi.nshds.pdlu') for n in (12, 14)] == [
            '255% (greater than 254%)', '254%']
        assert {n: p.experts(n) for n in range(1, 15) if p.experts(n)} == {
            4: [self.VWCR], 7: [self.PROHIBITED]}
        types = dissect_pdml('nvme-mi-types.pcapng', two_pass=True)
        assert types.label(74, 'nvme-mi.mi.subsys.nump') == '1 (2 ports)'
        assert types.label(5, 'nvme-mi.mi.nshds.pdlu') == '5%'
        commands = dissect_pdml('nvme-mi-mi-commands.pcapng', two_pass=True)
        assert commands.label(32, 'nvme-mi.mi.subsys.nump') == '0 (1 port)'


class TestNvmeMiNsidDescriptorWindow:
    """A portion of an Identify CNS 03h list (NVMe-MI 2.2 Figure 139, NVMe Base
    2.4 Figure 342) shows all its bytes up to the end of the list: a descriptor
    that DLEN cuts short is a partial field, and a portion past DOFST 0 is raw
    with a note, because the variable-length descriptors have no known boundary
    there.  The zero bytes that end the list are not a cut descriptor (F10)."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 10

    def test_every_byte_shown(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: [p.values(n, 'nvme.cmd.identify.nsdesc.nidt'),
                    p.sizes(n, 'nvme.window.partial'), p.sizes(n, 'nvme.data'),
                    p.shows(n, 'nvme.window_decode_skipped'), p.experts(n)]
                for n in (2, 4, 6, 8, 10)} == {
            2: [[1], [16], [], [], []],
            4: [[], [], [28], [SKIP_RAW], []],
            6: [[], [8], [], [], []],
            8: [[1, 2, 4], [], [], [], []],
            10: [[1, 2, 4], [], [], [], []]}


class TestNvmeMiCountOrderOffset:
    """count_order_offset_vectors: each rule kept and broken once.  Every
    frame's expert messages and window notes are compared, so a conformant
    vector that draws a warning fails too."""

    FILE = 'nvme-mi-admin-identify.pcapng'
    SECTION = 11
    LAST = 160

    # The last window of each fixed-size log page is not past its end.  The
    # Command and Feature Lockdown log is raw there (114) and its Enhanced
    # form (138) has no fixed size; an index offset (68) is always raw.
    PAST_END: ClassVar = [*range(72, 137, 4)]
    RAW: ClassVar = [68, 114, 138]

    @staticmethod
    def order(second, first):
        return f'Identifier {second} follows {first}; the list shall be in increasing order'

    @staticmethod
    def count(count, most):
        return f'{count} entries exceed the {most} that the list can hold'

    @staticmethod
    def block(what, count):
        return (f'Telemetry {what} of {count} bytes is not a multiple of 512:'
                ' the controller shall abort with Invalid Field in Command')

    @staticmethod
    def port(prttyp):
        return f"Port Type {prttyp} is Reserved (NVMe-MI 'Port Information Data Structure')"

    SELECTS_NONE = (
        'RENT is 1 but the request selects no controller: it includes no controller type,'
        ' or neither sets Report All nor any controller health criteria bit'
        " (NVMe-MI 'Controller Selection Criteria')")

    def test_experts(self, fields_table):
        t = section(fields_table(self.FILE, ('_ws.expert.message',), two_pass=True), self.SPAN)
        assert len(t) == self.LAST
        assert column(t, '_ws.expert.message') == {
            # Namespace Lists: CNS 02h, 10h (an NSID twice), 07h, 1Ah; LID 04h, 1Ch
            4: self.order(2, 5), 6: self.order(7, 7), 8: self.order(1, 3),
            10: self.order(1, 3), 14: self.order(1, 2), 18: self.order(4, 9),
            # Endurance Group List, also without its count; NVM Set List; Domain List
            22: self.order(3, 4), 24: self.order(5, 6),
            28: self.order(1, 2), 32: self.order(1, 2),
            # Controller List: CNS 12h, NVMe-MI DTYP 02h
            36: self.order(1, 2), 38: self.order(2, 3),
            42: self.count(32, 31), 46: self.count(32, 31), 50: self.count(128, 127),
            54: self.count(2048, 2047), 58: self.count(65, 64),
            61: self.block('data transfer', 516),
            63: self.block('Log Page Offset', 256), 65: self.block('Log Page Offset', 514),
            142: self.port('0x03'), 144: self.port('0xff'),
            150: self.SELECTS_NONE, 156: self.SELECTS_NONE,
            160: self.count(2048, 2047)}

    def test_expert_names(self, fields_table):
        names = {'nvme.id_list.not_ascending': [4, 6, 8, 10, 14, 18, 22, 24, 28, 32, 36, 38],
                 'nvme.cmd.identify.list_count_invalid': [42, 46, 50, 54, 58, 160],
                 'nvme.cmd.get_logpage.telemetry.not_block_multiple': [61, 63, 65],
                 'nvme.cmd.get_logpage.lpo_misaligned': [],
                 'nvme-mi.mi.reserved_value': [142, 144],
                 'nvme-mi.mi.chsp.selection': [150, 156]}
        t = section(fields_table(self.FILE, tuple(names), two_pass=True), self.SPAN)
        assert {name: list(column(t, name)) for name in names} == names

    def test_past_end(self, fields_table):
        t = section(fields_table(self.FILE, ('nvme.window_decode_skipped',), two_pass=True),
                    self.SPAN)
        assert column(t, 'nvme.window_decode_skipped') == {
            **dict.fromkeys(self.PAST_END, 'The window starts past the end of this log page'),
            **dict.fromkeys(self.RAW, SKIP_RAW)}

    def test_past_end_bytes(self, dissect_pdml):
        """The bytes past the end stay visible, in an item below the note's
        parent, which is an nvme.data item too."""
        p = pdml_section(dissect_pdml(self.FILE), self.SPAN)
        assert {n: p.shows(n, 'nvme.data') for n in self.PAST_END} == dict.fromkeys(
            self.PAST_END, ['00:00:00:00'] * 2)

    def test_no_fixed_size(self, fields_table):
        """LPO FFFFFFFFFFFFFFFCh plus DOFST 8 in the Persistent Event log:
        a page without a fixed size has no known end."""
        t = section(fields_table('nvme-mi-admin-logpage.pcapng', ('nvme.window_decode_skipped',)),
                    (491, 548))  # build_pel_header_pcapng
        assert t[52]['nvme.window_decode_skipped'] == SKIP_RAW

    def test_host_metadata_reserved(self, dissect_pdml):
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert {n: [p.values(n, f'nvme.set_features.hmd.med.{f}')
                    for f in ('et', 'er', 'rsvd', 'elen')] for n in (145, 147)} == {
            145: [[1], [0], [0], [6]],
            147: [[1], [0], [0x787], [6]]}


class TestNvmeMiTopologyEnd:
    """The last element of a Topology MultiRecord (NVMe-MI 2.2 8.2.5.1) and
    AEOSIL (Figures 62 and 65): vpd_topology_end_vectors."""

    FILE = 'nvme-mi-mi-commands.pcapng'
    SECTION = 17

    def test_last_element(self, dissect_pdml):
        """The element stays raw only if the next Topology record starts with
        an Extended Element Descriptor, or that is not known."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        fru, reserved, oem = 'a6e10a', '00', '1234'
        got = {n: [p.shows(n, 'nvme-mi.mi.vpd.mfids'),
                   [f.get('value') for f in p.fields(n, 'nvme-mi.mi.vpd.raw')],
                   p.shows(n, 'nvme-mi.mi.vpd.lstr')]
               for n in range(2, 27, 2)}
        assert got == {
            2: [['10'], [reserved, oem], []],
            4: [['10'], [reserved, reserved], ['top']],
            6: [[], [reserved, fru, reserved, 'aabb'], []],
            8: [[], [reserved, fru, oem, reserved, 'aabb'], []],
            10: [['10'], [reserved, oem, oem], []],
            12: [[], [reserved, fru], []],
            14: [[], [reserved, fru, '12'], []],
            16: [[], [reserved, fru, '000001'], []],
            18: [[], [reserved, fru, '0001040007746f7000'], []],
            20: [[], [reserved, fru, '000001040007746f7000'], []],
            22: [[], [reserved, fru, reserved, '04'], []],
            24: [[], [reserved, '746f70', oem], []],
            26: [[], [reserved, '746f70', reserved, 'aabb'], []]}
        # Only a Label that no record can continue is too long.
        assert p.frames_with('nvme-mi.mi.vpd.invalid_length') == [24]
        assert {n for n in range(1, 27) if p.experts(n)} == {24}


class TestNvmeMiSpecNames:
    """Labels, filter names and blurbs of NVMe-MI 2.2 (Figures 20, 67, 72, 82,
    87, 91, 95, 97, 104, 105 and 115) and DSP0236 1.3.3 (8.7 and 8.9)."""

    FILE = 'nvme-mi-types.pcapng'
    SECTION = 1
    MI = 'nvme-mi.mi.'

    def test_values(self, dissect_pdml):
        """The renamed fields still hold the same bits."""
        p = pdml_section(dissect_pdml(self.FILE, two_pass=True), self.SPAN)
        assert [p.values(n, self.MI + f) for n, f in (
                (4, 'nmd0'), (4, 'nmd1'), (4, 'nshsp.ccf'), (5, 'nshds.ccsf'), (5, 'hsf.csf'),
                (6, 'chsp.csc'), (7, 'nmresp'), (7, 'chds.cs'), (7, 'chds.cs.fa'),
                (7, 'chds.cs_reserved'), (7, 'chds.chscf'), (74, 'subsys.nnsc'),
                (83, 'nmd1'), (83, 'config.hsc.csc'))] == [
            [0], [0x80000000], [1], [0x0211], [0],
            [1], [0x020000], [0x0001, 0x0083], [0, 1],
            [0, 0], [0x0001, 0x1002], [0x01],
            [0x00000901], [0]]
