#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""TCG Storage (packet-tcg-storage.c) base test, reached through NVMe-MI Security
Send/Receive: the state of each session.  group_tcg_storage_deep.py has the
other tests.
"""

from functools import partial

import dissection_helpers as helpers
import pytest
from dissection_helpers import FRAME_LINKS, frames_with

pytestmark = [pytest.mark.nvme_mctp, pytest.mark.affected_by(*helpers.AFFECTED_BY)]

section = partial(helpers.section, links=FRAME_LINKS)
at = partial(helpers.at, links=FRAME_LINKS)


class TestTcgStorageSessionState:
    """Sessions stay apart, and secure data is not decoded as plain (Core 3.2, 3.3.10)."""

    FILE = 'nvme-mi-tcg.pcapng'
    SECTION = 3
    SECURE = frozenset({10, 24, 25, 108, 184, 208, 212, 216, 234, 236, 246, 274})
    PLAIN = 'count(tcg-storage.tok.uid) == 2 && !tcg-storage.packet.secure_data && !_ws.expert'

    def test_subsystem_and_control_session(self, assert_frames_match, fields_table):
        secure = 'tcg-storage.packet.secure_data'
        t = section(fields_table(self.FILE, ('nvme-mi', secure)), self.SPAN)
        assert frames_with(t, 'nvme-mi') == list(range(1, 275))
        assert_frames_match(self.FILE, at(self.SPAN, [
            (10, 'nvme-mi.admin.cqe_dw0 && tcg-storage.packet.secure_data && !tcg-storage.tok.uid'),
            (12, self.PLAIN),  # same IDs, distinct transport endpoint
            (13, 'tcg-storage.tok.control == 0xfa && !_ws.expert'),
            (15, 'tcg-storage.tok.uid == 0xff02 && tcg-storage.tok.host_status == 0'),
            (24, 'tcg-storage.packet.secure_data && !tcg-storage.tok.uid'),
            (25, 'tcg-storage.packet.secure_data && !tcg-storage.tok.uid'),
        ]))
        assert set(frames_with(t, secure)) == self.SECURE
