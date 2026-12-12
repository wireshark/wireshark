# SPDX-License-Identifier: GPL-2.0-or-later
"""The extension ID is part of an information element's advertised length."""

import subprocess

import pytest


@pytest.mark.parametrize('passes', [(), ('-2',)])
class TestWlanExtensionLength:
    @staticmethod
    def malformed(cmd_tshark, capture_file, test_env, passes, display_filter):
        command = [cmd_tshark, *passes, '-n', '-r',
                   capture_file('ieee80211_extension_length.pcap.gz'),
                   '-Y', display_filter, '-T', 'fields', '-e', 'frame.number']
        return subprocess.check_output(command, encoding='utf-8', env=test_env).splitlines()

    def test_complete_elements(self, cmd_tshark, capture_file, test_env, passes):
        rows = self.malformed(cmd_tshark, capture_file, test_env, passes,
                              'frame.number in {1, 2, 3, 4, 7} && _ws.malformed')
        assert rows == []

    def test_short_elements_still_malformed(self, cmd_tshark, capture_file, test_env, passes):
        rows = self.malformed(cmd_tshark, capture_file, test_env, passes,
                              'frame.number in {5, 6} && wlan.tag.length')
        assert rows == ['5', '6']
