# SPDX-License-Identifier: GPL-2.0-or-later
"""EHT PPE dissection when the MCS/NSS length is unavailable."""

import subprocess

import pytest


@pytest.mark.parametrize('passes', [(), ('-2',)])
class TestWlanEhtPpeContext:
    @staticmethod
    def fields(cmd_tshark, capture_file, test_env, passes, display_filter, *fields):
        command = [cmd_tshark, *passes, '-n', '-r',
                   capture_file('ieee80211_eht_ppe_context.pcap.gz'),
                   '-Y', display_filter, '-T', 'fields']
        for field in fields:
            command += ['-e', field]
        return subprocess.check_output(command, encoding='utf-8', env=test_env).splitlines()

    def test_missing_context_keeps_raw_bytes(self, cmd_tshark, capture_file, test_env, passes):
        rows = self.fields(cmd_tshark, capture_file, test_env, passes,
                           'frame.number in {1, 3, 4, 7}', 'frame.number',
                           'wlan.eht.supported_eht_mcs_nss_set.bytes',
                           'wlan.eht.ppe_thresholds.nss_pe', '_ws.malformed')
        assert rows == ['1\t8888881000\t\t', '3\t8888881000\t\t',
                        '4\t888888\t\t', '7\t888888\t\t']

    def test_known_context_decodes_ppe(self, cmd_tshark, capture_file, test_env, passes):
        rows = self.fields(cmd_tshark, capture_file, test_env, passes,
                           'frame.number == 2', 'wlan.eht.ppe_thresholds.nss_pe',
                           'wlan.eht.ppe_thresholds.ru_index_bitmask', '_ws.malformed')
        assert rows == ['0\t0x0001\t']

    def test_short_ppe_still_malformed(self, cmd_tshark, capture_file, test_env, passes):
        rows = self.fields(cmd_tshark, capture_file, test_env, passes,
                           'frame.number in {5, 6} && _ws.malformed', 'frame.number')
        assert rows == ['5', '6']
