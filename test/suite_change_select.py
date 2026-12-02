#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
'''Self-tests of the affected_by selection in change_select.py.'''

import dissection_select
from change_select import TSHARK, Changes

SUITE = 'test/suite_example.py'


def affects(files, *patterns, test_file=SUITE):
    return Changes(files).affects(test_file, patterns)


class TestChangeSelect:
    def test_directory(self):
        assert affects(['resources/themes/dark/theme.jsonc'], 'resources/themes/')
        assert not affects(['resources/themes2/x'], 'resources/themes/')

    def test_glob(self):
        assert affects(['epan/dissectors/packet-nvme-mi.c'], 'epan/dissectors/packet-nvme*')
        assert not affects(['epan/dissectors/packet-nfs.c'], 'epan/dissectors/packet-nvme*')
        assert affects(['ui/urls.h'], 'ui/urls.h')
        assert not affects(['ui/qt/urls.h'], 'ui/urls.h')

    def test_header_counts_for_its_includers(self):
        assert affects(['epan/dissectors/packet-tcp.h'], 'epan/dissectors/packet-tcp.c')

    def test_family(self):
        assert affects(['epan/dissectors/packet-ax25.c'], 'epan/dissectors/packet-aprs.c')
        assert affects(['epan/dissectors/packet-bpq.c'], 'epan/dissectors/packet-ax25-nol3.c')
        assert not affects(['epan/dissectors/packet-ax25.c'], 'epan/dissectors/packet-x25.c')

    def test_tshark(self):
        assert affects(['epan/proto.c'], TSHARK)
        assert affects(['wiretap/pcapng.c'], TSHARK)
        assert affects(['CMakeLists.txt'], TSHARK)

    def test_not_tshark(self):
        for f in ('.gitlab-ci.yml', '.gitlab/issue_templates/Bug.md',
                  'epan/dissectors/packet-nfs.c', 'ui/qt/main_window.cpp',
                  'doc/README.dissector', 'test/captures/dhcp.pcap',
                  'test/suite_io.py'):
            assert not affects([f], TSHARK), f

    def test_own_file(self):
        assert affects([SUITE], 'nothing/')
        assert not affects(['test/suite_other.py'], 'nothing/')

    def test_infrastructure(self):
        for f in ('test/conftest.py', 'test/suite_dfilter/conftest.py',
                  'test/subprocesstest.py', 'test/change_select.py',
                  'test/dissection_helpers.py'):
            assert affects([f], 'nothing/'), f
        assert not affects(['test/suite_dissectors/group_bgp.py'], 'nothing/')
        assert not affects(['test/captures/_gen_process_info_blocks.py'], 'nothing/')


class TestDissectionClassify:
    def test_data_names(self):
        _, data, other = dissection_select._classify(
            ['test/captures/tcpfp/linux.pcap', 'test/keys/foo.keys'])
        assert data == {'test/captures/tcpfp/linux.pcap': {'tcpfp', 'linux.pcap'},
                        'test/keys/foo.keys': {'foo.keys'}}
        assert other == []

    def test_wiretap(self):
        readers = {'wiretap/vwr.c'}
        sources, _, other = dissection_select._classify(
            ['wiretap/vwr.c', 'wiretap/pcapng.c'], readers)
        assert sources == {'wiretap/vwr.c'}
        assert other == ['wiretap/pcapng.c']
