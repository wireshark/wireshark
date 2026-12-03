#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
'''Self-tests of the change selection in change_select.py and dissection_select.py.'''

import ast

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

    def test_generated_dissector(self):
        # The inputs of a dissector generated at build time are in the map.
        readers = {'epan/dissectors/packet-ncp2222.inc',
                   'tools/dissector_generators/generate-ncp2222.py'}
        sources, _, other = dissection_select._classify(
            ['epan/dissectors/packet-ncp2222.inc',
             'tools/dissector_generators/generate-ncp2222.py',
             'tools/dissector_generators/generate-other.py'], readers)
        assert sources == readers
        assert other == ['tools/dissector_generators/generate-other.py']


BASE_SUITE = '''
"""Docstring."""
import subprocess
from helpers import count_output

OPTS = ('-o', 'a:1')
CAPTURE = 'old.pcap'


def run(cmd):
    return subprocess.run(cmd, check=True)


def run_opts(cmd):
    return run([*cmd, *OPTS])


@pytest.fixture
def lines():
    return 3


class TestA:
    def test_a(self):
        run_opts(['a'])


class TestB:
    def test_b(self, lines):
        assert count_output(CAPTURE) == lines


class TestC:
    def test_c(self):
        run(['c'])
'''


def changed_names(new, old=BASE_SUITE):
    names = dissection_select._changed_names(ast.parse(old), ast.parse(new))
    return names and names[1]


def edit(*pairs):
    source = BASE_SUITE
    for old, new in pairs:
        assert source.count(old) == 1, old
        source = source.replace(old, new)
    return source


class TestModuleChanges:
    def test_unchanged(self):
        assert changed_names(BASE_SUITE) == set()

    def test_comments_and_moves(self):
        # Neither comments, the docstring nor the order of definitions count.
        moved = edit(("OPTS = ('-o', 'a:1')\n", ''),
                     ('"""Docstring."""', '"""Another."""\n# A comment'),
                     ('class TestC:', "OPTS = ('-o', 'a:1')  # Moved\n\n\nclass TestC:"))
        assert changed_names(moved) == set()

    def test_new_constant(self):
        # A constant for a new class selects only that class.
        new = BASE_SUITE + "\n\nNEW = 'new.pcap'\n\n\nclass TestNew:\n    X = NEW\n"
        assert changed_names(new) == {'NEW', 'TestNew'}

    def test_changed_constant(self):
        assert changed_names(edit(("'old.pcap'", "'new.pcap'"))) == {'CAPTURE', 'TestB'}

    def test_chain(self):
        # TestA uses OPTS through run_opts; TestC uses run, which does not.
        assert changed_names(edit(("'a:1'", "'a:2'"))) == {'OPTS', 'run_opts', 'TestA'}
        assert changed_names(edit(('check=True', 'check=False'))) == \
            {'run', 'run_opts', 'TestA', 'TestC'}

    def test_import(self):
        added = edit(('import count_output', 'import count_output, grep_output'))
        assert changed_names(added) == {'grep_output'}
        removed = edit(('import subprocess\n', ''))
        assert changed_names(removed) == {'subprocess', 'run', 'run_opts', 'TestA', 'TestC'}

    def test_fixture(self):
        assert changed_names(edit(('return 3', 'return 4'))) == {'lines', 'TestB'}

    def test_removed_definition(self):
        removed = edit(('def run_opts(cmd):\n    return run([*cmd, *OPTS])\n', ''))
        assert changed_names(removed) == {'run_opts', 'TestA'}

    def test_module_wide(self):
        for new in (edit(('@pytest.fixture\n', '@pytest.fixture(autouse=True)\n')),
                    BASE_SUITE + '\npytestmark = pytest.mark.slow\n',
                    BASE_SUITE + '\nsys.path.insert(0, "x")\n',
                    BASE_SUITE + '\ndef pytest_collection_modifyitems(items):\n    pass\n',
                    BASE_SUITE + '\nOPTS[0] = 1\n',
                    BASE_SUITE + '\nfrom os import *\n'):
            assert changed_names(new) is None, new

    def test_classes(self):
        # A subclass runs when its base class changed.
        sub = BASE_SUITE + '\n\nclass TestD(TestC):\n    pass\n'
        names = dissection_select._changed_names(ast.parse(sub), ast.parse(sub), {'TestC'})
        assert names[1] == {'TestC', 'TestD'}
        assert changed_names(edit(('class TestC:\n    def test_c(self):\n        run([\'c\'])\n', ''))) == {'TestC'}
