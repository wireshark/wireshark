#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
'''Select the tests marked with the files they depend on.

A test module or class can declare the source files it depends on:

    pytestmark = pytest.mark.affected_by('resources/themes/', 'ui/qt/')

    @pytest.mark.affected_by('epan/dissectors/packet-nvme*', TSHARK)
    class TestNvme:

With --changed-since=<ref>, pytest skips a marked test unless a file
changed since <ref> matches one of its patterns. A pattern is a path
relative to the source directory: one that ends in "/" matches everything
under that directory, anything else is a glob (fnmatch, where "*" also
matches "/"). A changed header counts as a change of every dissector
source that includes it, so that "epan/dissectors/packet-foo*" also
matches a change to a header that packet-foo.c includes, and a change
to a dissector in one of dissection_select.FAMILIES counts as a change
to the whole family.

The pattern TSHARK matches any change to what tshark uses outside the
dissectors (epan core, wiretap, wsutil, CMake, ...); see
dissection_select._classify. CI configuration does not count.

A marked test always runs when its own test file changed, when a test
file that is not a suite (conftest.py, subprocesstest.py, the helpers,
this file, ...) changed, or when the changed files cannot be determined.
Unmarked tests always run. Without --changed-since everything runs, as
in the scheduled pipelines.

Mark only tests whose dependencies are clear: a missing pattern lets a
change that breaks the test pass the merge request pipeline, and the
scheduled pipeline then finds it later.
'''

import fnmatch
import os
import subprocess

import dissection_select

TSHARK = '<tshark>'
MARKER = 'affected_by'

# Files that change how the pipelines run, not what tshark does.
CI_FILES = ('.gitlab-ci.yml', '.gitlab/', '.github/')


def changed_files(ref):
    '''The files changed since the merge base of ref and HEAD, including
    uncommitted changes. Raises on failure.'''
    base = dissection_select._git('merge-base', ref, 'HEAD').strip()
    return dissection_select._git('diff', '--name-only', base).split()


class Changes:
    '''The changes since a reference, for matching against test marks.'''

    def __init__(self, files):
        self.files = set(files)
        # Dissector sources, with the includers of changed headers and the
        # other members of a changed family.
        sources, _, other = dissection_select._classify(self.files)
        self.expanded = self.files | sources
        self.tshark = any(not f.startswith(CI_FILES) for f in other)
        self.infra = any(_is_infra(f) for f in self.files)

    def match(self, pattern):
        if pattern == TSHARK:
            return self.tshark
        if pattern.endswith('/'):
            return any(f.startswith(pattern) for f in self.expanded)
        return any(fnmatch.fnmatchcase(f, pattern) for f in self.expanded)

    def affects(self, test_file, patterns):
        '''True if a test in test_file (relative to the source directory)
        marked with patterns has to run.'''
        return self.infra or test_file in self.files or \
            any(self.match(p) for p in patterns)


def _is_infra(f):
    '''A test file that every test can depend on: a conftest.py, or a
    module in test/ that is not a suite (helpers, fixtures, this file).
    Scripts among the test data (capture generators, ...) are not.'''
    if not f.startswith('test/') or not f.endswith('.py'):
        return False
    name = os.path.basename(f)
    if name == 'conftest.py':
        return True
    return f.count('/') == 1 and not name.startswith('suite_')


def load(ref):
    '''Return (Changes or None, message). None means that everything runs.'''
    try:
        return Changes(changed_files(ref)), None
    except (OSError, subprocess.CalledProcessError) as e:
        return None, f'--changed-since={ref}: running all marked tests ({e})'


def item_patterns(item):
    '''The patterns of all affected_by marks on item (module, class and
    function), or None if it has none.'''
    marks = list(item.iter_markers(MARKER))
    if not marks:
        return None
    return [p for m in marks for p in m.args]


def item_file(item):
    path = os.path.relpath(str(item.fspath), dissection_select.SRC_DIR)
    return path.replace(os.sep, '/')
