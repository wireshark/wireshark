#!/usr/bin/env python3
#
# mingw-dlls-to-nsis - Find the third-party DLLs that MinGW-w64 (MSYS2 or
# cross-compiled) binaries need and write them out as NSIS "File" commands.
#
# The DLLs are found by reading the import and delay-load import tables of
# the binaries in the staging directory and of the Qt files listed in the
# Qt manifest, and then of every DLL found that way, so that the libraries
# that the Qt plugins (e.g. FFmpeg for the multimedia plugin) need are
# included as well.
#
# DLLs needed only by Qt are appended to the Qt manifest, so that they are
# installed with the Qt GUI. Everything else is written to the output file.
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

import argparse
import filecmp
import fnmatch
import mmap
import os
import re
import struct
import sys

# Subdirectories of the staging directory with binaries that we build.
OUR_SUBDIRS = {'extcap', 'plugins'}

IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13


def pe_imports(path):
    '''Return the DLL names in a PE file's import and delay-load import tables.'''
    # Executables with debug information can be hundreds of MB, so map them
    # instead of reading them.
    with open(path, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        return _pe_imports(path, data)


def _pe_imports(path, data):
    if data[:2] != b'MZ':
        raise ValueError(f'{path}: not a PE file')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError(f'{path}: not a PE file')
    n_sections, = struct.unpack_from('<H', data, pe + 6)
    opt_size, = struct.unpack_from('<H', data, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from('<H', data, opt)
    if magic == 0x20b:      # PE32+
        dd = opt + 112
    elif magic == 0x10b:    # PE32
        dd = opt + 96
    else:
        raise ValueError(f'{path}: unknown optional header magic {magic:#x}')
    n_dirs, = struct.unpack_from('<I', data, dd - 4)

    sections = []
    sec = opt + opt_size
    for i in range(n_sections):
        vsize, va, rsize, raw = struct.unpack_from('<IIII', data, sec + 40 * i + 8)
        sections.append((va, max(vsize, rsize), raw))

    def offset(rva):
        for va, size, raw in sections:
            if va <= rva < va + size:
                return rva - va + raw
        raise ValueError(f'{path}: RVA {rva:#x} is outside every section')

    def cstring(rva):
        start = offset(rva)
        return data[start:data.find(b'\0', start)].decode('ascii')

    names = []
    # (directory, descriptor size, offset of the name RVA in the descriptor)
    for entry, desc_size, name_off in ((IMAGE_DIRECTORY_ENTRY_IMPORT, 20, 12),
                                       (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, 32, 4)):
        if entry >= n_dirs:
            continue
        rva, size = struct.unpack_from('<II', data, dd + 8 * entry)
        if not rva or not size:
            continue
        desc = offset(rva)
        while True:
            fields = data[desc:desc + desc_size]
            if len(fields) < desc_size or not any(fields):
                break
            name_rva, = struct.unpack_from('<I', fields, name_off)
            if name_rva:
                names.append(cstring(name_rva))
            desc += desc_size
    return names


def is_pe(name):
    return name.lower().endswith(('.dll', '.exe'))


def parse_manifest(path):
    '''Return the paths in the File commands of an NSIS manifest.'''
    files = []
    with open(path, encoding='utf-8') as f:
        for line in f:
            m = re.match(r'\s*File\s+"([^"]+)"', line)
            if m:
                files.append(m.group(1))
    return files


class Resolver:
    def __init__(self, bindirs, system_dirs, import_lib_dirs):
        self.bindir_dlls = {}
        for bindir in bindirs:
            for name in os.listdir(bindir):
                if name.lower().endswith('.dll'):
                    self.bindir_dlls.setdefault(name.lower(), os.path.join(bindir, name))
        self.system_dlls = set()
        for system_dir in system_dirs:
            if os.path.isdir(system_dir):
                self.system_dlls.update(n.lower() for n in os.listdir(system_dir))
        # When cross-compiling we can't look in System32, but the toolchain
        # has an import library (libkernel32.a) for each system DLL. Match
        # them by base name, since some system DLLs have other extensions
        # (libwinspool.a is for WINSPOOL.DRV).
        self.system_stems = set()
        for lib_dir in import_lib_dirs:
            if os.path.isdir(lib_dir):
                for n in os.listdir(lib_dir):
                    m = re.fullmatch(r'lib(.+)\.a', n.lower())
                    if m:
                        self.system_stems.add(m.group(1))
        self.imports = {}

    def is_system(self, name):
        name = name.lower()
        return (name in self.system_dlls
                or os.path.splitext(name)[0] in self.system_stems
                or name.startswith(('api-ms-win-', 'ext-ms-')))

    def deps(self, path):
        if path not in self.imports:
            self.imports[path] = pe_imports(path)
        return self.imports[path]

    def walk(self, roots, barrier, known):
        '''Follow the imports of roots and return {name: path} of the DLLs found in a bindir.

        Names in barrier are neither returned nor followed. Names in known are
        followed (if a path is given) but not returned. Also return the names
        that couldn't be found anywhere.
        '''
        found = {}
        missing = {}
        seen = set()
        queue = list(roots)
        while queue:
            path = queue.pop()
            if path in seen:
                continue
            seen.add(path)
            for dep in self.deps(path):
                key = dep.lower()
                if key in barrier or key in found:
                    continue
                if key in known:
                    if known[key]:
                        queue.append(known[key])
                    continue
                if key in self.bindir_dlls:
                    found[key] = self.bindir_dlls[key]
                    queue.append(found[key])
                elif not self.is_system(key):
                    missing.setdefault(dep, set()).add(os.path.basename(path))
        return found, missing


def write_files(f, paths):
    for path in sorted(paths.values(), key=str.lower):
        path = os.path.normpath(path)
        # makensis on Windows doesn't accept forward slashes, and MSYS2's
        # Python keeps them.
        if os.name == 'nt':
            path = path.replace('/', '\\')
        print(f'File "{path}"', file=f)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bindir', action='append', required=True,
                        help='directory with the third-party DLLs (can be repeated)')
    parser.add_argument('--staging-dir', required=True,
                        help='directory with the binaries we build')
    parser.add_argument('--qt-manifest',
                        help='Qt manifest from windeployqt-to-nsis.py; DLLs that only Qt needs are appended to it')
    parser.add_argument('--import-lib-dir', action='append', default=[],
                        help='directory with import libraries for system DLLs (for cross-compiling)')
    parser.add_argument('--strict', action='store_true',
                        help='fail if a DLL that is not a system DLL is not found')
    parser.add_argument('outfile')
    args = parser.parse_args()

    # Use the import libraries when we're given them (cross-compiling), and
    # otherwise System32.
    system_dirs = []
    if not args.import_lib_dir and 'SYSTEMROOT' in os.environ:
        system_dirs = [os.path.join(os.environ['SYSTEMROOT'], 'System32')]
    resolver = Resolver(args.bindir, system_dirs, args.import_lib_dir)

    qt_files = []
    if args.qt_manifest:
        qt_files = [p for p in parse_manifest(args.qt_manifest) if is_pe(p)]
    qt_names = {os.path.basename(p.replace('\\', '/')).lower() for p in qt_files}

    # Our own binaries. Skip copies of the Qt manifest files and of other
    # third-party DLLs (windeployqt puts them in the build directory) so that
    # they don't count as ours. Don't skip a DLL just because the bindir has
    # a file of the same name: MSYS2's own Wireshark package puts
    # libwireshark.dll etc. there.
    def is_copy(path, key):
        other = resolver.bindir_dlls.get(key)
        return other is not None and filecmp.cmp(path, other, shallow=False)

    staging_roots = []
    staging_names = {}
    # Only look at the directories that hold our binaries: windeployqt also
    # puts Qt plugin directories in the build directory, and they can be
    # left over from an earlier build with different options.
    for base, dirs, files in os.walk(args.staging_dir):
        rel = os.path.relpath(base, args.staging_dir)
        if rel != '.' and rel.split(os.sep)[0].lower() not in OUR_SUBDIRS:
            dirs.clear()
            continue
        for name in files:
            key = name.lower()
            path = os.path.join(base, name)
            if not is_pe(name) or key in qt_names or is_copy(path, key):
                continue
            staging_roots.append(path)
            staging_names[key] = path if rel == '.' else None

    # Without a Qt manifest (SKIP_NSIS_QT_DLLS) we don't ship Qt, so don't
    # ship what it depends on.
    barrier = set(qt_names)
    barrier.update(n for n in resolver.bindir_dlls if fnmatch.fnmatch(n, 'qt[0-9]*.dll'))

    core, missing = resolver.walk(staging_roots, barrier, staging_names)

    # Everything else that our binaries (e.g. Qt6Core.dll for Wireshark.exe)
    # and the Qt files (e.g. the FFmpeg libraries for the multimedia plugin)
    # need goes with Qt.
    qt_only = {}
    if args.qt_manifest:
        known = dict(staging_names)
        known.update(core)
        known.update({os.path.basename(p.replace('\\', '/')).lower(): p for p in qt_files})
        qt_only, qt_missing = resolver.walk(staging_roots + qt_files, set(), known)
        for dep, users in qt_missing.items():
            missing.setdefault(dep, set()).update(users)

    for dep in sorted(missing, key=str.lower):
        print(f'Warning: {dep} (needed by {", ".join(sorted(missing[dep]))}) not found',
              file=sys.stderr)
    if missing and args.strict:
        sys.exit('Error: missing DLLs')

    with open(args.outfile, 'w', encoding='utf-8') as f:
        print(f'# Third-party DLLs. Automatically generated by {parser.prog}.', file=f)
        write_files(f, core)

    if qt_only:
        with open(args.qt_manifest, 'a', encoding='utf-8') as f:
            print(f'\n# DLLs needed only by Qt. Automatically generated by {parser.prog}.', file=f)
            print('SetOutPath "$INSTDIR"', file=f)
            write_files(f, qt_only)


if __name__ == '__main__':
    main()
