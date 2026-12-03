#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
'''Generate test/dissection_map.json.

The map lists, for each test class in test/suite_dissection.py that
reads a capture, the dissector source files its captures exercise. pytest
uses it with --changed-since=<ref> to skip the classes that the changed
files cannot affect (see test/dissection_select.py).

A class without captures, or with an affected_by mark, is not mapped: it
always runs, or runs as its mark says (see test/change_select.py). Mark a
class that tests something other than the dissectors its captures reach,
such as a file reader in wiretap.

For each mapped class the protocols are:
  - the leaf protocols of its captures: the last entry of each frame's
    frame.protocols after dropping generic trailers such as "data" and
    "_ws.malformed". Link, network and transport protocols (eth, ip,
    tcp, ...) are never leaves, and neither is a protocol that carries
    another protocol in the same capture;
  - the protocols the class is about: the one each capture is named
    after ("foo" for foo_coverage.pcap, foo-bar.pcap or foo_bar.pcap, the
    longest such prefix that is a protocol) and the one the class is
    named after ("tcp" for TestDissectTcp, "ax25" for TestDissectAx25Link);
  - every protocol above one the class is about in its captures' frames,
    other than the link, network and transport layers: a class tests what
    its protocol hands its payload to, even when that is never a leaf
    (BPQ carries AX.25, which carries ARP, IPv4, ...);
  - the protocols the class names itself: Decode As targets, preference
    prefixes and the fields it filters on or checks.
The protocols are then mapped to the files that register them (for a
protocol of the XML dissector, its DTD and packet-xml.c). A class
that reads a file format other than pcap and pcapng also gets the wiretap
reader of that format (the file that names the type captype prints).

Only the files that git tracks count, so that the generated files of an
in-source build do not change the map: the map is the same in every
checkout, and CI can regenerate it and compare. A dissector generated at
build time maps to its inputs instead (GENERATED_DISSECTORS).

Rerun this script after adding or changing captures or test classes, with
a tshark built from the same tree. It runs tshark with an empty personal
configuration, so that preferences, plugins and Lua dissectors of the
user's do not end up in the map:

    tools/gen-dissection-map.py --program-path build/run

A class that is missing from the map always runs, so a stale map costs
test time but does not skip new tests.
'''

import argparse
import concurrent.futures
import functools
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'test'))
import dissection_select

SRC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURE_DIR = os.path.join(SRC_DIR, 'test', 'captures')
MAP_FILE = dissection_select.MAP_FILE
COVERAGE_TAG = dissection_select.COVERAGE_TAG
DISSECTOR_DIRS = ('epan/dissectors', 'plugins/epan')
# The XML dissector registers a protocol for each DTD with a proto_name.
DTD_DIR = 'resources/protocols/dtds'
XML_DISSECTOR = 'epan/dissectors/packet-xml.c'
# Dissectors that the build generates outside the source tree, and the
# files they are generated from. The ASN.1, PIDL and idl2wrs dissectors are
# not here: their generated files are committed to the source tree.
GENERATED_DISSECTORS = {
    'epan/dissectors/packet-ncp2222.c': (
        'epan/dissectors/packet-ncp2222.inc',
        'tools/dissector_generators/generate-ncp2222.py'),
}
WIRETAP_DIRS = dissection_select.WIRETAP_DIRS
# File types whose readers almost every class uses: a change to them
# selects a sample, as for the rest of wiretap.
GENERIC_FILE_TYPES = {'pcap', 'pcapng'}
# Wiretap files that name every file type, and the readers of pcap and
# pcapng (with all their variants).
GENERIC_WIRETAP = {'wiretap/wtap.c', 'wiretap/file_access.c',
                   'wiretap/libpcap.c', 'wiretap/pcapng.c'}

# Protocols that are never a leaf: dropped from the end of frame.protocols.
GENERIC_TRAILERS = {'data', 'media', 'text', 'malformed', 'expert', 'short'}
# Link, network and transport layers: never a leaf, and their fields do not
# count (a test that picks frames by udp.dstport does not test UDP). A
# capture named after one of them still maps to its file.
LOWER_LAYERS = {'eth', 'ethertype', 'vlan', 'llc', 'snap', 'sll', 'null',
                'loop', 'raw', 'ppp', 'pppoes', 'mpls', 'gre', 'ip', 'ipv6',
                'ipv6.hopopts', 'ipv6.dstopts', 'ipv6.routing', 'ipv6.fraghdr',
                'tcp', 'udp', 'udplite', 'sctp', 'dccp', 'icmp', 'icmpv6'}
# Protocols named by almost every test; they say nothing about the class.
# Synthetic captures often use port 9 as the other port, which Discard claims.
IGNORED_PROTOCOLS = {'frame', 'data', 'media', 'text', 'malformed', 'expert',
                     'short', 'pkt_comment', 'fake-field-wrapper', 'discard'}

IDENT_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*')
DECODE_AS_RE = re.compile(r'^[\w.-]+(?:==|:)[^,\s]+,([\w.-]+)$')
PREF_RE = re.compile(r'^([\w.-]+)\.[\w.-]+:')
FILTER_RE = re.compile(r'^[\s!()]*[\w.-]+(?:[\s()]*(?:&&|\|\||\band\b|\bor\b)[\s!()]*[\w.-]+)*[\s()]*$')
REGISTER_RE = re.compile(
    r'\bproto_register_protocol(?:_in_name_only)?\s*\(([^;]*?)\)\s*;', re.DOTALL)
DEFINE_RE = re.compile(r'^\s*#\s*define\s+(\w+)\s+"([^"]*)"', re.MULTILINE)
# String and character literals, comments, and single characters.
C_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*|.',
                        re.DOTALL)
DTD_PROTO_RE = re.compile(r'<\?wireshark-protocol\b[^?]*?\bproto_name\s*=\s*"([^"]+)"')
INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
STRVAR_RE = re.compile(r'\b(\w+)\s*(?:\[\s*\])?\s*=\s*"([^"]*)"\s*;')


def mapped_classes():
    '''Yield (class name, captures, strings) for the mapped classes.'''
    for cls in dissection_select.parse_classes():
        if cls.mapped:
            yield cls.name, cls.captures, cls.strings


def _prefixes(words, seps=('_', '-', '.', '')):
    '''Joins of words[:n], n from all of them down to one, each with
    every separator.'''
    for n in range(len(words), 0, -1):
        for sep in seps:
            yield sep.join(words[:n]).lower()


def capture_subject(capture, known):
    '''(protocol, files) that a capture is named after; the protocol can
    be None, and the set of files empty.'''
    stem = capture.split('.')[0]
    if COVERAGE_TAG in stem:
        cands = [stem.split(COVERAGE_TAG)[0]]
    else:
        cands = list(_prefixes(re.split(r'[-_]', stem), seps=('_', '-')))
    for cand in cands:
        if cand in known:
            return cand, file_for_name(cand)
    for cand in cands:
        f = file_for_name(cand)
        if f:
            return None, f
    return None, set()


def class_subject(name, known):
    '''The protocol a class is named after, if any.'''
    m = re.match(r'Test(?:Dissect|Decompress)?(.*)$', name)
    words = re.findall(r'[A-Z][a-z0-9]*|[0-9]+', m.group(1)) if m else []
    for cand in _prefixes(words):
        if cand in known:
            return cand
    return None


# The environment of tshark and captype, set by main: an empty personal
# configuration directory and home directory, so that the user's
# preferences, plugins and Lua dissectors do not change the map.
ENV = None
# Wireshark variables that point at other configuration, data or plugins.
WIRESHARK_ENV_VARS = ('WIRESHARK_CONFIG_DIR', 'WIRESHARK_DATA_DIR',
                      'WIRESHARK_PLUGIN_DIR', 'WIRESHARK_APPDATA',
                      'XDG_CONFIG_HOME')


def clean_env(empty_dir):
    '''A copy of the environment with empty_dir as the home and personal
    configuration directory.'''
    env = {k: v for k, v in os.environ.items() if k not in WIRESHARK_ENV_VARS}
    env.update(TZ='UTC', HOME=empty_dir, WIRESHARK_CONFIG_DIR=empty_dir)
    return env


def tshark_protocols(tshark):
    '''Return the set of protocol filter names known to tshark.'''
    out = subprocess.check_output([tshark, '-G', 'protocols'], env=ENV,
                                  encoding='utf-8', errors='replace')
    return {line.split('\t')[2] for line in out.splitlines()
            if line.count('\t') >= 2}


def class_options(strings):
    '''Decode As and preference arguments named in a class.'''
    opts = []
    for i, s in enumerate(strings):
        prev = strings[i - 1] if i > 0 else None
        if DECODE_AS_RE.match(s):
            opts += ['-d', s]
        elif prev == '-o' and PREF_RE.match(s):
            opts += ['-o', s]
        elif prev in ('--enable-heuristic', '--enable-protocol'):
            opts += [prev, s]
    return opts


def capture_protocols(tshark, capture, opts):
    '''(leaf protocols, carriers, protocol stacks, file types) of a
    capture, or of every file in a directory of captures.'''
    path = os.path.join(CAPTURE_DIR, capture)
    if os.path.isdir(path):
        paths = [os.path.join(dirpath, fn)
                 for dirpath, _, filenames in os.walk(path)
                 for fn in sorted(filenames)]
    else:
        paths = [path]
    leaves, carriers, stacks, types = set(), set(), set(), set()
    for p in paths:
        lv, cr, st = leaf_protocols(tshark, p, opts)
        leaves |= lv
        carriers |= cr
        stacks |= st
        types |= file_types(tshark, p)
    return leaves - carriers, carriers, stacks, types


def file_types(tshark, path):
    '''The wiretap file type of a capture, as captype prints it.'''
    captype = os.path.join(os.path.dirname(tshark), 'captype')
    proc = subprocess.run([captype, path], capture_output=True, encoding='utf-8', env=ENV,
                          errors='replace', timeout=600, check=False)
    m = re.match(r'.*: (\S+)$', proc.stdout.strip())
    return {m.group(1)} if proc.returncode == 0 and m else set()


def wiretap_files(file_type):
    '''The wiretap reader of a file type: the files that name it.'''
    if file_type in GENERIC_FILE_TYPES:
        return set()
    return {rel for rel in source_files(WIRETAP_DIRS)
            if rel.endswith('.c') and rel not in GENERIC_WIRETAP
            and f'"{file_type}"' in read_source(rel)}


def leaf_protocols(tshark, path, opts):
    '''Return (leaf protocols, carriers, protocol stacks) of a capture
    file.'''
    # Retry without the preferences (one may be unknown), then plain.
    no_prefs = []
    for i in range(0, len(opts), 2):
        if opts[i] != '-o':
            no_prefs += opts[i:i + 2]
    for args in (opts, no_prefs, []):
        proc = subprocess.run([tshark, '-n', '-r', path, *args, '-Tfields',
                               '-e', 'frame.protocols'],
                              capture_output=True, encoding='utf-8',
                              errors='replace', env=ENV, timeout=600, check=False)
        if proc.returncode == 0 or proc.stdout:
            break
    leaves = set()
    carriers = set()
    stacks = set()
    for line in proc.stdout.splitlines():
        protos = [p for p in line.strip().split(':') if p]
        while protos and (protos[-1] in GENERIC_TRAILERS or protos[-1].startswith('_ws')):
            protos.pop()
        if protos:
            if protos[-1] not in LOWER_LAYERS:
                leaves.add(protos[-1])
            carriers.update(protos[:-1])
            stacks.add(tuple(protos))
    # A protocol that carries another one in this capture is a lower layer,
    # even in the frames where it is last (a bare TCP ACK, for example).
    return leaves - carriers, carriers, stacks


def carried_by(stacks, subject):
    '''The protocols above subject in the frames of a capture. A class
    tests what its subject hands its payload to: BPQ carries AX.25, which
    carries ARP, IPv4, ..., so a BPQ class depends on AX.25 even though
    AX.25 is never a leaf of its capture.'''
    above = set()
    if subject in LOWER_LAYERS:
        return above
    for stack in stacks:
        if subject in stack:
            above.update(stack[stack.index(subject) + 1:])
    return above - LOWER_LAYERS


def longest_protocol(token, known):
    parts = token.split('.')
    for n in range(len(parts), 0, -1):
        name = '.'.join(parts[:n])
        if name in known:
            return name
    return None


def named_protocols(strings, known, words=frozenset()):
    '''Protocols a class names: (Decode As targets, protocols named in
    preferences, filters and fields). The protocols in words are names
    that are also ordinary words ("list" and "dc", from DTDs): they count
    in a field name ("dc.title") or a filter ("xml || dc"), but not as a
    string of their own.'''
    targets = set()
    found = set()
    for s in strings:
        m = DECODE_AS_RE.match(s)
        if m:
            targets.add(m.group(1))
            continue
        m = PREF_RE.match(s)
        if m and m.group(1) in known:
            found.add(m.group(1))
            continue
        if s in known:
            if s not in words:
                found.add(s)
            continue
        bare_ok = bool(FILTER_RE.match(s))
        # Values in quotes are not field names ("ipv6.example.com").
        for tok in IDENT_RE.findall(re.sub(r'"[^"]*"', '', s)):
            tok = tok.rstrip('.-')
            if '.' in tok:
                p = longest_protocol(tok, known)
                if p:
                    found.add(p)
            elif bare_ok and tok in known:
                found.add(tok)
    return targets, found


def resolve_arg(arg, defines):
    arg = arg.strip()
    m = re.fullmatch(r'"([^"]*)"', arg)
    if m:
        return m.group(1)
    return defines.get(arg)


def split_args(text):
    '''Split the arguments of a C call, without its comments. A comma or
    parenthesis in a string literal does not count ("Common Industrial
    Protocol, I/O").'''
    args, depth, cur = [], 0, ''
    for tok in C_TOKEN_RE.findall(text):
        if tok.startswith(('/*', '//')):
            cur += ' '
            continue
        if tok in ('(', '[', '{'):
            depth += 1
        elif tok in (')', ']', '}'):
            depth -= 1
        if tok == ',' and depth == 0:
            args.append(cur)
            cur = ''
        else:
            cur += tok
    args.append(cur)
    return args


@functools.cache
def source_files(tops):
    '''The files below the directories tops, relative to the source
    directory: the ones git tracks, or every file when the source
    directory is not a git checkout.'''
    try:
        out = subprocess.run(['git', 'ls-files', '-z', '--', *tops], cwd=SRC_DIR,
                             capture_output=True, check=True).stdout
        return frozenset(os.fsdecode(f) for f in out.split(b'\0') if f)
    except (OSError, subprocess.CalledProcessError):
        pass
    found = set()
    for top in tops:
        for dirpath, _, filenames in os.walk(os.path.join(SRC_DIR, top)):
            for fn in filenames:
                path = os.path.join(dirpath, fn)
                found.add(os.path.relpath(path, SRC_DIR).replace(os.sep, '/'))
    return frozenset(found)


@functools.cache
def read_source(rel):
    with open(os.path.join(SRC_DIR, rel), encoding='utf-8', errors='replace') as f:
        return f.read()


def string_defines(rel, src):
    '''The string constants of a source file: its #defines and string
    variables, and the #defines of the headers it includes from its own
    directory, epan/dissectors or the top of the source tree (packet-zbee.h
    defines the filter names of the ZigBee ZCL protocols).'''
    tracked = source_files(DISSECTOR_DIRS + ('epan/', 'wsutil/'))
    defines = {}
    for header in INCLUDE_RE.findall(src):
        for cand in (f'{os.path.dirname(rel)}/{header}', f'{DISSECTOR_DIRS[0]}/{header}',
                     header):
            if cand in tracked:
                defines.update(DEFINE_RE.findall(read_source(cand)))
                break
    defines.update(DEFINE_RE.findall(src))
    defines.update(STRVAR_RE.findall(src))
    return defines


def protocol_files():
    '''Map protocol filter names to the source files that register them.'''
    files = {}
    for rel in sorted(source_files(DISSECTOR_DIRS)):
        # Templates; the generated files are scanned instead.
        if not rel.endswith(('.c', '.cpp')) or \
                rel.startswith(('epan/dissectors/asn1/', 'epan/dissectors/pidl/')):
            continue
        src = read_source(rel)
        if 'proto_register_protocol' not in src:
            continue
        defines = string_defines(rel, src)
        for m in REGISTER_RE.finditer(src):
            args = split_args(m.group(1))
            if len(args) >= 3:
                name = resolve_arg(args[2], defines)
                if name:
                    files.setdefault(name, set()).add(rel)
    for rel in sorted(source_files((DTD_DIR,))):
        if rel.endswith('.dtd'):
            for name in DTD_PROTO_RE.findall(read_source(rel)):
                files.setdefault(name, set()).update((rel, XML_DISSECTOR))
    return files


def naming_files(name):
    '''The dissector sources that have the filter name of a protocol as a
    string literal, for a protocol registered from a table (the
    btgatt.uuid0x... protocols in data-bluetooth.c).'''
    return {rel for rel in source_files(DISSECTOR_DIRS)
            if rel.endswith(('.c', '.cpp'))
            and not rel.startswith(('epan/dissectors/asn1/', 'epan/dissectors/pidl/'))
            and f'"{name}"' in read_source(rel)}


def file_for_name(name):
    '''The files of the dissector named packet-<name>.c, if there is one:
    the file itself or, for a generated dissector, its inputs.'''
    tracked = source_files(DISSECTOR_DIRS)
    for top in DISSECTOR_DIRS[:1]:
        for cand in (name, name.replace('_', '-'), name.replace('-', '_'),
                     name.replace('.', '_'), name.replace('.', '-')):
            rel = f'{top}/packet-{cand}.c'
            if rel in GENERATED_DISSECTORS:
                return set(GENERATED_DISSECTORS[rel])
            if rel in tracked:
                return {rel}
    return set()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--program-path', required=True,
                        help='directory with the tshark to use')
    parser.add_argument('-j', '--jobs', type=int, default=os.cpu_count(),
                        help='parallel tshark runs')
    parser.add_argument('-o', '--output', default=MAP_FILE)
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='print the protocols of each class')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as empty_dir:
        global ENV
        ENV = clean_env(empty_dir)
        generate(args)


def generate(args):

    tshark = os.path.join(args.program_path, 'tshark')
    known = tshark_protocols(tshark)
    reg = protocol_files()
    dtd_protocols = {p for p, f in reg.items() if XML_DISSECTOR in f
                     and any(x.startswith(DTD_DIR) for x in f)}
    classes = list(mapped_classes())

    jobs = {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for name, caps, strings in classes:
            opts = class_options(strings)
            for cap in caps:
                jobs[(name, cap)] = pool.submit(capture_protocols, tshark, cap, opts)

    result = {}
    unmapped = {}
    readers = {}
    for name, caps, strings in classes:
        protos = set()
        carriers = set()
        files = set()
        class_proto = class_subject(name, known)
        if class_proto:
            protos.add(class_proto)
        for cap in caps:
            leaves, below, stacks, types = jobs[(name, cap)].result()
            for t in types:
                if t not in readers:
                    readers[t] = wiretap_files(t)
                files |= readers[t]
            protos |= leaves
            carriers |= below
            subject, subject_files = capture_subject(cap, known)
            for p in {subject, class_proto} - {None}:
                protos.add(p)
                protos |= carried_by(stacks, p)
            files |= subject_files
        targets, named = named_protocols(strings, known, dtd_protocols)
        # Strings that only look like Decode As arguments (a preference
        # such as aol.tcp.port:5190,15190), and dissectors that a test
        # registers itself in Lua.
        targets = {t for t in targets
                   if t in known or t in reg or file_for_name(t)}
        # A field of a lower layer (udp.dstport to pick frames, for
        # example) does not make the class depend on that layer.
        protos |= targets | (named - carriers - LOWER_LAYERS)
        protos -= IGNORED_PROTOCOLS
        protos = {p for p in protos if not p.startswith('_ws')}
        for p in sorted(protos):
            hit = reg.get(p) or file_for_name(p) or \
                (naming_files(p) if p in known else set())
            if hit:
                files |= hit
            else:
                unmapped.setdefault(p, []).append(name)
        if args.verbose:
            print(f'{name}: {" ".join(sorted(protos))}')
        if files:
            result[name] = sorted(files)

    out = {
        'comment': 'Generated by tools/gen-dissection-map.py. Do not edit; '
                   'rerun it after changing captures or test classes.',
        'classes': dict(sorted(result.items())),
    }
    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=1)
        f.write('\n')

    print(f'{len(result)} of {len(classes)} classes mapped to '
          f'{len({x for v in result.values() for x in v})} files; '
          f'wrote {os.path.relpath(args.output)}', file=sys.stderr)
    if unmapped:
        print(f'{len(unmapped)} protocols without a source file: '
              + ', '.join(sorted(unmapped)), file=sys.stderr)


if __name__ == '__main__':
    main()
