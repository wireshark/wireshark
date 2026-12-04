#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
'''Print a cppcheck XML report in cppcheck's "gcc" text format.

This lets a single cppcheck run produce both the XML report (for
cppcheck-htmlreport) and the text report.
'''

import argparse
import sys
import xml.etree.ElementTree as ET


def source_line(path, line, cache):
    if path not in cache:
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                cache[path] = f.read().splitlines()
        except OSError:
            cache[path] = []
    lines = cache[path]
    if 0 < line <= len(lines):
        return lines[line - 1]
    return None


def print_location(out, location, severity, message, cache):
    path = location.get('file', 'nofile')
    line = int(location.get('line', '0'))
    column = int(location.get('column', '0'))
    out.write(f'{path}:{line}:{column}: {severity}: {message}\n')
    code = source_line(path, line, cache)
    if code is not None:
        out.write(code + '\n')
        out.write(' ' * max(column - 1, 0) + '^\n')


def convert(xml_file, out):
    cache = {}
    for error in ET.parse(xml_file).getroot().iter('error'):
        # The gcc template labels every finding a warning, whatever its
        # severity.
        severity = 'warning'
        message = f"{error.get('msg')} [{error.get('id')}]"
        locations = error.findall('location')
        if not locations:
            out.write(f'nofile:0:0: {severity}: {message}\n')
            continue
        print_location(out, locations[0], severity, message, cache)
        # The XML lists the primary location first and the notes after
        # it, in the reverse of the order the text format uses, which
        # ends with the primary location's note.
        if len(locations) > 1:
            for location in reversed(locations):
                print_location(out, location, 'note', location.get('info', ''), cache)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('xml_file', help='cppcheck XML (version 2) report')
    args = parser.parse_args()
    convert(args.xml_file, sys.stdout)


if __name__ == '__main__':
    main()
