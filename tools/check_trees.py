#!/usr/bin/env python3
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

import argparse
import concurrent.futures
import os
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

from check_common import Result, findFilesInFolder

# Check dissection trees for tree hierarchies
# TODO
# - gets confused when walking into different source tvbs (e.g. for reassembly of decryption)
# - dissectors often have an integer field added (with its size as width), then subsequent items are added as children.  Might prefer
#   to instead have a proper parent have that first item inside..
# - don't have bit offsets available, but where bitmasks are used, could parse output with dots to work out effective starting position?

capture_exts = { '.pcap', '.pcapng', 'pcap.gz', 'pcapng.gz' }


def isCaptureFile(filename):
    return pathlib.Path(filename).suffix in capture_exts


class ProtocolItem:
    def __init__(self, name, showname, pos, size, frame_number, parent=None):
        self.name = name
        self.showname = showname
        self.pos = pos
        self.size = size
        self.frame_number = frame_number
        self.children = []  # of ProtocolItem
        self.parent = parent

    def addChild(self, name, showname, pos, size):
        #print(f'        {name}: size={size} pos={pos}')
        self.children.append(ProtocolItem(name, showname, pos, size, self.frame_number, self))

    def show(self, indent=0):
        if indent == 0:
            print(f'ProtocolItem show() frame_number={self.frame_number}')
        print(f'{" " * indent * 4}{self.name}: pos={self.pos}, size={self.size}')
        for child in self.children:
            child.show(indent+1)

    def __str__(self):
        return f'({self.fullPath()}, pos={self.pos}({hex(self.pos)}), size={self.size})'

    def fullPath(self):
        path = self.name
        current = self
        while current is not None:
            current = current.parent
            if current is None:
                break
            if len(path):
                path = f'{current.showname if current.showname is not None else current.name}|{path}'
            else:
                path = current.name
        return path


    def analyze(self, result, level=0):
        start = self.pos
        end = start + self.size

        # Look at the children at this level first.
        offset = start
        previous_field = self

        if len(self.children) > 0 and self.size == 0 and (self.name != 'data' and self.parent is not None and self.parent.name == '(fake-field-wrapper'):
            result.issue(f'{result.filename}: {self.frame_number}: parent node with zero length {self}')

        for child in self.children:
            if child.name.startswith('_ws.expert'):
                continue

            if child.name.startswith('exported_pdu'):
                continue

            if previous_field.pos == 0 and previous_field.size == 0:
                continue

            # Ideally would be able to ignore hidden fields..

            # Might be good to have a version of call_data_dissector() that took an offset and possibly length?
            if child.name == 'data':
                break

            # Each child should select bytes within the parent
            if not self.name.startswith('_ws.expert') and child.pos < start and child.name != 'udp.payload':
                result.issue(f'{result.filename}: {self.frame_number}: ({child.fullPath()}) starts at {child.pos}, which is before parent {self}')
            if child.size > 0 and child.pos + child.size > end and previous_field.name != 'fake-field-wrapper' and child.name != 'udp.payload' and self.name != 'tcp' and child.name != 'udp.pdu.size':
                result.issue(f'{result.filename}: {self.frame_number}: {child} ends at {child.pos + child.size}, which is after parent {self}')

            # No field should start before the previous field ended
            if child.pos < start:
                result.issue(f'{result.filename}: {self.frame_number}: ({child.fullPath()}) starts at {child.pos}, which is before previous field ended {end}')

            # Is there a gap between previous field and this one?
            # TODO: would be good to distinguish start of tree from sibling..
            if previous_field.name != child.parent.name and child.size > 0 and child.pos > offset and previous_field.name != 'fake-field-wrapper' and child.name != 'udp.payload':
                if previous_field is not None and previous_field.parent is not None and previous_field.parent.name == 'tcp':
                    continue
                result.issue(f'{result.filename}: {self.frame_number}: gap between previous field {previous_field} - and this one {child} (gap: {child.pos - offset} byte(s))')

            # New offset is after this field
            offset = child.pos + child.size
            previous_field = child

        # Now walk them again, but this time go inside any items that are actually subtrees
        for child in self.children:
            if len(child.children):
                child.analyze(result, level=level+1)

class ProtocolTreeAnalyzer:
    def __init__(self, protocol, frame_number):
        #self.protocol = protocol
        self.frame_number = frame_number
        self.protocol_tree = None

    # Recursively called to add entire protocol tree
    def addTree(self, tree, level=0):
        # Read tree attributes
        name = tree.attrib["name"]
        showname = tree.attrib.get("showname", None)
        pos = int(tree.attrib.get("pos", 0))
        size = int(tree.attrib.get("size", 0))

        # Find tree where we are adding
        if level == 0:
            self.protocol_tree = ProtocolItem(name, showname, pos, size, self.frame_number)
            current_tree = self.protocol_tree
        else:
            current_tree = self.protocol_tree
            for lev in range(level):
                # Go to last tree of each level
                current_tree = current_tree.children[-1]

        # Add fields of any children recursively
        for field in tree:
            name = field.attrib["name"]
            showname = field.attrib.get("showname", None)
            pos = int(field.attrib.get("pos", 0))
            size = int(field.attrib.get("size", 0))

            if field.attrib.get("hide", "no") == "no" and "generated" not in field.attrib and not name.startswith('_ws.expert'):
                # Only add if visible
                current_tree.addChild(name, showname, pos, size)
                self.addTree(field, level=level+1)

    def show(self):
        self.protocol_tree.show()

    def analyze(self, result):
        self.protocol_tree.analyze(result)



def analyze_packet(result, packet, packet_num):
    for protocol in packet:
        analyzer = ProtocolTreeAnalyzer(protocol.attrib['name'], packet_num)

        analyzer.addTree(protocol)
        analyzer.analyze(result)


def analyze_packets(result, packets_tree):
    for packet_num, packet in enumerate(packets_tree):
        analyze_packet(result, packet, packet_num+1)


def checkFile(file, tshark, profile):
    result = Result(file)
    command = [tshark, '-r', file, '-T', 'pdml']
    if profile:
        command.extend(['-C', profile])
    try:
        completed = subprocess.run(command, capture_output=True, check=True)
        if completed.stderr:
            result.warn(f'Tshark: {completed.stderr.decode("utf-8", errors="replace").strip()}')
        output = completed.stdout.decode('utf-8')
        output = output.replace('\n', '')
        tree = ET.fromstring(output)
        analyze_packets(result, tree)
    except subprocess.CalledProcessError as e:
        result.error(f'Tshark failed (exit {e.returncode}): {e.stderr.decode("utf-8", errors="replace").strip()}')
    #except (OSError, UnicodeDecodeError, ET.ParseError, KeyError, ValueError) as e:
    #    result.error(f'Could not analyze capture: {e}')
    return result


def main():
    parser = argparse.ArgumentParser(description='Check dissection tree field ranges in capture files')
    parser.add_argument('--file', action='append',
                        help='individual capture file to test')
    parser.add_argument('--folder', action='store', default='.',
                        help='specify folder to test recursively')
    parser.add_argument('--profile', action='store',
                        help='profile to invoke tshark with (-C)')
    parser.add_argument('--tshark', action='store', default='~/wireshark-build/run/tshark',
                        help='version of tshark to run')
    args = parser.parse_args()
    tshark = os.path.expanduser(args.tshark)

    try:
        subprocess.check_output([tshark, '--version'], stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f'Could not run tshark ({tshark}): {e}', file=sys.stderr)
        return 1

    if args.file:
        files = args.file
    else:
        if not os.path.isdir(args.folder):
            print(f'Folder {args.folder} not found', file=sys.stderr)
            return 1
        files = sorted(f for f in findFilesInFolder(args.folder, recursive=True) if isCaptureFile(f))

    print('Checking', len(files), 'files...')
    errors = 0
    notes = 0
    warnings = 0
    with concurrent.futures.ProcessPoolExecutor(max_workers=4) as executor:
        futures = {executor.submit(checkFile, file, tshark, args.profile): file for file in files}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            print(f'Checking {result.filename}')
            output = result.out.getvalue()
            if output:
                print(output, end='')
            errors += result.errors
            notes += result.notes
            warnings += result.warnings

    print(f'{notes} issues found')
    if warnings:
        print(f'{warnings} warnings found')
    if errors:
        print(f'{errors} errors found', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

