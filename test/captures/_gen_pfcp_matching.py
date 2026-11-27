#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Generate pfcp_matching.pcap: synthetic PFCP messages for request/response
# matching, which uses the sequence number and the message type (a response
# type is its request type + 1). Both nodes use port 8805, so both
# directions are one conversation. The addresses are made up.
#
#   1  UP -> CP   Session Report Request, seq 100: its response is not in
#                 the capture
#   2  UP -> CP   Session Modification Response, seq 100: answers a request
#                 that is not in the capture, not frame 1
#   3  CP -> UP   Session Modification Request, seq 200
#   4  UP -> CP   Session Modification Response, seq 200: answers frame 3
#   5  CP -> UP   Session Modification Request, seq 300
#   6  UP -> CP   Session Report Request, seq 300: the other node uses the
#                 same sequence number while frame 5 is outstanding
#   7  CP -> UP   Session Report Response, seq 300: answers frame 6
#   8  UP -> CP   Session Modification Response, seq 300: answers frame 5
#   9  CP -> UP   Heartbeat Request, seq 400
#  10  UP -> CP   Version Not Supported Response, seq 400: answers frame 9

import struct
import sys

PFCP_PORT = 8805

CP = (10, 0, 4, 1)
UP = (10, 0, 4, 2)

HEARTBEAT_REQUEST = 1
VERSION_NOT_SUPPORTED_RESPONSE = 11
SESSION_MODIFICATION_REQUEST = 52
SESSION_MODIFICATION_RESPONSE = 53
SESSION_REPORT_REQUEST = 56
SESSION_REPORT_RESPONSE = 57

REQUEST_ACCEPTED = 1

CP_SEID = 0xc1
UP_SEID = 0xa1


def ie(ie_type, value):
    return struct.pack('!HH', ie_type, len(value)) + value


def cause_ie(cause=REQUEST_ACCEPTED):
    return ie(19, bytes((cause,)))


def recovery_time_stamp_ie():
    return ie(96, struct.pack('!I', 0xe0000000))


def pfcp(msg_type, seid, seq, *ies):
    body = b''.join(ies)
    # Flags: version 1, SEID present
    return struct.pack('!BBHQ', 0x21, msg_type, 12 + len(body), seid) + \
        struct.pack('!I', seq << 8) + body


def pfcp_node(msg_type, seq, *ies):
    body = b''.join(ies)
    # Flags: version 1, no SEID
    return struct.pack('!BBH', 0x20, msg_type, 4 + len(body)) + \
        struct.pack('!I', seq << 8) + body


def frame(src, dst, payload):
    eth = b'\x00\x11\x22\x33\x44\x55' + b'\x66\x77\x88\x99\xaa\xbb' + b'\x08\x00'
    udp = struct.pack('!HHHH', PFCP_PORT, PFCP_PORT, 8 + len(payload), 0)
    total = 20 + len(udp) + len(payload)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total, 0, 0x4000, 64, 17, 0,
                     bytes(src), bytes(dst))
    return eth + ip + udp + payload


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'pfcp_matching.pcap'
    frames = [
        frame(UP, CP, pfcp(SESSION_REPORT_REQUEST, CP_SEID, 100)),
        frame(UP, CP, pfcp(SESSION_MODIFICATION_RESPONSE, CP_SEID, 100, cause_ie())),
        frame(CP, UP, pfcp(SESSION_MODIFICATION_REQUEST, UP_SEID, 200)),
        frame(UP, CP, pfcp(SESSION_MODIFICATION_RESPONSE, CP_SEID, 200, cause_ie())),
        frame(CP, UP, pfcp(SESSION_MODIFICATION_REQUEST, UP_SEID, 300)),
        frame(UP, CP, pfcp(SESSION_REPORT_REQUEST, CP_SEID, 300)),
        frame(CP, UP, pfcp(SESSION_REPORT_RESPONSE, UP_SEID, 300, cause_ie())),
        frame(UP, CP, pfcp(SESSION_MODIFICATION_RESPONSE, CP_SEID, 300, cause_ie())),
        frame(CP, UP, pfcp_node(HEARTBEAT_REQUEST, 400, recovery_time_stamp_ie())),
        frame(UP, CP, pfcp_node(VERSION_NOT_SUPPORTED_RESPONSE, 400)),
    ]
    with open(path, 'wb') as f:
        # pcap global header, LINKTYPE_ETHERNET (1)
        f.write(struct.pack('!IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, rec in enumerate(frames):
            f.write(struct.pack('!IIII', i, 0, len(rec), len(rec)))
            f.write(rec)


if __name__ == '__main__':
    main()
