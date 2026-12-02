#!/usr/bin/env python3
# Generates test/captures/ros_reused_invokeid.pcap.gz
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later

# DAP association (ROS without RTSE) over TCP port 102 with three Read
# operations that all use invoke ID 1 (the ID is free again once the
# result is in), each followed by its result. Each result must be linked
# to the request that precedes it, in one pass and in two passes.
# usage: mkros_reused_invokeid.py <outdir>
import gzip
import os
import sys

sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
from x500lib import (
    CTX_DAP,
    DN_ALICE,
    OID_DAP_AC,
    OID_DAP_AS,
    SEQ,
    SET,
    Assoc,
    X,
    write_pcap,
)

out = sys.argv[1] if len(sys.argv) > 1 else '.'
READ = 1

frames = []
a = Assoc(frames, 41001, OID_DAP_AC, [(CTX_DAP, OID_DAP_AS)])
a.open()
for _ in range(3):
    a.iid = 0                       # every invoke uses invoke ID 1
    a.op(READ, SET(X(0, DN_ALICE)), SET(X(0, SEQ(X(0, DN_ALICE)))))
a.close()

path = os.path.join(out, 'ros_reused_invokeid.pcap')
write_pcap(path, frames)
with open(path, 'rb') as f:
    data = f.read()
with open(path + '.gz', 'wb') as f:
    f.write(gzip.compress(data, 9, mtime=0))
os.remove(path)
