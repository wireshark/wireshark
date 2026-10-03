#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate the pcapng process information block test captures.

process_info_wireshark_cb.pcapng has a little-endian and a big-endian
section, each with one Ethernet interface, with process information carried
in Wireshark custom blocks (PEN 32622, block entry type 3), whose entries are
little-endian in both sections:

    Section 1 (little-endian):
        PIB 0: process 1234, with every option and a comment in the entry
        PIB 1: process 4321, with no options
        Frame 1: UDP packet from process 1234 (epb_processid_threadid)
        Frame 2: a Wireshark custom block with an unknown entry type (99),
                 which is kept as an opaque custom block record
        Frame 3: UDP packet from process 4321
    Section 2 (big-endian):
        PIB 2: process 77, with a name and a user ID in the entry and a
               comment among the options of the custom block itself
        Frame 4: UDP packet from process 77

process_info_darwin_dpib.pcapng has one little-endian section with legacy
Darwin process information blocks (block type 0x80000001), as written by
tcpdump on Darwin, and packets that refer to them; process_info_darwin_dpib_be.pcapng
is the same in a big-endian section. The Darwin integer fields (the process
ID of the block and the values of the per-packet options) are little-endian
in both, as they are by design whatever the byte order of the section is;
the block and option headers follow the section:

        DPIB 0: process 501 "mDNSResponder", with a UUID
        DPIB 1: process 1 "launchd"
        Frame 1: UDP packet with darwin_dpib_id 0
        Frame 2: UDP packet with darwin_dpib_id 1
        Frame 3: UDP packet with darwin_dpib_id 0 and darwin_edpib_id 1

process_info_several.pcapng has one little-endian section with packets that
belong to several processes, one epb_processid_threadid option each:

        PIB 0: process 10 "sender"
        PIB 1: process 20 "receiver"
        PIB 2: process 30 "other"
        Frame 1: UDP packet from process 10 to processes 20 and 30
        Frame 2: UDP packet with process 20 only

process_info_pid_reuse.pcapng has one little-endian section with several
Wireshark process information blocks for the same process ID, to test which
one a packet is matched with:

        PIB 0: process 500 "first", started 10 us before the base time
        PIB 1: process 500 "second", started 20 us after the base time
        PIB 2: process 600 "old", no start time
        PIB 3: process 600 "new", no start time
        Frame 1: process 500, 5 us after the base time ("first")
        Frame 2: process 500, 25 us after the base time ("second")
        Frame 3: process 500, 100 us before the base time ("second": every
                 block started later, so the clocks disagree and the last
                 block before the packet is taken)
        Frame 4: process 600 ("new", the last block)
        Frame 5: process 700, for which there is no block

process_info_pid_reuse_order.pcapng has one little-endian section in which
the blocks for a process ID are interleaved with the packets, as a writer
that describes a process before the first packet it attributes to it does,
so that the position of a block in the file decides:

        PIB 0: process 500 "first", no start time
        Frame 1, 2: process 500 ("first")
        PIB 1: process 500 "second", no start time
        Frame 3, 4: process 500 ("second", the last block before them)
        PIB 2: process 600 "a", started 5 s after the base time
        Frame 5: process 600 at the base time ("a": started later, but the
                 only block before the packet)
        PIB 3: process 600 "b", started 6 s after the base time
        Frame 6: process 600, 1 us after the base time ("b": both started
                 later, the last block before the packet)
        PIB 4: process 800 "x", started 1 s before the base time
        PIB 5: process 800 "y", started 10 s after the base time
        Frame 7: process 800 at the base time ("x": "y" started later)
        Frame 8: process 700 ("late", the only block, which comes after)
        PIB 6: process 700 "late", no start time

The hex dump of the custom data of each Wireshark custom block (everything
after the PEN) of process_info_wireshark_cb.pcapng, as needed by the tests,
is printed.
"""
import os
import struct

SHB_TYPE = 0x0A0D0D0A
IDB_TYPE = 0x00000001
EPB_TYPE = 0x00000006
CB_COPY_TYPE = 0x00000BAD
LEGACY_DPIB_TYPE = 0x80000001
BYTE_ORDER_MAGIC = 0x1A2B3C4D
LINKTYPE_ETHERNET = 1

OPT_ENDOFOPT = 0
OPT_COMMENT = 1
OPT_EPB_FLAGS = 2
OPT_EPB_PROCESSID_THREADID = 8
EPB_FLAGS_INBOUND = 1
EPB_FLAGS_OUTBOUND = 2
OPT_EPB_DARWIN_DPIB_ID = 32769
OPT_EPB_DARWIN_EDPIB_ID = 32771

OPT_PIB_NAME = 2
OPT_PIB_PATH = 3
OPT_PIB_CMDLINE = 4
OPT_PIB_PPID = 5
OPT_PIB_UID = 6
OPT_PIB_USER = 7
OPT_PIB_UUID = 8
OPT_PIB_STARTTIME = 9

OPT_DPIB_NAME = 2
OPT_DPIB_UUID = 4

PEN_WIRESHARK = 32622
WIRESHARK_CB_ENTRY_PROCESS_INFORMATION = 3

UUID = bytes.fromhex("6b8b4567327b23c6643c986966334873")


def pad4(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 4)


def ipv4_checksum(header: bytes) -> int:
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip_packet(seq: int, src: str, dst: str, sport: int, dport: int, proto: str, payload_len: int) -> bytes:
    """A minimal Ethernet/IPv4 packet carrying UDP or TCP with a payload of the given length."""
    payload = struct.pack(">I", seq) + b"x" * (payload_len - 4)
    if proto == "udp":
        transport = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
        proto_num = 17
    else:
        # A data segment: sequence and acknowledgement numbers, PSH and ACK set.
        transport = struct.pack(">HHIIBBHHH", sport, dport, seq * 1000, 1, 5 << 4, 0x18, 65535, 0, 0) + payload
        proto_num = 6
    src_bytes = bytes(int(x) for x in src.split("."))
    dst_bytes = bytes(int(x) for x in dst.split("."))
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), seq, 0, 64, proto_num, 0, src_bytes, dst_bytes)
    ip = ip[:10] + struct.pack(">H", ipv4_checksum(ip)) + ip[12:]
    eth = bytes.fromhex("000000000002") + bytes.fromhex("000000000001") + b"\x08\x00"
    return eth + ip + transport


def udp_packet(seq: int) -> bytes:
    """A minimal Ethernet/IPv4/UDP packet with a 4-byte payload."""
    return ip_packet(seq, "10.0.0.1", "10.0.0.2", 40000, 40001, "udp", 4)


def options(endian: str, opts) -> bytes:
    """Encode a list of (code, value) options, or nothing if the list is empty."""
    if not opts:
        return b""
    out = b""
    for code, value in opts:
        out += struct.pack(endian + "HH", code, len(value)) + pad4(value)
    return out + struct.pack(endian + "HH", OPT_ENDOFOPT, 0)


def block(endian: str, block_type: int, body: bytes) -> bytes:
    body = pad4(body)
    total_length = 12 + len(body)
    return (struct.pack(endian + "II", block_type, total_length) + body +
            struct.pack(endian + "I", total_length))


def shb(endian: str) -> bytes:
    # Byte-order magic, major/minor version, section length (unspecified).
    return block(endian, SHB_TYPE, struct.pack(endian + "IHHq", BYTE_ORDER_MAGIC, 1, 0, -1))


def idb(endian: str) -> bytes:
    # LinkType, reserved, SnapLen; no options, so if_tsresol is 10^-6.
    return block(endian, IDB_TYPE, struct.pack(endian + "HHI", LINKTYPE_ETHERNET, 0, 65535))


def epb(endian: str, timestamp_us: int, packet: bytes, opts) -> bytes:
    body = struct.pack(endian + "IIIII", 0, timestamp_us >> 32, timestamp_us & 0xFFFFFFFF,
                       len(packet), len(packet))
    body += pad4(packet)
    body += options(endian, opts)
    return block(endian, EPB_TYPE, body)


def wireshark_cb_custom_data(entry_type: int, entry_data: bytes, cb_opts: bytes = b"") -> bytes:
    """The custom data of a Wireshark custom block: the entry, which is
    little-endian whatever the byte order of the section, and the options
    of the block, which are given already encoded."""
    return struct.pack("<II", entry_type, len(entry_data)) + pad4(entry_data) + cb_opts


def wireshark_cb(endian: str, custom_data: bytes) -> bytes:
    return block(endian, CB_COPY_TYPE, struct.pack(endian + "I", PEN_WIRESHARK) + custom_data)


def pib_entry(pid: int, opts) -> bytes:
    """The body of a Process Information Block, little-endian."""
    return struct.pack("<I", pid) + options("<", opts)


def legacy_dpib(endian: str, pid: int, opts) -> bytes:
    # The Darwin integer fields are little-endian whatever the byte order of
    # the section is; the block and option headers follow the section.
    return block(endian, LEGACY_DPIB_TYPE, struct.pack("<I", pid) + options(endian, opts))


def write(name: str, data: bytes) -> None:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    with open(path, "wb") as f:
        f.write(data)
    print(f"wrote {path} ({len(data)} bytes)")


def gen_wireshark_cb() -> None:
    base_ts = 1_757_500_000_000_000  # 2025-09-10T10:26:40Z in microseconds
    custom_data = [
        wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION, pib_entry(1234, [
            (OPT_PIB_NAME, b"curl"),
            (OPT_PIB_PATH, b"/usr/bin/curl"),
            (OPT_PIB_CMDLINE, b"curl\x00https://example.com/"),
            (OPT_PIB_PPID, struct.pack("<I", 1)),
            (OPT_PIB_UID, struct.pack("<I", 1000)),
            (OPT_PIB_USER, b"alice"),
            (OPT_PIB_UUID, UUID),
            (OPT_PIB_STARTTIME, struct.pack("<Q", 1767225600000000000)),
            (OPT_COMMENT, b"first process"),
        ])),
        wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION, pib_entry(4321, [])),
        wireshark_cb_custom_data(99, b"hello"),
        wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION, pib_entry(77, [
            (OPT_PIB_NAME, b"sshd"),
            (OPT_PIB_UID, struct.pack("<I", 0)),
        ]), options(">", [(OPT_COMMENT, b"section two")])),
    ]
    out = shb("<") + idb("<")
    out += wireshark_cb("<", custom_data[0])
    out += wireshark_cb("<", custom_data[1])
    out += epb("<", base_ts + 1, udp_packet(1), [(OPT_EPB_PROCESSID_THREADID, struct.pack("<II", 1234, 0))])
    out += wireshark_cb("<", custom_data[2])
    out += epb("<", base_ts + 2, udp_packet(2), [(OPT_EPB_PROCESSID_THREADID, struct.pack("<II", 4321, 0))])
    out += shb(">") + idb(">")
    out += wireshark_cb(">", custom_data[3])
    out += epb(">", base_ts + 3, udp_packet(3), [(OPT_EPB_PROCESSID_THREADID, struct.pack(">II", 77, 0))])
    write("process_info_wireshark_cb.pcapng", out)
    for i, data in enumerate(custom_data):
        print(f"custom data {i}: {data.hex()}")


def gen_darwin_dpib(endian: str = "<", suffix: str = "") -> None:
    base_ts = 1_757_500_000_000_000
    out = shb(endian) + idb(endian)
    out += legacy_dpib(endian, 501, [(OPT_DPIB_NAME, b"mDNSResponder"), (OPT_DPIB_UUID, UUID)])
    out += legacy_dpib(endian, 1, [(OPT_DPIB_NAME, b"launchd")])
    # The values of the Darwin options are little-endian as well.
    out += epb(endian, base_ts + 1, udp_packet(1), [(OPT_EPB_DARWIN_DPIB_ID, struct.pack("<I", 0))])
    out += epb(endian, base_ts + 2, udp_packet(2), [(OPT_EPB_DARWIN_DPIB_ID, struct.pack("<I", 1))])
    out += epb(endian, base_ts + 3, udp_packet(3), [(OPT_EPB_DARWIN_DPIB_ID, struct.pack("<I", 0)),
                                                    (OPT_EPB_DARWIN_EDPIB_ID, struct.pack("<I", 1))])
    write(f"process_info_darwin_dpib{suffix}.pcapng", out)


def gen_stats() -> None:
    """process_info_stats.pcapng: the sockets of a few processes, with the
    direction of each packet recorded, for the process statistics."""
    base_ts = 1_757_700_000_000_000

    def pib(pid: int, name: bytes) -> bytes:
        return wireshark_cb("<", wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION,
                                                          pib_entry(pid, [(OPT_PIB_NAME, name)])))

    def packet(seq: int, pids, direction, src: str, dst: str, sport: int, dport: int, proto: str, payload_len: int) -> bytes:
        """One packet; pids is a process ID or a list of them, in the order they are to be recorded."""
        if isinstance(pids, int):
            pids = [pids]
        opts = [(OPT_EPB_PROCESSID_THREADID, struct.pack("<II", pid, 0)) for pid in pids]
        if direction is not None:
            opts.insert(0, (OPT_EPB_FLAGS, struct.pack("<I", direction)))
        return epb("<", base_ts + seq, ip_packet(seq, src, dst, sport, dport, proto, payload_len), opts)

    out = shb("<") + idb("<")
    out += pib(100, b"curl") + pib(200, b"sshd") + pib(300, b"nginx") + pib(101, b"curl")
    out += packet(1, 100, EPB_FLAGS_OUTBOUND, "10.0.0.1", "93.184.216.34", 40000, 443, "tcp", 100)
    out += packet(2, 100, EPB_FLAGS_INBOUND, "93.184.216.34", "10.0.0.1", 443, 40000, "tcp", 500)
    out += packet(3, 100, EPB_FLAGS_OUTBOUND, "10.0.0.1", "93.184.216.34", 40000, 443, "tcp", 100)
    # A server socket: its first packet is received, its answer sent.
    out += packet(4, 200, EPB_FLAGS_INBOUND, "10.0.0.9", "10.0.0.1", 5555, 22, "tcp", 60)
    out += packet(5, 200, EPB_FLAGS_OUTBOUND, "10.0.0.1", "10.0.0.9", 22, 5555, "tcp", 200)
    # No direction recorded: not counted in the table.
    out += packet(6, 100, None, "10.0.0.1", "93.184.216.34", 40000, 443, "tcp", 100)
    out += packet(7, 100, EPB_FLAGS_OUTBOUND, "10.0.0.1", "8.8.8.8", 50000, 9999, "udp", 40)
    # Over loopback both ends are on this host: the packet is recorded as sent,
    # with the sending process first.
    out += packet(8, [100, 300], EPB_FLAGS_OUTBOUND, "127.0.0.1", "127.0.0.1", 40001, 80, "tcp", 70)
    out += packet(9, [300, 100], EPB_FLAGS_OUTBOUND, "127.0.0.1", "127.0.0.1", 80, 40001, "tcp", 300)
    # Two instances of one program, e.g. sharing a socket: one row.
    out += packet(10, [100, 101], EPB_FLAGS_OUTBOUND, "10.0.0.1", "8.8.8.8", 50000, 9999, "udp", 40)
    write("process_info_stats.pcapng", out)


def gen_pid_reuse() -> None:
    base_ts = 1_757_500_000_000_000

    def pib(pid: int, name: bytes, start_offset_us=None) -> bytes:
        opts = [(OPT_PIB_NAME, name)]
        if start_offset_us is not None:
            opts.append((OPT_PIB_STARTTIME, struct.pack("<Q", (base_ts + start_offset_us) * 1000)))
        return wireshark_cb("<", wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION,
                                                          pib_entry(pid, opts)))

    def packet(seq: int, offset_us: int, pid: int) -> bytes:
        return epb("<", base_ts + offset_us, udp_packet(seq),
                   [(OPT_EPB_PROCESSID_THREADID, struct.pack("<II", pid, 0))])

    out = shb("<") + idb("<")
    out += pib(500, b"first", -10) + pib(500, b"second", 20)
    out += pib(600, b"old") + pib(600, b"new")
    out += packet(1, 5, 500)
    out += packet(2, 25, 500)
    out += packet(3, -100, 500)
    out += packet(4, 1, 600)
    out += packet(5, 2, 700)
    write("process_info_pid_reuse.pcapng", out)


def gen_pid_reuse_order() -> None:
    base_ts = 1_757_600_000_000_000

    def pib(pid: int, name: bytes, start_offset_us=None) -> bytes:
        opts = [(OPT_PIB_NAME, name)]
        if start_offset_us is not None:
            opts.append((OPT_PIB_STARTTIME, struct.pack("<Q", (base_ts + start_offset_us) * 1000)))
        return wireshark_cb("<", wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION,
                                                          pib_entry(pid, opts)))

    def packet(seq: int, offset_us: int, pid: int) -> bytes:
        return epb("<", base_ts + offset_us, udp_packet(seq),
                   [(OPT_EPB_PROCESSID_THREADID, struct.pack("<II", pid, 0))])

    out = shb("<") + idb("<")
    out += pib(500, b"first")
    out += packet(1, 0, 500) + packet(2, 1, 500)
    out += pib(500, b"second")
    out += packet(3, 2, 500) + packet(4, 3, 500)
    out += pib(600, b"a", 5_000_000)
    out += packet(5, 0, 600)
    out += pib(600, b"b", 6_000_000)
    out += packet(6, 1, 600)
    out += pib(800, b"x", -1_000_000) + pib(800, b"y", 10_000_000)
    out += packet(7, 0, 800)
    out += packet(8, 0, 700)
    out += pib(700, b"late")
    write("process_info_pid_reuse_order.pcapng", out)


def gen_several_processes() -> None:
    """process_info_several.pcapng: packets that belong to several processes,
    one epb_processid_threadid option each, e.g. a multicast datagram and
    its sender and receivers."""
    base_ts = 1_757_600_000_000_000

    def pib(pid: int, name: bytes) -> bytes:
        return wireshark_cb("<", wireshark_cb_custom_data(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION,
                                                          pib_entry(pid, [(OPT_PIB_NAME, name)])))

    def packet(seq: int, pids) -> bytes:
        return epb("<", base_ts + seq, udp_packet(seq),
                   [(OPT_EPB_PROCESSID_THREADID, struct.pack("<II", pid, 0)) for pid in pids])

    out = shb("<") + idb("<")
    out += pib(10, b"sender") + pib(20, b"receiver") + pib(30, b"other")
    out += packet(1, [10, 20, 30])
    out += packet(2, [20])
    write("process_info_several.pcapng", out)


def main() -> None:
    gen_wireshark_cb()
    gen_darwin_dpib()
    # The same in a big-endian section: the Darwin integer fields stay
    # little-endian, so they must be read the same way whatever the section
    # and the host are.
    gen_darwin_dpib(">", "_be")
    gen_pid_reuse()
    gen_stats()
    gen_pid_reuse_order()
    gen_several_processes()


if __name__ == "__main__":
    main()
