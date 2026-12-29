#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
'''Linux cooked capture (SLL) dissector tests (packet-sll.c).'''

import struct
import subprocess

import pytest
from change_select import TSHARK

pytestmark = pytest.mark.affected_by(
    'epan/dissectors/packet-sll*',
    'test/captures/sll*',
    TSHARK,
)

DLT_LINUX_SLL2 = 276


def sll2_pcap(path, packet_types):
    '''SLL2 frames whose Link-layer address length byte is not zero.'''
    # Protocol type, reserved, interface index, ARPHRD_ETHER, packet type,
    # address length, 8 address bytes, then 4 bytes of payload.
    frames = [struct.pack('>HHIHBB', 0x1234, 0, 1, 1, packet_type, 6) + bytes(8)
              + b'\xde\xad\xbe\xef' for packet_type in packet_types]
    with open(path, 'wb') as pcap:
        pcap.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, DLT_LINUX_SLL2))
        pcap.writelines(struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame
                        for frame in frames)


class TestSll2PacketType:
    # The SLL2 packet type is one byte at offset 10; the next byte is the
    # address length.  Reading both as a 16-bit packet type made every frame
    # with a non-zero address length look like an unknown packet type.
    def test_packet_type(self, cmd_tshark, test_env, tmp_path):
        info = ('Unicast to us', 'Broadcast', 'Multicast', 'Unicast to another host', 'Sent by us')
        pcap = tmp_path / 'sll2.pcap'
        sll2_pcap(pcap, range(5))
        out = subprocess.check_output(
            [cmd_tshark, '-r', str(pcap), '-Tfields', '-e', 'sll.pkttype', '-e', 'sll.halen',
             '-e', '_ws.col.info'], encoding='utf-8', env=test_env)
        assert [line.split('\t') for line in out.splitlines()] == [
            [str(packet_type), '6', text] for packet_type, text in enumerate(info)]
