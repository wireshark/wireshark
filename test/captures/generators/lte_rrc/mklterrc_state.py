#!/usr/bin/env python3
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generator for lterrc_state.pcapng (committed as
test/captures/lterrc_state.pcapng.gz).

Usage: mklterrc_state.py <outdir>

Two interfaces:

  * IEEE 802.11: one QoS data frame with an A-MSDU of 8 MSDUs, each an
    LLC/IPv4/UDP:4729 GSMTAP LTE RRC UL-DCCH message. MSDUs 1 to 7 nest
    LTE ULInformationTransferMRDC -> NR -> LTE -> NR, where the last NR
    message is cut short and throws; the throw is caught in
    nr_rrc_call_dissector() inside the same frame. The 8th MSDU is a valid
    LTE -> NR -> LTE -> NR -> LTE message. The nesting counter of the frame
    must be restored after each throw, or the 8th message is refused with
    "nesting too deep".
  * Ethernet: PDCP-LTE UDP framing (mkpdcp-lte.py helpers) for UE 9 with
    SecurityModeCommand, SecurityModeComplete, a ciphered PDU,
    SecurityModeFailure and PDUs after it. The failure reverts the security
    settings of the UE on the first pass only.
"""
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'shared'))
import capgen


def load_pdcp():
    spec = importlib.util.spec_from_file_location(
        'mkpdcp_lte', os.path.join(HERE, '..', 'pdcp_lte', 'mkpdcp-lte.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def octets(self, data):
        n = len(data)
        assert n < 128
        self.put(n, 8)
        for b in data:
            self.put(b, 8)

    def tobytes(self):
        b = self.bits + [0] * ((-len(self.bits)) % 8)
        return bytes(int(''.join(map(str, b[i:i + 8])), 2)
                     for i in range(0, len(b), 8))


def lte_ul_dcch(nr_payload):
    w = Bits()
    w.put(1, 1)      # messageClassExtension
    w.put(0, 1)      # c2
    w.put(7, 4)      # ulInformationTransferMRDC-r15
    w.put(0, 1)      # criticalExtensions: c1
    w.put(0, 2)      # ulInformationTransferMRDC-r15
    if nr_payload is None:
        w.put(0, 3)
    else:
        w.put(0b100, 3)  # ul-DCCH-MessageNR-r15 present
        w.octets(nr_payload)
    return w.tobytes()


def nr_ul_dcch(lte_payload):
    w = Bits()
    w.put(0, 1)      # c1
    w.put(13, 4)     # ulInformationTransferMRDC
    w.put(0, 1)      # criticalExtensions: c1
    w.put(0, 2)      # ulInformationTransferMRDC
    w.put(0b0100, 4)  # ul-DCCH-MessageEUTRA present
    w.octets(lte_payload)
    return w.tobytes()


TRUNCATED_NR = nr_ul_dcch(lte_ul_dcch(None))[:1]   # throws inside NR
LEAKER = lte_ul_dcch(nr_ul_dcch(lte_ul_dcch(TRUNCATED_NR)))
# two LTE to NR levels: needs nesting counter 2 of 8
VICTIM = lte_ul_dcch(nr_ul_dcch(lte_ul_dcch(nr_ul_dcch(lte_ul_dcch(None)))))


def gsmtap_lte_rrc_ul_dcch(rrc):
    # version 2, hdr_len 4 words, type 0x0d (LTE RRC), sub_type 3 (UL-DCCH)
    return struct.pack('!BBBBHBBIBBBB', 2, 4, 0x0d, 0, 0, 0, 0, 0,
                       3, 0, 0, 0) + rrc


def msdu(rrc, n):
    src = capgen.ip4('192.0.2.1')
    dst = capgen.ip4(f'192.0.2.{10 + n}')
    udp = capgen.udp(gsmtap_lte_rrc_ul_dcch(rrc), 40000, 4729, src=src, dst=dst)
    ip = capgen.ipv4(udp, 17, src=src, dst=dst)
    llc = b'\xaa\xaa\x03\x00\x00\x00\x08\x00' + ip
    return (b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01'
            + struct.pack('!H', len(llc)) + llc)


def amsdu_frame(subs):
    body = b''
    for i, rrc in enumerate(subs):
        sf = msdu(rrc, i)
        if i != len(subs) - 1:
            sf += b'\0' * ((4 - len(sf) % 4) % 4)
        body += sf
    hdr = (struct.pack('<BBH', 0x88, 0x00, 0) + b'\x02\x00\x00\x00\x00\x02'
           + b'\x02\x00\x00\x00\x00\x01' + b'\x02\x00\x00\x00\x00\x03'
           + struct.pack('<H', 0x10) + struct.pack('<BB', 0x80, 0))
    return hdr + body


def pdcp_frames(m):
    """PDCP-LTE UDP frames for UE 9."""
    R = m.R
    f = []

    def add(plane, d, rrc, chid=1, mac=b'\0\0\0\0', sn=0):
        f.append(m.hdr(plane, 0, d=d, chan=m.DCCH, ueid=9, chid=chid)
                 + m.dcch(sn, rrc, mac))

    add(m.SIG, m.UL, R['ul_setupcompl'], sn=0)
    add(m.SIG, m.DL, R['dl_reconf'], sn=0)
    add(m.SIG, m.DL, m.smc(2, 2), sn=1)
    add(m.SIG, m.UL, R['ul_smcompl'], sn=1)
    # ciphered: shown as data
    add(m.SIG, m.DL, R['dl_reconf'], sn=2, mac=bytes.fromhex('a1b2c3d4'))
    add(m.SIG, m.UL, R['ul_smfail'], sn=2)
    add(m.SIG, m.DL, R['dl_infotr'], sn=3)
    add(m.SIG, m.UL, R['ul_infotr'], sn=3)
    return f


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    m = load_pdcp()
    w = capgen.Pcapng()
    wlan = w.interface(105)
    eth = w.interface(capgen.LINKTYPE_ETHERNET)
    n = 0

    def ts():
        nonlocal n
        n += 1
        return capgen.ts_seconds(n)

    w.packet(wlan, amsdu_frame([LEAKER] * 7 + [VICTIM]), ts=ts())
    for i, p in enumerate(pdcp_frames(m)):
        w.packet(eth, m.udp_frame(p, i), ts=ts())
    w.write(os.path.join(outdir, 'lterrc_state.pcapng'))


if __name__ == '__main__':
    main()
