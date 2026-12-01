#!/usr/bin/env python3
# NBAP robustness capture generator
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""NBAP over SCTP (PPI 25): messages that used to hit an assertion or write
into the wrong FP conversation structure.

 frame 1: RadioLinkSetupRequestFDD that creates an FP RACH conversation on
          10.0.0.1:5000 and then an HS-DSCH MAC-d flow and an H-RNTI for the
          same address and port (the H-RNTI was written into the 8-octet RACH
          structure);
 frame 2: RadioLinkSetupResponseFDD (uplink) with an HS-DSCH MAC-d flow and an
          H-RNTI (FP conversation data missing: assertion);
 frame 3: CommonTransportChannelSetupRequestFDD with a FACH on 192.0.2.1:4660
 frame 4: AuditRequest with an HS-DSCH MAC-d flow on the same FACH address and
          an H-RNTI (type confusion);
 frame 5: AuditRequest with an HS-DSCH MAC-d flow on 192.0.2.3:4661 and an
          H-RNTI (the conversation has no FP data: assertion);
 frame 6: RadioLinkSetupRequestFDD whose E-DCH logical channel list has 16
          items and whose first item carries a list of 8 extension items
          on 10.0.0.2:5001 (the DDI entry count went past the maximum: assertion).

Usage: mknbap_robust.py [<output directory>]
writes nbap-robust.pcap (rename to nbap_robust.pcap.gz after gzip -9n)
Every packet is built by this script; nothing comes from a real network.
"""
import os
import struct
import sys

sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shared'))
import capgen  # noqa: E402
import nbap_bw  # noqa: E402
from nbap_per import PW, ext_container, ie_container, nbap_pdu  # noqa: E402

ADDR = bytes([10, 0, 0, 1])
PORT = 5000


def binding_id(w):
    w.put(0, 1)
    w.cint(2, 1, 4)
    w.align().raw(struct.pack('>H', PORT))


def tla(w):
    w.put(0, 1)
    w.cint(32, 1, 160)
    w.align().raw(ADDR)


def pdu_of(fn):
    w = PW()
    fn(w)
    return w


def arp(w):
    w.put(0, 1)        # ext
    w.put(0, 1)        # iE-Extensions absent
    w.cint(1, 0, 15)
    w.put(0, 1)
    w.put(0, 1)


def rach_item():
    w = PW()
    w.put(0, 1)                        # ext
    w.put(1, 1)                        # iE-Extensions present
    w.cint(1, 0, 255)                  # CommonTransportChannelID
    # TransportFormatSet
    w.put(0, 1).put(0, 1)
    w.cint(1, 1, 32)                   # DynamicPartList: 1 item
    w.put(0, 1).put(0, 2)              # item ext, no TB size, no iE-Ext
    w.cint(0, 0, 512)                  # nrOfTransportBlocks 0
    w.put(0, 1).put(1, 1)              # ModeDP: notApplicable
    w.put(0, 1).put(0, 2)              # Semi-staticPart ext, no codingRate, no iE-Ext
    w.put(0, 1).cint(0, 0, 4)          # TTI msec-10
    w.put(0, 1).cint(0, 0, 2)          # no-codingTDD
    w.cint(1, 1, 256)                  # rateMatchingAttribute
    w.put(0, 1).cint(0, 0, 4)          # CRC v0
    w.put(0, 1).put(1, 1)              # ModeSSP notApplicable
    ext_container(w, [(102, pdu_of(binding_id)), (104, pdu_of(tla))])
    return w


def hsdsch_flows():
    w = PW()
    w.put(0, 1).put(0, 1)              # ext, no iE-Extensions
    w.cint(1, 1, 8)                    # HSDSCH-MACdFlow-Specific-InfoList: 1
    w.put(0, 1).put(0b110, 3)          # item ext, bindingID+TLA present
    w.cint(0, 0, 7)                    # HSDSCH-MACdFlow-ID 0
    arp(w)
    binding_id(w)
    tla(w)
    w.cint(1, 1, 8)                    # PriorityQueue-InfoList: 1
    w.put(0, 1).put(0, 3)              # ext, 3 optionals absent
    w.cint(0, 0, 7)                    # priorityQueueId
    w.cint(0, 0, 7)                    # associatedHSDSCH-MACdFlow
    w.cint(1, 0, 15)                   # schedulingPriorityIndicator
    w.put(0, 1).cint(0, 0, 15)         # T1 v10
    w.put(0, 1).cint(0, 0, 6)          # MAC-hsWindowSize v4
    w.cint(1, 1, 8)                    # MACdPDU-Size-Indexlist: 1
    w.put(0, 1).put(0, 1)              # ext, no iE-Ext
    w.cint(0, 0, 7)                    # SID
    w.put(0, 1).cint(336, 1, 5000)     # MACdPDU-Size
    w.put(0, 1).put(0, 1)              # RLC-Mode rLC-AM
    return w


def hrnti():
    w = PW()
    w.cint(0x4141, 0, 65535)
    return w


def msg(ies, exts):
    w = PW()
    w.put(0, 1)                        # ext
    w.put(1 if exts else 0, 1)         # protocolExtensions
    ie_container(w, ies)
    if exts:
        ext_container(w, exts)
    return w


def hsdsch_flows_to_delete(n):
    w = PW()
    w.cint(n, 1, 8)                    # SIZE (1..maxNrOfMACdFlows)
    for i in range(n):
        w.put(0, 1)                    # ext
        w.put(0, 1)                    # iE-Extensions absent
        w.cint(i, 0, 7)                # HSDSCH-MACdFlow-ID
    return w


def rl_specific_edch_info():
    w = PW()
    w.put(0, 1)                        # ext
    w.put(0, 4)                        # 4 optionals absent
    w.cint(1, 1, 8)                    # RL-Specific-E-DCH-Information: 1 item
    w.put(0, 1)                        # item ext
    w.put(0b110, 3)                    # bindingID, transportlayeraddress present
    w.cint(0, 0, 7)                    # e-DCH-MACdFlow-ID 0
    # BindingID OCTET STRING (SIZE (1..4, ...)): 2 octets
    w.put(0, 1)
    w.cint(2, 1, 4)
    w.align().raw(struct.pack('>H', 5001))
    # TransportLayerAddress BIT STRING (SIZE (1..160, ...)): 32 bits IPv4
    w.put(0, 1)
    w.cint(32, 1, 160)
    w.align().raw(bytes([10, 0, 0, 2]))
    return w


def edch_fdd_information(n_lc):
    w = PW()
    w.put(0, 1)                        # ext
    w.put(0, 5)                        # 5 optionals absent
    # E-DCH-MACdFlows-Information
    w.put(0, 1)                        # ext
    w.put(0, 1)                        # iE-Extensions absent
    w.cint(1, 1, 8)                    # E-DCH-MACdFlow-Specific-InfoList: 1 item
    # E-DCH-MACdFlow-Specific-InfoItem
    w.put(0, 1)                        # ext
    w.put(0, 4)                        # tnlQos, mux list, bundling, iE-Ext absent
    w.cint(0, 0, 7)                    # e-DCH-MACdFlow-ID 0
    # AllocationRetentionPriority
    w.put(0, 1)                        # ext
    w.put(0, 1)                        # iE-Extensions absent
    w.cint(1, 0, 15)                   # priorityLevel
    w.put(0, 1)                        # pre-emptionCapability
    w.put(0, 1)                        # pre-emptionVulnerability
    w.put(0, 1).put(0, 1)              # PayloadCRC-PresenceIndicator: ext, cRC-Included
    w.cint(3, 0, 15)                   # Maximum-Number-of-Retransmissions-For-E-DCH
    w.cint(0, 0, 6)                    # E-DCH-HARQ-PO-FDD
    w.put(0, 1).put(1, 1)              # E-DCH-Grant-Type-Information: scheduled (NULL)
    # E-DCH-LogicalChannelInformation SIZE (1..16)
    w.cint(n_lc, 1, 16)
    for i in range(n_lc):
        w.put(0, 1)                    # ext
        w.put(0b01 if i == 0 else 0b00, 2)  # mACesGuaranteedBitRate, iE-Extensions
        w.cint(1 + (i % 15), 1, 15)    # LogicalChannelID
        w.cint(1, 0, 15)               # SchedulingPriorityIndicator
        w.put(0, 1)                    # SchedulingInformation included
        w.cint(i, 0, 62)               # E-DCH-DDI-Value
        w.cint(1, 1, 32)               # E-DCH-MACdPDU-SizeList: 1 item
        w.put(0, 1)                    # item ext
        w.put(0, 1)                    # iE-Extensions absent
        w.put(0, 1)                    # MACdPDU-Size ext
        w.cint(336, 1, 5000)
        if i == 0:
            ext_container(w, [(614, hsdsch_flows_to_delete(8))])
    return w


def ddi_message(n_lc):
    msg = PW()
    msg.put(0, 1)                      # RadioLinkSetupRequestFDD ext
    msg.put(1, 1)                      # protocolExtensions present
    msg.cint(0, 0, 65535)              # protocolIEs: none
    ext_container(msg, [(686, rl_specific_edch_info()),
                        (667, edch_fdd_information(n_lc))])
    return nbap_pdu(0, 27, 1, msg)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    bw_port, bw_addr = 0x1234, bytes([192, 0, 2, 1])
    pdus = [
        # RACH conversation, then the H-RNTI of an HS-DSCH flow on the same port
        nbap_pdu(0, 27, 1, msg([(196, rach_item())], [(613, hsdsch_flows()), (535, hrnti())])),
        # RadioLinkSetupResponseFDD: successfulOutcome, link direction uplink
        nbap_pdu(1, 27, 1, msg([], [(613, hsdsch_flows()), (535, hrnti())])),
        nbap_bw.nbap_pdu(12, 1, nbap_bw.msg(ies=[(121, nbap_bw.fach_list(bw_port, bw_addr))])),
        nbap_bw.nbap_pdu(0, 2, nbap_bw.msg(exts=[(613, nbap_bw.macdflows_info(bw_port, bw_addr)),
                                                 (535, nbap_bw.BW().u16(0x4242))])),
        nbap_bw.nbap_pdu(0, 2, nbap_bw.msg(exts=[(613, nbap_bw.macdflows_info(0x1235, bytes([192, 0, 2, 3]))),
                                                 (535, nbap_bw.BW().u16(0x4242))])),
        ddi_message(16),
    ]
    frames = []
    for i, p in enumerate(pdus):
        chunk = capgen.sctp_data(p, i + 1, 25)
        frames.append(capgen.eth(capgen.ipv4(capgen.sctp(chunk, 5000, 5000, 1), 132,
                                             src=capgen.IP4_A, dst=capgen.IP4_B, ident=i + 1),
                                 0x0800))
    capgen.write_pcap(os.path.join(outdir, 'nbap-robust.pcap'), frames)


if __name__ == '__main__':
    main()
