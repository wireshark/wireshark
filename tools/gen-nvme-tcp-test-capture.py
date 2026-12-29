#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Generate a pcapng test capture for the core NVMe dissector (packet-nvme.c)
driven over NVMe/TCP (packet-nvme-tcp.c).

nvme-tcp-admin.pcapng  (F1-F8 below, the rest per build_admin_capture)
  A single NVMe/TCP connection (host 10.0.0.1:55000 <-> controller
  10.0.0.2:4420) carrying Admin-queue CapsuleCommand PDUs.  Each command
  exercises one arm of the admin-queue opcode switch in dissect_nvme_cmd()
  (epan/dissectors/packet-nvme.c), now the shared
  nvme_dissect_admin_sqe_cdws() helper:

    Frame 1  Identify (06h), CNS=01h Identify Controller   -> CNS/CNTID decode
                                                              + CNS COL_INFO append
    Frame 2  Get Log Page (02h), LID=02h SMART             -> LID decode
                                                              + log-page COL_INFO append
    Frame 3  Set Features (09h), FID=02h Power Management  -> FID decode
    Frame 4  Get Features (0Ah), FID=04h Temperature Thr.  -> FID decode
    Frame 5  Format NVM (80h)                              -> default/unhandled
                                                              CDW10-15 raw decode
    Frame 6  Fabrics Property Get (7Fh, FCTYPE 04h)        -> ATTRIB container
    Frame 7  H2CTermReq with PLEN=20 (< the 24-byte hdr)   -> no ICReq, so not
                                                              a PDU start
    Frame 8  Identify (06h) with CDW2/CDW3 markers set     -> SQE bytes 15:08
                                                              as two dwords

  The commands land on the admin queue (qid 0) without a Fabrics Connect: none
  of the opcodes is an I/O opcode, so nvme-tcp's qid heuristic
  (nvme_cmd_implies_admin_queue) defaults the queue to admin.

nvme-tcp-fdp-events.pcapng  (14 frames, build_fdp_events)
  Get Features FDP Events (FID 1Eh) data that precedes the completion carrying
  its NOET: a successful read in one and in two windows, an FDP Disabled error,
  and a C2HData SUCCESS completion.  Frame map at build_fdp_events.

nvme-tcp-data-ends.pcapng F1-F49  (build_data_ends)
  Log page and Features data that is longer than what the controller has to
  return, and completions with status codes that later specifications assigned.
  Frame map at build_data_ends.

nvme-tcp-io.pcapng F186-F209  (build_data_cut)
  PDUs whose data the snap length cut, with and without padding before the
  data and with Data Offset 0 and later ones.  Frame map at build_data_cut.

nvme-tcp-io.pcapng F210-F223  (build_hdgst_cut)
  PDUs that the snap length cut before the end of their header digest.  Frame
  map at build_hdgst_cut.

Wire format layers (outer to inner):
  Ethernet II            (14 bytes, DLT_EN10MB = 1)
  IPv4                   (20 bytes)
  TCP                    (20 bytes, dport 4420)
  NVMe/TCP CapsuleCmd    (8-byte common header + 64-byte SQE)
"""

import itertools
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapng_testgen import DLT_EN10MB, crc32c, epb, eth, idb, ipv4, shb, tcp

# ---------------------------------------------------------------------------
# Ethernet / IPv4 / TCP framing
# ---------------------------------------------------------------------------

HOST_MAC = bytes.fromhex('020000000001')
CTRL_MAC = bytes.fromhex('020000000002')
HOST_IP  = bytes(map(int, ['10', '0', '0', '1']))
CTRL_IP  = bytes(map(int, ['10', '0', '0', '2']))
HOST_PORT = 55000
CTRL_PORT = 4420   # IANA NVMe/TCP


class Conn:
    """NVMe/TCP connections between HOST and CTRL, one Ethernet frame per PDU."""

    def __init__(self, ident, ts, port=HOST_PORT):
        self.out = bytearray(shb() + idb(DLT_EN10MB))
        self.ident, self.ts, self.port = ident, ts, port
        self.frame_no = 0
        self.seq = {}

    def segment(self, to_ctrl, pdu, port=None):
        """The frame carrying pdu; advances its direction's sequence number."""
        port = self.port if port is None else port
        mine = self.seq.get((port, to_ctrl), 1)
        theirs = self.seq.get((port, not to_ctrl), 1)
        self.seq[port, to_ctrl] = (mine + len(pdu)) & 0xFFFFFFFF
        ident = self.ident + self.frame_no
        if to_ctrl:
            return eth(CTRL_MAC, HOST_MAC, ipv4(HOST_IP, CTRL_IP,
                       tcp(port, CTRL_PORT, mine, theirs, pdu), ident))
        return eth(HOST_MAC, CTRL_MAC, ipv4(CTRL_IP, HOST_IP,
                   tcp(CTRL_PORT, port, mine, theirs, pdu), ident))

    def write(self, frame, caplen=None):
        """Append frame as the next EPB."""
        self.out += epb(frame, self.ts + self.frame_no * 1000, caplen=caplen)
        self.frame_no += 1

    def emit(self, to_ctrl, pdu, port=None, caplen=None):
        """Write pdu in its own frame."""
        self.write(self.segment(to_ctrl, pdu, port), caplen)

# ---------------------------------------------------------------------------
# NVMe/TCP CapsuleCommand PDU
# ---------------------------------------------------------------------------
# Common header (8 bytes): type(1) flags(1) hlen(1) pdo(1) plen(4, LE)
# For a command PDU HLEN covers the common header + the 64-byte SQE.

NVME_TCP_CMD = 0x04

def capsule_cmd_pdu(sqe, data=b'', pdo=0, hdgst=False, ddgst=False,
                    corrupt_ddgst=False):
    """CapsuleCmd PDU: the 8-byte common header, the 64-byte SQE and, with
    `data`, in-capsule data (NVMe/TCP 1.3 Figure 30).

    The defaults are no in-capsule data, no digests and PDO 0.

    `pdo` is the PDU Data Offset; past the header and its digest it inserts
    non-zero alignment padding (Figure 27's CPDA).
    """
    assert len(sqe) == 64
    hlen = 8 + 64
    hdgst_len = NVME_TCP_DIGEST_LENGTH if hdgst else 0
    ddgst_len = NVME_TCP_DIGEST_LENGTH if ddgst else 0
    first = hlen + hdgst_len
    assert pdo == 0 or pdo >= first, \
        'a nonzero PDU Data Offset must be at or after the header and its digest'
    assert pdo % 4 == 0, 'the alignment is counted in dwords'
    assert data or not (pdo or hdgst or ddgst), \
        'the digests and the data offset only mean something with in-capsule data'
    pad = b'\xEE' * (pdo - first) if pdo else b''
    flags = (NVME_TCP_F_HDGST if hdgst else 0) | (NVME_TCP_F_DDGST if ddgst else 0)
    plen = first + len(pad) + len(data) + ddgst_len
    ch = struct.pack('<BBBBI', NVME_TCP_CMD, flags, hlen, pdo & 0xFF, plen)
    unit = ch + sqe
    if hdgst:
        # Covers the header only, and never the padding that follows it.
        unit += struct.pack('<I', crc32c(unit))
    unit += pad + data
    if ddgst:
        # Covers the in-capsule data alone: not the padding in front of it, and
        # not itself.
        value = crc32c(data)
        if corrupt_ddgst:
            value ^= 0xFFFFFFFF
        unit += struct.pack('<I', value)
    assert len(unit) == plen
    return unit

# ---------------------------------------------------------------------------
# 64-byte NVMe Submission Queue Entry
# ---------------------------------------------------------------------------

def sqe(opcode, cid, nsid=0, cdw2=0, cdw3=0, cdw10=0, cdw11=0, cdw12=0,
        cdw13=0, cdw14=0, cdw15=0):
    b = bytearray(64)
    b[0] = opcode & 0xFF
    b[1] = 0x00                                   # PSDT/FUSE
    struct.pack_into('<H', b, 2, cid & 0xFFFF)    # CID
    struct.pack_into('<I', b, 4, nsid & 0xFFFFFFFF)
    struct.pack_into('<I', b, 8, cdw2 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 12, cdw3 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 40, cdw10 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 44, cdw11 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 48, cdw12 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 52, cdw13 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 56, cdw14 & 0xFFFFFFFF)
    struct.pack_into('<I', b, 60, cdw15 & 0xFFFFFFFF)
    return bytes(b)

# Admin opcodes
AQ_GET_LOG_PAGE = 0x02
AQ_IDENTIFY     = 0x06
AQ_SET_FEATURES = 0x09
AQ_GET_FEATURES = 0x0A
AQ_FW_IMG_DOWNLOAD = 0x11
AQ_FORMAT_NVM   = 0x80

# Fabrics command set (NVMe Base 2.3 section 6): opcode 7Fh, with the Fabrics
# Command Type in SQE byte 4 -- which sqe() writes as the low byte of `nsid`.
FABRICS_OPC       = 0x7F
FCTYPE_PROP_GET   = 0x04

# Identify CNS=01h (Controller); Get Log LID=02h (SMART);
# Set FID=02h (Power Mgmt); Get FID=04h (Temperature Threshold);
# Fabrics Property Get: ATTRIB (byte 40, the low byte of CDW10) = 81h --
# Property Return Size 1h (8 bytes) in bits 2:0 plus a set Reserved bit 7
# (NVMe Base 2.3 Figure 585), so the Attributes container item, which spans
# the whole byte, is distinguishable from the size field inside it.
COMMANDS = [
    sqe(AQ_IDENTIFY,     cid=1, cdw10=0x00000001),
    sqe(AQ_GET_LOG_PAGE, cid=2, cdw10=0x00000002),
    sqe(AQ_SET_FEATURES, cid=3, cdw10=0x00000002, cdw11=0x00000001),
    sqe(AQ_GET_FEATURES, cid=4, cdw10=0x00000004),
    sqe(AQ_FORMAT_NVM,   cid=5, cdw10=0x000000AB),
    sqe(FABRICS_OPC,     cid=6, nsid=FCTYPE_PROP_GET, cdw10=0x00000081,
        cdw11=0x00000014),
]

# SQE bytes 15:08 are Command Dwords 2 and 3 (NVMe Base 2.3 Figure 92).
# Distinct, byte-asymmetric markers show a swapped or mis-sized decode.
CDW2_MARKER = 0x11223344
CDW3_MARKER = 0x55667788

CDW23_COMMAND = sqe(AQ_IDENTIFY, cid=7, cdw2=CDW2_MARKER, cdw3=CDW3_MARKER,
                    cdw10=0x00000001)


# ---------------------------------------------------------------------------
# H2CTermReq PDU with a deliberately short PLEN
# ---------------------------------------------------------------------------
# A Termination Request header is 24 bytes, so PLEN 20 is too short. HLEN
# equals PLEN so that the PDU reaches the TermReq decoder.

NVME_TCP_H2C_TERM = 0x02
NVME_TCP_FES_INVALID_PDU_HDR = 0x01


def h2ctermreq_pdu(plen, fes=NVME_TCP_FES_INVALID_PDU_HDR, fei=0):
    ch = struct.pack('<BBBBI', NVME_TCP_H2C_TERM, 0x00, plen & 0xFF, 0x00, plen)
    body = ch + struct.pack('<HI', fes, fei)
    assert len(body) <= plen
    return body + b'\x00' * (plen - len(body))


SHORT_TERMREQ_PLEN = 20


def build():
    conn = Conn(0x1000, 1_700_000_000_000_000)
    pdus = [capsule_cmd_pdu(s) for s in COMMANDS]
    pdus.append(h2ctermreq_pdu(SHORT_TERMREQ_PLEN))
    for pdu in pdus:
        conn.emit(True, pdu)

    # Frame 8: the CDW2/CDW3 marker command.  It is appended rather than
    # inserted so the frame numbers the existing tests assert stay put, and it
    # runs on a second connection because frame 7 terminated the first one.
    conn.emit(True, capsule_cmd_pdu(CDW23_COMMAND), HOST_PORT + 1)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# NVMe/TCP C2HData PDU
# ---------------------------------------------------------------------------

NVME_TCP_C2H_DATA = 0x07
NVME_TCP_DATA_PDU_SIZE = 24

NVME_TCP_F_HDGST = 0x01
NVME_TCP_F_DDGST = 0x02
NVME_TCP_DIGEST_LENGTH = 4


def c2h_data_pdu(cid, payload, datal=None, datao=0, pdo=0,
                 hdgst=False, ddgst=False, corrupt_ddgst=False,
                 last=False, success=False):
    """Controller-to-host data PDU: 8-byte common header then
    cccid(2) ttag(2) data-offset(4) data-length(4) rsvd(4), then the payload.

    `last` and `success` set FLAGS bits 2 (LAST_PDU) and 3 (SUCCESS; NVMe/TCP
    1.3 Figure 33). `datao` places the payload in the command's data buffer,
    `pdo` in this PDU: past the header it inserts non-zero alignment padding
    (Figures 25 and 26).
    """
    if datal is None:
        datal = len(payload)
    hdgst_len = NVME_TCP_DIGEST_LENGTH if hdgst else 0
    ddgst_len = NVME_TCP_DIGEST_LENGTH if ddgst else 0
    first = NVME_TCP_DATA_PDU_SIZE + hdgst_len
    assert pdo == 0 or pdo >= first, \
        'a nonzero PDU Data Offset must be at or after the header and its digest'
    assert pdo % 4 == 0, 'the alignment is counted in dwords'
    pad = b'\xEE' * (pdo - first) if pdo else b''
    flags = ((NVME_TCP_F_HDGST if hdgst else 0)
             | (NVME_TCP_F_DDGST if ddgst else 0)
             | (NVME_TCP_F_LAST_PDU if last else 0)
             | (NVME_TCP_F_SUCCESS if success else 0))
    plen = first + len(pad) + len(payload) + ddgst_len
    ch = struct.pack('<BBBBI', NVME_TCP_C2H_DATA, flags,
                     NVME_TCP_DATA_PDU_SIZE, pdo & 0xFF, plen)
    hdr = struct.pack('<HH', cid & 0xFFFF, 0)      # CCCID, TTAG
    hdr += struct.pack('<I', datao & 0xFFFFFFFF)   # Data Offset
    hdr += struct.pack('<I', datal & 0xFFFFFFFF)   # Data Length
    hdr += bytes(4)                                # reserved
    assert len(ch) + len(hdr) == NVME_TCP_DATA_PDU_SIZE

    unit = ch + hdr
    if hdgst:
        # Covers the header only, and never the padding that follows it.
        unit += struct.pack('<I', crc32c(unit))
    unit += pad + payload
    if ddgst:
        # Covers the data only: not the padding in front of it, and not
        # itself.  Computing it over anything else is the failure this vector
        # exists to catch, so it is computed here from the payload alone.
        value = crc32c(payload)
        if corrupt_ddgst:
            value ^= 0xFFFFFFFF
        unit += struct.pack('<I', value)
    assert len(unit) == plen
    return unit


NVME_TCP_H2C_DATA = 0x06
NVME_TCP_R2T = 0x09
NVME_TCP_R2T_PDU_SIZE = 24
NVME_TCP_F_LAST_PDU = 0x04
NVME_TCP_F_SUCCESS = 0x08


def h2c_data_pdu(cid, payload, datal=None, datao=0, pdo=0, ttag=1, last=False,
                 hdgst=False, ddgst=False, corrupt_ddgst=False):
    """Host-to-controller data PDU: the mirror of c2h_data_pdu() for the write
    direction (NVMe/TCP 1.3 Figure 32), with the same arguments. The padding is
    0xEE.
    """
    if datal is None:
        datal = len(payload)
    hdgst_len = NVME_TCP_DIGEST_LENGTH if hdgst else 0
    ddgst_len = NVME_TCP_DIGEST_LENGTH if ddgst else 0
    first = NVME_TCP_DATA_PDU_SIZE + hdgst_len
    assert pdo == 0 or pdo >= first, \
        'a nonzero PDU Data Offset must be at or after the header and its digest'
    assert pdo % 4 == 0, 'the alignment is counted in dwords'
    pad = b'\xEE' * (pdo - first) if pdo else b''
    flags = ((NVME_TCP_F_HDGST if hdgst else 0)
             | (NVME_TCP_F_DDGST if ddgst else 0)
             | (NVME_TCP_F_LAST_PDU if last else 0))
    plen = first + len(pad) + len(payload) + ddgst_len
    ch = struct.pack('<BBBBI', NVME_TCP_H2C_DATA, flags,
                     NVME_TCP_DATA_PDU_SIZE, pdo & 0xFF, plen)
    hdr = struct.pack('<HH', cid & 0xFFFF, ttag & 0xFFFF)   # CCCID, TTAG
    hdr += struct.pack('<I', datao & 0xFFFFFFFF)            # Data Offset
    hdr += struct.pack('<I', datal & 0xFFFFFFFF)            # Data Length
    hdr += bytes(4)                                         # reserved
    assert len(ch) + len(hdr) == NVME_TCP_DATA_PDU_SIZE

    unit = ch + hdr
    if hdgst:
        unit += struct.pack('<I', crc32c(unit))
    unit += pad + payload
    if ddgst:
        value = crc32c(payload)
        if corrupt_ddgst:
            value ^= 0xFFFFFFFF
        unit += struct.pack('<I', value)
    assert len(unit) == plen
    return unit


def r2t_pdu(cid, ttag, r2to, r2tl):
    """Ready to Transfer PDU (NVMe/TCP 1.3 Figure 34): a fixed 24-byte header --
    the common header then CCCID, TTAG, R2TO, R2TL and four reserved bytes."""
    ch = struct.pack('<BBBBI', NVME_TCP_R2T, 0x00, NVME_TCP_R2T_PDU_SIZE, 0x00,
                     NVME_TCP_R2T_PDU_SIZE)
    body = struct.pack('<HHII', cid & 0xFFFF, ttag & 0xFFFF,
                       r2to & 0xFFFFFFFF, r2tl & 0xFFFFFFFF) + bytes(4)
    assert len(ch) + len(body) == NVME_TCP_R2T_PDU_SIZE
    return ch + body


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F147-F156 - the write direction's data digest and its
# padding
# ---------------------------------------------------------------------------
#
# A data digest covers the data only, not the PAD before it (NVMe/TCP 1.3
# sections 3.3 and 3.3.1.1). The 160-byte write goes in five 32-byte windows.
#
#   F1  CapsuleCmd, Fabrics Connect, QID 0
#   F2  CapsuleCmd, Firmware Image Download, Command Data Buffer SGL
#   F3  R2T, TTAG 1, R2TO 0, R2TL 160
#   F4  H2CData, PDO 32, DATAO 0,   DDGST      eight pad bytes
#   F5  H2CData, PDO 32, DATAO 32,  both       four pad bytes
#   F6  H2CData, PDO 24, DATAO 64,  DDGST      no padding
#   F7  H2CData, PDO 32, DATAO 96,  DDGST      as F4, wrong digest
#   F8  H2CData, PDO 0,  DATAO 128, no digest  no data span: shown at offset 0
#   F9  CapsuleCmd as F2, 32 bytes of in-capsule data, PDO 80, DDGST
#   F10 as F9, wrong digest
#
# The padding is 0xEE, so a digest over it cannot match.

H2C_HOST_PORT = 55400
H2C_XFER_LEN = 160
H2C_WINDOW = 32
H2C_INCAPSULE_LEN = 32

# Distinct per-byte values so a range read from the wrong place is visible.
H2C_PAYLOAD = bytes(((i * 7 + 11) & 0xFF) for i in range(H2C_XFER_LEN))
H2C_INCAPSULE = bytes(((i * 11 + 5) & 0xFF) for i in range(H2C_INCAPSULE_LEN))

# SGL Descriptor Sub Type 1h is in-capsule data; a Transport SGL Data Block with
# Sub Type Ah is the Command Data Buffer the R2T/H2CData exchange fills
# (NVMe/TCP 1.3 section 3.3).
SGL_SUB_IN_CAPSULE = 0x1
SGL_SUB_CMD_DATA_BUFFER = 0xA


def build_h2c_digest():
    conn = Conn(0xA000, 1_701_000_000_000_000, H2C_HOST_PORT)

    def emit(pdu, to_ctrl=True):
        conn.emit(to_ctrl, pdu)

    emit(capsule_cmd_pdu(connect_sqe(cid=1, qid=0)))

    # Firmware Image Download (NVMe Base 2.3 section 5.1.5): CDW10 NUMD is the
    # number of dwords to transfer, 0's based; CDW11 OFST is the offset in
    # dwords.
    download = sqe(AQ_FW_IMG_DOWNLOAD, cid=1,
                   cdw10=(H2C_XFER_LEN // 4) - 1, cdw11=0)
    emit(capsule_cmd_pdu(sqe_with_sgl(download, sgl_descriptor(
        0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0),
        H2C_XFER_LEN, bytes(3)))))
    emit(r2t_pdu(cid=1, ttag=1, r2to=0, r2tl=H2C_XFER_LEN), to_ctrl=False)

    # (Data Offset, PDU Data Offset, kwargs)
    windows = (
        (0,   32, {'ddgst': True}),
        (32,  32, {'hdgst': True, 'ddgst': True}),
        (64,  24, {'ddgst': True}),
        (96,  32, {'ddgst': True, 'corrupt_ddgst': True}),
        (128, 0,  {'last': True}),
    )
    for datao, pdo, kw in windows:
        emit(h2c_data_pdu(cid=1, payload=H2C_PAYLOAD[datao:datao + H2C_WINDOW],
                          datao=datao, pdo=pdo, **kw))

    for cid, corrupt in ((2, False), (3, True)):
        incapsule = sqe_with_sgl(
            sqe(AQ_FW_IMG_DOWNLOAD, cid=cid,
                cdw10=(H2C_INCAPSULE_LEN // 4) - 1, cdw11=0),
            sgl_descriptor(0x0, SGL_SUB_IN_CAPSULE, struct.pack('<Q', 0),
                           H2C_INCAPSULE_LEN, bytes(3)))
        emit(capsule_cmd_pdu(incapsule, data=H2C_INCAPSULE, pdo=80, ddgst=True,
                             corrupt_ddgst=corrupt))

    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F14-F17 (build_logpage_datal) - a lying DATAL on a log
# page
# ---------------------------------------------------------------------------
#
# A DATAL larger than the payload is clamped to it, for every log page.
#
#   Frame 1  Identify (06h)                     -> pins the queue as admin
#   Frame 2  Get Log Page (02h), LID=02h        -> request
#   Frame 3  C2HData, 200 bytes, honest DATAL   -> the reference field set
#   Frame 4  C2HData, the same 200 bytes, DATAL=512 (the full page)

NVME_LID_SMART = 0x02
SMART_FULL_LEN = 512
SMART_SENT_LEN = 200

# Distinct per-byte values so a field read at the wrong offset is visible.
SMART_LOG_PAGE = bytes(((i * 5 + 3) & 0xFF) for i in range(SMART_FULL_LEN))


def build_logpage_datal():
    conn = Conn(0x3000, 1_700_200_000_000_000)
    sent = SMART_LOG_PAGE[:SMART_SENT_LEN]
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=0x00000001)))
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=2,
                                        cdw10=NVME_LID_SMART |
                                        (((SMART_FULL_LEN // 4) - 1) << 16))))
    for datal in (None, SMART_FULL_LEN):
        conn.emit(False, c2h_data_pdu(cid=2, payload=sent, datal=datal))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F77-F82 (build_ana_redecode) - the first window of an
# ANA log read decodes the same on every pass
# ---------------------------------------------------------------------------
#
# The first C2HData PDU of a command starts at offset 0 (NVMe/TCP 1.3 3.3.2.1),
# so it must restart the ANA descriptor walk on every pass.
#
# Page (NVMe Base 2.3 Figures 227/228): header CHGC 5, NAGD 2; Descriptor 0 =
# AGID 1, NNV 3, CHGC 7, ANAS 01h, NSIDs 1,2,3 (44 bytes); Descriptor 1 =
# AGID 2, NNV 1, CHGC 8, ANAS 02h, NSID 9 (36 bytes); 96 bytes in all.
#
#   Frame 1  Identify (06h) CID 1               -> pins the queue as admin
#   Frame 2  Get Log Page CID 2, LID 0Ch, 56 bytes
#   Frame 3  C2HData CID 2, DATAO 0, page[0:56] (ends inside Descriptor 0's
#            NSID list)
#   Frame 4  Get Log Page CID 3, LID 0Ch, 96 bytes
#   Frame 5  C2HData CID 3, DATAO 0, page[0:56]
#   Frame 6  C2HData CID 3, DATAO 56, page[56:96] -- continues the walk

NVME_LID_ANA = 0x0C


def build_ana_redecode():
    conn = Conn(0x3100, 1_700_210_000_000_000)
    hdr = struct.pack('<QH6x', 5, 2)
    d0 = struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
    d1 = struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)
    page = hdr + d0 + d1

    def host(s):
        conn.emit(True, capsule_cmd_pdu(s))

    def ctrl(cid, datao, payload):
        # PDO names where the data starts, so the window's DATAO placement
        # is known and frame 6 continues frame 5's walk.
        conn.emit(False, c2h_data_pdu(cid=cid, payload=payload, datao=datao,
                                      pdo=NVME_TCP_DATA_PDU_SIZE))

    host(sqe(AQ_IDENTIFY, cid=1, cdw10=0x00000001))
    host(sqe(AQ_GET_LOG_PAGE, cid=2,
             cdw10=NVME_LID_ANA | (((56 // 4) - 1) << 16)))
    ctrl(2, 0, page[:56])
    host(sqe(AQ_GET_LOG_PAGE, cid=3,
             cdw10=NVME_LID_ANA | (((len(page) // 4) - 1) << 16)))
    ctrl(3, 0, page[:56])
    ctrl(3, 56, page[56:])
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F17-F25 (build_data_offset) - PDU data origin: physical
# span and logical placement are two different coordinates
# ---------------------------------------------------------------------------
#
# PDO places the data in the PDU, after the padding (NVMe/TCP 1.3 Figure 25);
# DATAO places it in the command's data buffer (Figure 33). Identify Controller
# VER, at logical bytes 83:80 (NVMe Base 2.3 Figure 328), needs both.
#
#   Frame 1  Identify (06h), CNS 01h
#   Frame 2  C2HData, PDO 24, DATAO 0, 64 bytes: no padding
#   Frame 3  C2HData, PDO 32, DATAO 64, 32 bytes: VER at local offset 16
#   Frame 4  C2HData, PDO 32, DATAO 128, 32 bytes: no VER
#   Frame 5  C2HData, PDO 0, DATAO 80, 4 bytes: no data span, so shown at
#            offset 0 and decoded as no field
#
# The padding is 0xEE, so reading it gives a visibly wrong value.

# Identify Controller data structure bytes, laid out so every window below is
# a real slice of one structure.
IDCTRL_VER = 0x00020300          # 2.3.0, as the Version field encodes it

def _identify_ctrl_bytes():
    b = bytearray(160)
    struct.pack_into('<H', b, 0, 0x1B36)              # VID
    struct.pack_into('<H', b, 2, 0x1AF4)              # SSVID
    b[4:24] = b'SN0123456789ABCDEFGH'                 # SN
    b[24:64] = b'ORIGIN MODEL'.ljust(40, b' ')        # MN
    b[64:72] = b'FR1.02  '                            # FR
    b[72] = 0x03                                      # RAB
    b[73:76] = bytes((0x00, 0xA0, 0x98))              # IEEE
    b[76] = 0x02                                      # CMIC
    b[77] = 0x07                                      # MDTS
    struct.pack_into('<H', b, 78, 0x0001)             # CNTLID
    struct.pack_into('<I', b, 80, IDCTRL_VER)         # VER
    struct.pack_into('<I', b, 84, 0x00030D40)         # RTD3R
    struct.pack_into('<I', b, 88, 0x000186A0)         # RTD3E
    struct.pack_into('<I', b, 92, 0x00000200)         # OAES
    struct.pack_into('<I', b, 96, 0x00000001)         # CTRATT
    # 128:129 CRDT1, then the rest of this window.  The bytes at 131:128 are
    # deliberately the byte-swapped Version value, so a window read at the
    # wrong logical origin would produce a recognisably wrong descriptor
    # rather than something that could be mistaken for a real one.
    struct.pack_into('<I', b, 128, 0x00030200)
    struct.pack_into('<I', b, 132, 0xA5A5A5A5)
    return bytes(b)

IDCTRL = _identify_ctrl_bytes()

IDENTIFY_CNS_CTRL = 0x01


def build_data_offset():
    conn = Conn(0x9000, 1_700_800_000_000_000)
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=7,
                                        cdw10=IDENTIFY_CNS_CTRL)))

    blocks = (
        # (payload, Data Offset field, PDU Data Offset, kwargs)
        (IDCTRL[0:64],    0,   NVME_TCP_DATA_PDU_SIZE, {}),
        (IDCTRL[64:96],   64,  32, {}),
        (IDCTRL[128:160], 128, 32, {}),
        (IDCTRL[80:84],   80,  0,  {}),
        # F6-F9: the data digest covers the data only, not the padding before
        # it.
        #
        # F6  padded, data digest, no header digest      8 bytes of padding
        # F7  padded, both digests                       4 bytes of padding
        # F8  unpadded control, data digest              padding length zero
        # F9  padded, deliberately wrong data digest     the negative control
        (IDCTRL[64:96],   64,  32, {'ddgst': True}),
        (IDCTRL[64:96],   64,  32, {'hdgst': True, 'ddgst': True}),
        (IDCTRL[0:64],    0,   NVME_TCP_DATA_PDU_SIZE, {'ddgst': True}),
        (IDCTRL[64:96],   64,  32, {'ddgst': True, 'corrupt_ddgst': True}),
    )
    for payload, datao, pdo, kw in blocks:
        conn.emit(False, c2h_data_pdu(cid=7, payload=payload, datao=datao,
                                      pdo=pdo, **kw))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F143-F146 - a genuinely snaplen-sliced C2HData response
# ---------------------------------------------------------------------------
#
# DATAL is honest and the capture is short, so the page must show as truncated,
# not as complete: the clamp is to tvb_reported_length(), not to
# tvb_captured_length().
#
#   Frame 1  Identify (06h)                     -> pins the queue as admin
#   Frame 2  Get Log Page (02h), LID=02h        -> request
#   Frame 3  C2HData, 200 bytes, fully captured -> control: SMART decodes
#   Frame 4  the same frame, stored with 100 of its 200 payload bytes
#
# Frames 3 and 4 differ only in the EPB's captured length.

TRUNC_KEPT_PAYLOAD = 100


def build_truncated():
    conn = Conn(0x5000, 1_700_400_000_000_000)
    sent = SMART_LOG_PAGE[:SMART_SENT_LEN]
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=0x00000001)))
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=2,
                                        cdw10=NVME_LID_SMART |
                                        (((SMART_FULL_LEN // 4) - 1) << 16))))
    pdu = c2h_data_pdu(cid=2, payload=sent)
    conn.emit(False, pdu)
    frame = conn.segment(False, pdu)
    conn.write(frame, len(frame) - (SMART_SENT_LEN - TRUNC_KEPT_PAYLOAD))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F11-F13 (build_discovery) - a Discovery response longer
# than NUMREC claims
# ---------------------------------------------------------------------------
#
# NUMREC (bytes 15:08, NVMe Base 2.3 Figure 312) counts the 1,024-byte entries
# after the header; bytes past them are not entries.
#
#   Frame 1  Identify (06h)                 -> pins the queue as admin (qid 0)
#   Frame 2  Get Log Page (02h), LID=70h    -> request for the full 3072 bytes
#   Frame 3  C2HData: NUMREC=1, two entries -> only DLE0 is real
#
# The entries have different Transport Types, so a test can tell them apart.

NVME_LID_DISCOVERY = 0x70
DISCOVERY_HDR_LEN = 1024
DISCOVERY_RCRD_LEN = 1024


def discovery_log_page(numrec, nentries):
    """Discovery log page header plus `nentries` Discovery Log Entries.

    `numrec` is what the header claims, `nentries` how many entries follow.
    TRTYPE is 3h (TCP) for DLE0 and 1h (RDMA) for DLE1.

    TREQ (byte 03) and EFLAGS (bytes 11:10) set every sub-field (NVMe Base 2.3
    Figure 310):
      TREQ 1Dh   -> TSC 01b (Required), SQFCD 1, ZHIDS 1, TASC 01b
      EFLAGS 7h  -> DUPRETINFO 1, EPCSD 1, NCC 1"""
    h = bytearray(DISCOVERY_HDR_LEN)
    struct.pack_into('<Q', h, 0, 0x1122334455667788)   # 07:00 GENCTR
    struct.pack_into('<Q', h, 8, numrec)               # 15:08 NUMREC
    struct.pack_into('<H', h, 16, 1)                   # 17:16 RECFMT
    out = bytes(h)
    for i in range(nentries):
        r = bytearray(DISCOVERY_RCRD_LEN)
        r[0] = 0x03 if i == 0 else 0x01                # TRTYPE: TCP / RDMA
        r[1] = 0x01                                    # ADRFAM: IPv4
        r[2] = 0x02                                    # SUBTYPE: NVM subsystem
        r[3] = 0x1D                                    # 03 TREQ
        struct.pack_into('<H', r, 4, 0x1000 + i)       # 05:04 PORTID
        struct.pack_into('<H', r, 6, 0x2000 + i)       # 07:06 CNTLID
        struct.pack_into('<H', r, 8, 128)              # 09:08 ASQSZ
        struct.pack_into('<H', r, 10, 0x0007)          # 11:10 EFLAGS
        out += bytes(r)
    return out


def build_discovery():
    conn = Conn(0x4000, 1_700_300_000_000_000)
    log = discovery_log_page(numrec=1, nentries=2)
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=0x00000001)))
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=2,
                                        cdw10=NVME_LID_DISCOVERY |
                                        (((len(log) // 4) - 1) << 16))))
    conn.emit(False, c2h_data_pdu(cid=2, payload=log))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F9-F10 (build_css) - CC.CSS decoded against the current
# Base 2.3 enum
# ---------------------------------------------------------------------------
#
# CC.CSS (NVMe Base 2.3 Figure 41): 110b is All Supported I/O Command Sets,
# 111b Admin Command Set Only. A Property Set carries the value itself, so no
# response is needed.
#
#   Frame 1  Fabrics Property Set (7Fh, FCTYPE 00h), offset 14h (CC),
#            value 60h -> CSS = 110b (All Supported I/O Command Sets)
#   Frame 2  Same, value 70h -> CSS = 111b (Admin Command Set Only)

FCTYPE_PROP_SET = 0x00
PROP_OFFSET_CC = 0x14


def build_css():
    conn = Conn(0x6000, 1_700_500_000_000_000)
    for cid, cc in ((1, 0x00000060), (2, 0x00000070)):
        conn.emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=cid,
                                            nsid=FCTYPE_PROP_SET,
                                            cdw10=0x00000000,
                                            cdw11=PROP_OFFSET_CC, cdw12=cc)))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F1-F7 (build_ioq_cqe) - the Admin CQE Dword 0 decoder must
# not run on an I/O completion
# ---------------------------------------------------------------------------
#
# Admin and I/O opcodes share numbers, so a completion is decoded by its queue.
# Each connection gets the same CQE Dword 0.
#
#   Connection A, host port 55000 -- Admin queue (qid 0)
#     Frame 1  Asynchronous Event Request (0Ch), NSID 0h
#     Frame 2  CapsuleResponse, DW0 = 00080202h  -> Async Event subtree
#
#   Connection B, host port 55001 -- I/O queue (qid 1)
#     Frame 3  Fabrics Connect (7Fh/01h) QID=1
#     Frame 4  Verify (0Ch)
#     Frame 5  CapsuleResponse, DW0 = 00080202h  -> plain dword
#     Frame 6  Dataset Management (09h)
#     Frame 7  CapsuleResponse, same DW0, status SCT=1h SC=0Eh -> plain dword,
#              no "Set Features Error Specific Code"

NVME_TCP_RSP = 0x05
NVME_TCP_RSP_PDU_SIZE = 24

FCTYPE_CONNECT = 0x01

AQ_ASYNC_EVE_REQ = 0x0C
IOQ_DATASET_MGMT = 0x09
IOQ_VERIFY       = 0x0C

# AET 010b Notice | AEI 02h Telemetry Log Changed | LPI 08h
IOQ_CQE_DW0 = (0x08 << 16) | (0x02 << 8) | 0x02

# CQE status word: Phase(0) | SC(8:1) | SCT(11:9).  SCT 1h Command Specific,
# SC 0Eh -- non-zero, which is what makes the Set Features arm visible.
IOQ_CQE_STATUS_ERR = (0x0E << 1) | (0x1 << 9)


def capsule_resp_pdu(cid, dw0=0, dw1=0, sqhd=0, sqid=0, status=0):
    """Controller-to-host CapsuleResponse: the 8-byte common header then the
    16-byte CQE (DW0, DW1, SQHD, SQID, CID, Status)."""
    ch = struct.pack('<BBBBI', NVME_TCP_RSP, 0x00,
                     NVME_TCP_RSP_PDU_SIZE, 0x00, NVME_TCP_RSP_PDU_SIZE)
    cqe = struct.pack('<IIHHHH', dw0, dw1, sqhd, sqid, cid, status)
    assert len(ch) + len(cqe) == NVME_TCP_RSP_PDU_SIZE
    return ch + cqe


NVME_TCP_ICREQ = 0x00
NVME_TCP_ICRESP = 0x01
NVME_TCP_IC_PDU_SIZE = 128
IC_MAXH2CDATA = 0x20000


def ic_pdu(pdu_type, last_dword):
    """ICReq (NVMe/TCP 1.3 Figure 26) or ICResp (Figure 27): HLEN and PLEN
    both 128, PFV 0, HPDA/CPDA 0, no digests, then MAXR2T (ICReq) or
    MAXH2CDATA (ICResp) at bytes 15:12."""
    ch = struct.pack('<BBBBI', pdu_type, 0x00, NVME_TCP_IC_PDU_SIZE, 0x00,
                     NVME_TCP_IC_PDU_SIZE)
    psh = struct.pack('<HBBI', 0, 0, 0, last_dword)
    return ch + psh + bytes(NVME_TCP_IC_PDU_SIZE - len(ch) - len(psh))


def icreq_pdu():
    return ic_pdu(NVME_TCP_ICREQ, 0)                # MAXR2T 0: one R2T


def icresp_pdu():
    return ic_pdu(NVME_TCP_ICRESP, IC_MAXH2CDATA)


def connect_sqe(cid, qid, recfmt=0, sqsize=127):
    """Fabrics Connect (NVMe Base 2.3 Figure 587): RECFMT at SQE bytes 41:40 and
    QID at 43:42 -- the two halves of Command Dword 10 -- with SQSIZE in the low
    half of Dword 11."""
    return sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_CONNECT,
               cdw10=((qid & 0xFFFF) << 16) | (recfmt & 0xFFFF),
               cdw11=sqsize & 0xFFFF)


IOQ_HOST_PORT = 55001


def build_ioq_cqe():
    conn = Conn(0x7000, 1_700_600_000_000_000)

    def emit(host_port, pdu, to_ctrl):
        conn.emit(to_ctrl, pdu, host_port)

    # Connection A: admin queue
    emit(HOST_PORT, capsule_cmd_pdu(sqe(AQ_ASYNC_EVE_REQ, cid=1)), True)
    emit(HOST_PORT, capsule_resp_pdu(cid=1, dw0=IOQ_CQE_DW0), False)

    # Connection B: I/O queue
    emit(IOQ_HOST_PORT, capsule_cmd_pdu(connect_sqe(cid=1, qid=1)), True)
    emit(IOQ_HOST_PORT, capsule_cmd_pdu(sqe(IOQ_VERIFY, cid=2, nsid=1)), True)
    emit(IOQ_HOST_PORT, capsule_resp_pdu(cid=2, dw0=IOQ_CQE_DW0), False)
    emit(IOQ_HOST_PORT, capsule_cmd_pdu(sqe(IOQ_DATASET_MGMT, cid=3, nsid=1)), True)
    emit(IOQ_HOST_PORT, capsule_resp_pdu(cid=3, dw0=IOQ_CQE_DW0,
                                         status=IOQ_CQE_STATUS_ERR), False)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F18-F25 (build_aer_immediate) - the Immediate and
# One-Shot Asynchronous Event Information enumerations
# ---------------------------------------------------------------------------
#
# The AEI table depends on the AET: 011b is Immediate (NVMe Base 2.3 Figure
# 156), 100b One-Shot (Figure 157). The AEI values below mean different things
# in the two tables.
#
#   F1/F2  AET 011b AEI 00h -> NVM Subsystem Normal Shutdown
#   F3/F4  AET 011b AEI 01h -> Temperature Threshold Hysteresis Recovery
#   F5/F6  AET 100b AEI 00h -> Controller Data Queue Tail Pointer
#   F7/F8  AET 100b AEI 02h -> Power Threshold Exceeded

AET_IMMEDIATE = 0x3
AET_ONE_SHOT  = 0x4


def aev_dw0(aet, aei, lid=0):
    """Asynchronous Event Request CQE Dword 0 (NVMe Base 2.3 Figure 150):
    AET in bits 02:00, Reserved in 07:03, AEI in 15:08, LID in 23:16."""
    return ((lid & 0xFF) << 16) | ((aei & 0xFF) << 8) | (aet & 0x7)


def build_aer_immediate():
    conn = Conn(0x8000, 1_700_700_000_000_000)
    events = (
        (AET_IMMEDIATE, 0x00),
        (AET_IMMEDIATE, 0x01),
        (AET_ONE_SHOT,  0x00),
        (AET_ONE_SHOT,  0x02),
    )
    for cid, (aet, aei) in enumerate(events, 1):
        conn.emit(True, capsule_cmd_pdu(sqe(AQ_ASYNC_EVE_REQ, cid=cid)))
        conn.emit(False, capsule_resp_pdu(cid=cid, dw0=aev_dw0(aet, aei)))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F8-F11 (build_ioq_noconnect) - the queue-type guess when
# no Connect was captured
# ---------------------------------------------------------------------------
#
# Without a Connect, the queue type is guessed from the opcodes
# (build_ioq_guess has the rule). I/O Management Receive (12h) has no Admin
# meaning, so it must not make the queue Admin.
#
#   Connection A, host port 55000 -- an I/O queue, no Connect
#     F1  I/O Management Receive (12h)
#     F2  Read (02h), SLBA 2h, NLB 7
#
#   Connection B, host port 55001 -- an Admin queue, no Connect
#     F3  Asynchronous Event Request (0Ch), NSID 0h
#     F4  Get Log Page (02h), LID 02h

IOQ_IO_MGMT_RECV = 0x12
IOQ_READ         = 0x02
IOQ_WRITE        = 0x01

NOCONN_IOQ_PORT = 55000
NOCONN_AQ_PORT  = 55001

NOCONN_SLBA = 0x0000000000000002   # low byte 02h == LID 02h if read as CDW10
NOCONN_NLB0 = 7                    # 0's based: eight logical blocks


def build_ioq_noconnect():
    conn = Conn(0x9000, 1_700_800_000_000_000)

    def emit(host_port, pdu):
        conn.emit(True, pdu, host_port)

    emit(NOCONN_IOQ_PORT, capsule_cmd_pdu(
        sqe(IOQ_IO_MGMT_RECV, cid=1, nsid=1, cdw10=0x00000001)))
    emit(NOCONN_IOQ_PORT, capsule_cmd_pdu(
        sqe(IOQ_READ, cid=2, nsid=1,
            cdw10=NOCONN_SLBA & 0xFFFFFFFF,
            cdw11=(NOCONN_SLBA >> 32) & 0xFFFFFFFF,
            cdw12=NOCONN_NLB0)))
    emit(NOCONN_AQ_PORT, capsule_cmd_pdu(sqe(AQ_ASYNC_EVE_REQ, cid=1)))
    emit(NOCONN_AQ_PORT, capsule_cmd_pdu(
        sqe(AQ_GET_LOG_PAGE, cid=2, cdw10=NVME_LID_SMART)))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F12-F16 (build_sgl_transport) - SGL Entry 1 carrying a
# Transport SGL Data Block descriptor (SGL Descriptor Type 5h)
# ---------------------------------------------------------------------------
#
# NVMe/TCP 1.3 section 3.3.2 uses type 5h, Sub Type Ah, for data outside the
# capsule. NVMe Base 2.3 Figure 123: 07:00 Reserved, 11:08 Length (LEN), 14:12
# Reserved, 15 SGL Identifier.
#
#   F1  Read (02h), type 5h / sub type Ah; LEN 112233h and both Reserved runs
#       are non-zero and byte-asymmetric
#   F2  Read, type 0h / sub type 0h: the first eight bytes are an Address
#   F3  Read, type Fh Vendor Specific: not decoded
#   F4  Read, type Fh; CDW14 (ELBTL) 8BADF00Dh, ELBAT A51Ch, ELBATM F00Dh (NVM
#       Command Set 1.2 Figure 57)
#   F5  Write, type Fh; CDW14 (LBTL) C0FFEE11h, LBAT 1234h, LBATM BEEFh
#       (Figures 73 and 74: no "Expected" in the names)

SGL_TRANSPORT_LEN = 0x00112233
SGL_DATA_BLOCK_LEN = 0x00004000

SGL_XPORT_PORT = 55200


def sgl_descriptor(desc_type, sub_type, first8, length, last3):
    """SGL Entry 1, SQE bytes 39:24 (NVMe Base 2.3 Figures 120-123)."""
    return (first8 + struct.pack('<I', length) + last3
            + bytes([((desc_type & 0xF) << 4) | (sub_type & 0xF)]))


def sqe_with_sgl(base, descriptor):
    b = bytearray(base)
    assert len(descriptor) == 16
    b[24:40] = descriptor
    return bytes(b)


def build_sgl_transport():
    conn = Conn(0x9600, 1_700_950_000_000_000, SGL_XPORT_PORT)

    def emit(pdu):
        conn.emit(True, pdu)

    read = sqe(IOQ_READ, cid=1, nsid=1, cdw12=7)
    emit(capsule_cmd_pdu(sqe_with_sgl(read, sgl_descriptor(
        0x5, 0xA, bytes.fromhex('FFEEDDCCBBAA9988'), SGL_TRANSPORT_LEN,
        bytes.fromhex('445566')))))
    emit(capsule_cmd_pdu(sqe_with_sgl(sqe(IOQ_READ, cid=2, nsid=1, cdw12=7),
                                      sgl_descriptor(
        0x0, 0x0, struct.pack('<Q', 0x00007F0011223344), SGL_DATA_BLOCK_LEN,
        bytes.fromhex('000000')))))
    emit(capsule_cmd_pdu(sqe_with_sgl(sqe(IOQ_READ, cid=3, nsid=1, cdw12=7),
                                      sgl_descriptor(
        0xF, 0xF, bytes.fromhex('0102030405060708'), 0x99887766,
        bytes.fromhex('0A0B0C')))))
    # F4: CDW15 = ELBATM:ELBAT = F00D:A51C, CDW14 (EILBRT) = 8BADF00Dh.
    emit(capsule_cmd_pdu(sqe_with_sgl(sqe(IOQ_READ, cid=4, nsid=1, cdw12=7,
                                          cdw14=0x8BADF00D, cdw15=0xF00DA51C),
                                      sgl_descriptor(
        0xF, 0xF, bytes.fromhex('0102030405060708'), 0x99887766,
        bytes.fromhex('0A0B0C')))))
    # F5: the Write forms of the same three fields.  CDW15 = LBATM:LBAT =
    # BEEF:1234, CDW14 (LBTL) = C0FFEE11h.
    emit(capsule_cmd_pdu(sqe_with_sgl(sqe(IOQ_WRITE, cid=5, nsid=1, cdw12=7,
                                          cdw14=0xC0FFEE11, cdw15=0xBEEF1234),
                                      sgl_descriptor(
        0xF, 0xF, bytes.fromhex('0102030405060708'), 0x99887766,
        bytes.fromhex('0A0B0C')))))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F26-F34 (build_c2h_cid_zero) - C2HData for CID 0000h
# beside C2HData whose CID is a CID 0 block's frame number
# ---------------------------------------------------------------------------
#
# CID 0000h is legal (NVMe Base 2.3 Figure 91). Data of CID 0 and of a CID
# equal to a frame number must be tracked apart; mixing them up crashed.
#
#   Connection 55030
#     F1  Read, CID 0
#     F2  C2HData CCCID 0
#     F3  Read, CID = F2's frame
#     F4  C2HData CCCID = F2
#
#   Connection 55031 (the reverse order)
#     F5  Read, CID = F8's frame
#     F6  C2HData CCCID = F8
#     F7  Read, CID 0
#     F8  C2HData CCCID 0
#     F9  C2HData CCCID = F8, Data Offset 32
#
# Every block must link to its own command on both passes.

C2H_CID0_FWD_PORT = 55030
C2H_CID0_REV_PORT = 55031


def build_c2h_cid_zero(first):
    """`first` is the absolute frame number this section starts at: the
    CIDs that must equal a frame number are computed from it."""

    conn = Conn(0x9A00, 1_701_000_000_000_000)

    def emit(port, pdu, to_ctrl):
        conn.emit(to_ctrl, pdu, port)

    payload = bytes((i * 3 + 1) & 0xFF for i in range(32))

    def command(port, cid):
        emit(port, capsule_cmd_pdu(sqe(IOQ_READ, cid=cid, nsid=1)), True)

    def block(port, cid, datao=0):
        emit(port, c2h_data_pdu(cid=cid, payload=payload, datao=datao), False)

    command(C2H_CID0_FWD_PORT, 0)                     # F1
    block(C2H_CID0_FWD_PORT, 0)                       # F2
    command(C2H_CID0_FWD_PORT, first + 1)             # F3: CID = F2's frame
    block(C2H_CID0_FWD_PORT, first + 1)               # F4
    command(C2H_CID0_REV_PORT, first + 7)             # F5: CID = F8's frame
    block(C2H_CID0_REV_PORT, first + 7)               # F6
    command(C2H_CID0_REV_PORT, 0)                     # F7
    block(C2H_CID0_REV_PORT, 0)                       # F8
    block(C2H_CID0_REV_PORT, first + 7, datao=32)     # F9
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F35-F41 (build_h2c_keyed_sgl) - a Keyed SGL Data Block
# descriptor whose Address matches an H2CData block's tracking key
# ---------------------------------------------------------------------------
#
# NVMe/TCP does not allow Keyed SGLs (NVMe/TCP 1.3 section 3.3.2). One whose
# Address is (CID << 32) | frame matches the key that tracks an H2CData block;
# confusing the two crashed.
#
#   Connection 55040 (H2CData first)
#     F1  Write, CID 7, Transport SGL
#     F2  H2CData CCCID 7
#     F3  Write, CID 8, Keyed SGL, Address (7 << 32) | F2
#
#   Connection 55041 (Keyed SGL first)
#     F4  Write, CID 9, Keyed SGL, Address (10 << 32) | F6
#     F5  Write, CID 10, Transport SGL
#     F6  H2CData CCCID 10
#     F7  Write, CID 11, Keyed SGL, the same Address as F4
#
# The Keyed SGL fields still decode from the wire, and each H2CData block
# links to its own command on both passes.

H2C_KEYED_FWD_PORT = 55040
H2C_KEYED_REV_PORT = 55041
KEYED_SGL_LEN = 0x123456
KEYED_SGL_KEY = 0xCAFEF00D


def keyed_sgl_descriptor(addr, length, key):
    """Keyed SGL Data Block descriptor, Sub Type 0h (NVMe Base 2.3 Figure
    122): Address 07:00, Length 10:08, Key 14:11, SGL Identifier 15."""
    return (struct.pack('<Q', addr) + struct.pack('<I', length)[:3]
            + struct.pack('<I', key) + bytes([0x40]))


def build_h2c_keyed_sgl(first):
    """`first` is the absolute frame number this section starts at: the
    Addresses that must equal an H2CData key are computed from it."""

    conn = Conn(0x9B00, 1_701_050_000_000_000)

    def emit(port, pdu):
        conn.emit(True, pdu, port)

    payload = bytes((i * 5 + 2) & 0xFF for i in range(64))

    def write(port, cid, descriptor):
        emit(port, capsule_cmd_pdu(sqe_with_sgl(
            sqe(IOQ_WRITE, cid=cid, nsid=1), descriptor)))

    def buffered_write(port, cid):
        write(port, cid, sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, bytes(8),
                                        len(payload), bytes(3)))

    def keyed_write(port, cid, cccid, frame):
        write(port, cid, keyed_sgl_descriptor((cccid << 32) | frame,
                                              KEYED_SGL_LEN, KEYED_SGL_KEY))

    def block(port, cid):
        emit(port, h2c_data_pdu(cid=cid, payload=payload, last=True))

    buffered_write(H2C_KEYED_FWD_PORT, 7)                         # F1
    block(H2C_KEYED_FWD_PORT, 7)                                  # F2
    keyed_write(H2C_KEYED_FWD_PORT, 8, 7, first + 1)              # F3
    keyed_write(H2C_KEYED_REV_PORT, 9, 10, first + 5)             # F4
    buffered_write(H2C_KEYED_REV_PORT, 10)                        # F5
    block(H2C_KEYED_REV_PORT, 10)                                 # F6
    keyed_write(H2C_KEYED_REV_PORT, 11, 10, first + 5)            # F7
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F42-F44 (build_nlb_bounds) - the two ends of the Read and
# Write NLB
# ---------------------------------------------------------------------------
#
# NLB is a 0's based value (NVM Command Set 1.2 Figures 53 and 70): 0000h is
# one logical block and FFFFh is 65,536.
#
#   Connection 55050
#     F1  Fabrics Connect, QID 1       -> an I/O queue
#     F2  Read, CID 2, NLB FFFFh
#     F3  Write, CID 3, NLB 0000h

NLB_PORT = 55050
NLB_MAX  = 0xFFFF
NLB_MIN  = 0x0000


def build_nlb_bounds():
    conn = Conn(0x9E00, 1_701_080_000_000_000, NLB_PORT)

    def emit(pdu):
        conn.emit(True, pdu)

    emit(capsule_cmd_pdu(connect_sqe(cid=1, qid=1)))                       # F1
    emit(capsule_cmd_pdu(sqe(IOQ_READ, cid=2, nsid=1, cdw12=NLB_MAX)))     # F2
    emit(capsule_cmd_pdu(sqe(IOQ_WRITE, cid=3, nsid=1, cdw12=NLB_MIN)))    # F3
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F45-F84 (build_ioq_guess) - what shows a connection
# without a captured Connect to be an Admin queue
# ---------------------------------------------------------------------------
#
# Without a Connect, a connection is read as an I/O queue until one of its
# commands shows it is the Admin queue, so a valid I/O command such as Verify
# or Copy must not do so.  A command shows an Admin queue only when no I/O
# queue may carry it (NVMe Base 2.3 Figures 142, 574 and 589, NVM Command Set
# 1.2 Figure 21): an Admin opcode below 80h that no I/O command uses, a
# Property Get or Set, or 0Ch, 18h, 1Dh or 84h with NSID 0h.  Those four
# Admin commands use no NSID (Figure 142), while every I/O command does
# (Figure 589 note 2) and 0h is not a valid one (section 3.2.1.2).
#
#   Connection 55060 -- an I/O queue, no Connect, NSID 1 throughout
#     F1   Read (02h), CID 1, SLBA 2h
#     F2   Write (01h), CID 2
#     F3   Verify (0Ch)
#     F4   Copy (19h)
#     F5   Cancel (18h)
#     F6   I/O Management Send (1Dh)
#     F7   Vendor Specific 84h           (Sanitize's Admin opcode)
#     F8   Vendor Specific 90h
#     F9   7Dh, I/O Command Set specific (reserved in Figure 142)
#     F10  Fabrics Authentication Send   (allowed on an I/O queue, Figure 574)
#     F11  Read, CID 11, SLBA 2h
#     F12  C2HData for CID 11
#     F13  CapsuleResp for CID 11
#
#   Connection 55061 -- an Admin queue, no Connect
#     F14  Get Log Page (02h), CID 1, NSID 1  -> a Read: nothing shows Admin yet
#     F15  Keep Alive (18h), NSID 0h     -> shows the Admin queue
#     F16  C2HData for CID 1             decoded as F14 was, a Read
#     F17  CapsuleResp for CID 1         the same
#     F18  CapsuleResp for CID 2
#     F19  Get Log Page, CID 3, LID 02h  -> Admin from F15 on
#     F20  C2HData for CID 3
#     F21  CapsuleResp for CID 3
#
#   Connections 55062-55065 -- Admin queues, no Connect.  Each first command
#   is the only evidence, and each Get Log Page (LID 02h, NSID 1) after it
#   decodes as a Read unless that evidence was taken.
#     F22  Property Get (7Fh, FCTYPE 04h)  -> shows the Admin queue
#     F23  Get Log Page
#     F24  Property Set (7Fh, FCTYPE 00h)  -> shows the Admin queue
#     F25  Get Log Page
#     F26  NVMe-MI Send (1Dh), NSID 0h     -> shows the Admin queue
#     F27  Get Log Page
#     F28  Sanitize (84h), NSID 0h         -> shows the Admin queue
#     F29  Get Log Page
#
#   Connection 55066 -- an I/O queue whose Connect was cut by the snaplen
#     F30  Connect for QID 1, frame cut to 100 bytes: SQE bytes 38 on are not
#          captured, so the QID (SQE byte 42) is unknown
#     F31  Read, CID 2, SLBA 2h
#     F32  CapsuleResp for CID 2
#     F33  Write, CID 3
#
#   Connection 55067 -- an I/O queue
#     F34  Async Event Request / Verify (0Ch), frame cut to 68 bytes: the NSID
#          (SQE bytes 4-7) is not all captured, so it shows nothing
#     F35  Read, CID 2, SLBA 2h
#
#   Connection 55068 -- an Admin queue, no Connect: host data follows its
#   command's queue type
#     F36  Set Features (09h), NSID 1, buffered SGL, 64 bytes, CID 1
#     F37  Keep Alive (18h), NSID 0h     -> shows the Admin queue
#     F38  H2CData for CID 1             decoded as F36 was
#     F39  CapsuleResp for CID 1         the same
#     F40  CapsuleResp for CID 2

GUESS_IOQ_PORT = 55060
GUESS_AQ_PORT = 55061
GUESS_PROP_GET_PORT = 55062
GUESS_PROP_SET_PORT = 55063
GUESS_MI_SEND_PORT = 55064
GUESS_SANITIZE_PORT = 55065
GUESS_CUT_CONNECT_PORT = 55066
GUESS_CUT_AER_PORT = 55067
GUESS_H2C_PORT = 55068

IOQ_COPY = 0x19
IOQ_CANCEL = 0x18
IOQ_IO_MGMT_SEND = 0x1D
AQ_KEEP_ALIVE = 0x18
AQ_MI_SEND = 0x1D
AQ_SANITIZE = 0x84
FCTYPE_AUTH_SEND = 0x05

# Ethernet 14 + IPv4 20 + TCP 20 + CapsuleCmd header 8: SQE byte 0 is frame
# byte 62.
GUESS_CUT_CONNECT_CAPLEN = 100   # SQE bytes 0-37: the QID is at byte 42
GUESS_CUT_AER_CAPLEN = 68        # SQE bytes 0-5: half the NSID


def build_ioq_guess():
    conn = Conn(0x9F00, 1_701_090_000_000_000)

    def emit(port, to_ctrl, pdu, caplen=None):
        conn.emit(to_ctrl, pdu, port, caplen)

    def command(port, opcode, cid, nsid=1, caplen=None, **cdws):
        emit(port, True,
             capsule_cmd_pdu(sqe(opcode, cid=cid, nsid=nsid, **cdws)), caplen)

    def respond(port, cid, payload=None):
        if payload is not None:
            emit(port, False, c2h_data_pdu(cid=cid, payload=payload,
                                           pdo=NVME_TCP_DATA_PDU_SIZE))
        emit(port, False, capsule_resp_pdu(cid=cid))

    io, aq = GUESS_IOQ_PORT, GUESS_AQ_PORT
    data = bytes(range(64))
    smart = NVME_LID_SMART | (((len(data) // 4) - 1) << 16)

    command(io, IOQ_READ, 1, cdw10=NOCONN_SLBA, cdw12=NOCONN_NLB0)  # F1
    command(io, IOQ_WRITE, 2, cdw10=NOCONN_SLBA)                    # F2
    command(io, IOQ_VERIFY, 3)                                      # F3
    command(io, IOQ_COPY, 4)                                        # F4
    command(io, IOQ_CANCEL, 5)                                      # F5
    command(io, IOQ_IO_MGMT_SEND, 6)                                # F6
    command(io, 0x84, 7)                                            # F7
    command(io, 0x90, 8)                                            # F8
    command(io, 0x7D, 9)                                            # F9
    # A Fabrics command's FCTYPE is SQE byte 4, where other commands carry
    # the NSID, so sqe() takes it through nsid (see FABRICS_OPC).
    command(io, FABRICS_OPC, 10, nsid=FCTYPE_AUTH_SEND)             # F10
    command(io, IOQ_READ, 11, cdw10=NOCONN_SLBA, cdw12=NOCONN_NLB0) # F11
    respond(io, 11, data)                                           # F12-F13

    command(aq, AQ_GET_LOG_PAGE, 1, cdw10=smart)                    # F14
    command(aq, AQ_KEEP_ALIVE, 2, nsid=0)                           # F15
    respond(aq, 1, data)                                            # F16-F17
    respond(aq, 2)                                                  # F18
    command(aq, AQ_GET_LOG_PAGE, 3, cdw10=smart)                    # F19
    respond(aq, 3, data)                                            # F20-F21

    for port, opcode, nsid in (                                     # F22-F29
            (GUESS_PROP_GET_PORT, FABRICS_OPC, FCTYPE_PROP_GET),
            (GUESS_PROP_SET_PORT, FABRICS_OPC, FCTYPE_PROP_SET),
            (GUESS_MI_SEND_PORT, AQ_MI_SEND, 0),
            (GUESS_SANITIZE_PORT, AQ_SANITIZE, 0)):
        command(port, opcode, 1, nsid=nsid)
        command(port, AQ_GET_LOG_PAGE, 2, cdw10=smart)

    cut = GUESS_CUT_CONNECT_PORT
    emit(cut, True, capsule_cmd_pdu(connect_sqe(cid=1, qid=1)),
         GUESS_CUT_CONNECT_CAPLEN)                                  # F30
    command(cut, IOQ_READ, 2, cdw10=NOCONN_SLBA, cdw12=NOCONN_NLB0) # F31
    respond(cut, 2)                                                 # F32
    command(cut, IOQ_WRITE, 3, cdw10=NOCONN_SLBA)                   # F33

    cut = GUESS_CUT_AER_PORT
    command(cut, AQ_ASYNC_EVE_REQ, 1, nsid=0,
            caplen=GUESS_CUT_AER_CAPLEN)                            # F34
    command(cut, IOQ_READ, 2, cdw10=NOCONN_SLBA, cdw12=NOCONN_NLB0) # F35

    h2c = GUESS_H2C_PORT
    emit(h2c, True, capsule_cmd_pdu(sqe_with_sgl(
        sqe(AQ_SET_FEATURES, cid=1, nsid=1, cdw10=0x07),
        sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, bytes(8), len(data),
                       bytes(3)))))                                 # F36
    command(h2c, AQ_KEEP_ALIVE, 2, nsid=0)                          # F37
    emit(h2c, True, h2c_data_pdu(cid=1, payload=data, last=True))   # F38
    respond(h2c, 1)                                                 # F39
    respond(h2c, 2)                                                 # F40
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F179-F185 (build_plen_zero) - a PDU header with PLEN 0
# ---------------------------------------------------------------------------
#
# PLEN counts the whole PDU (NVMe/TCP 1.3 Figure 25), so 0 is never valid, and
# later segments must not be held for it. The ICReq/ICResp pins the connection,
# so that every PDU header reaches tcp_dissect_pdus().
#
#   F1  ICReq                              host to controller
#   F2  ICResp                             controller to host
#   F3  Identify, CID 1                    host to controller
#   F4  CapsuleResp common header, PLEN 0  -> malformed (05 00 18 00 00 00 00 00)
#   F5  CapsuleResp, CID 1
#   F6  Identify, CID 2                    host to controller
#   F7  CapsuleResp, CID 2
#
# F4 is malformed on purpose, so this capture is not in the suite's CAPTURES.

def build_plen_zero():
    conn = Conn(0x9C00, 1_701_060_000_000_000)

    def emit(direction, pdu):
        conn.emit(direction == 'h2c', pdu)

    plen_zero = struct.pack('<BBBBI', NVME_TCP_RSP, 0x00,
                            NVME_TCP_RSP_PDU_SIZE, 0x00, 0)
    emit('h2c', icreq_pdu())                                           # F1
    emit('c2h', icresp_pdu())                                          # F2
    emit('h2c', capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=1)))   # F3
    emit('c2h', plen_zero)                                             # F4
    emit('c2h', capsule_resp_pdu(cid=1, sqhd=1))                       # F5
    emit('h2c', capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=2, cdw10=1)))   # F6
    emit('c2h', capsule_resp_pdu(cid=2, sqhd=2))                       # F7
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F174-F178 (build_pdu_queue_parity) - two PDUs in one
# segment, the second of which shows the queue
# ---------------------------------------------------------------------------
#
# Identify makes the queue Admin, but a PDU before it in the same segment must
# decode the same on every pass.
#
#   F1  ICReq
#   F2  ICResp
#   F3  opcode 01h CID 1, then Identify CID 2, in one segment
#   F4  CapsuleResp CID 1
#   F5  CapsuleResp CID 2

def build_pdu_queue_parity():
    conn = Conn(0x9E00, 1_701_070_000_000_000)

    conn.emit(True, icreq_pdu())                                       # F1
    conn.emit(False, icresp_pdu())                                     # F2
    conn.emit(True, capsule_cmd_pdu(sqe(0x01, cid=1))
              + capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=2, cdw10=1)))     # F3
    conn.emit(False, capsule_resp_pdu(cid=1, sqhd=1))                  # F4
    conn.emit(False, capsule_resp_pdu(cid=2, sqhd=2))                  # F5
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-data-ends.pcapng F50-F62 (build_ddgst_truncated) - a data digest the
# capture did not keep
# ---------------------------------------------------------------------------
#
# A missing data digest (NVMe/TCP 1.3 Figures 30 and 33) must not stop the
# command or its data from being tracked.
#
#   F1  Connect, 1024 bytes in-capsule data, DDGST  stored without the digest
#   F2  CapsuleResp for F1
#   F3  Read, CID 2
#   F4  C2HData for F3, 512 bytes, DDGST    stored without 2 digest bytes
#   F5  CapsuleResp for F3
#   F6-F10  the same on a second connection, F6 and F9 stored at 200 bytes,
#           which cuts their data as well
#   F11 F1's PDU without its digest, F12 the digest: two full segments, one
#       PDU, so with TCP reassembly off F11 is a fragment that lacks it
#   F13 CapsuleResp for F11
#
# F11 is a reassembly segment whose Info differs between passes, so this
# capture is not in the suite's CAPTURES.

DDGST_CUT_PORT = 55500
DDGST_SNAP_PORT = 55501
DDGST_SPLIT_PORT = 55502
DDGST_SNAPLEN = 200
DDGST_CONNECT_LEN = 1024
DDGST_READ_LEN = 512
DDGST_CONNECT_DATA = bytes(((i * 7 + 1) & 0xFF)
                           for i in range(DDGST_CONNECT_LEN))
DDGST_READ_DATA = bytes(((i * 5 + 3) & 0xFF) for i in range(DDGST_READ_LEN))


def build_ddgst_truncated():
    conn = Conn(0x9D00, 1_701_070_000_000_000)

    def emit(port, pdu, to_ctrl, cut=0):
        """cut: bytes left off the end of the stored frame, or None for the
        DDGST_SNAPLEN snaplen."""
        frame = conn.segment(to_ctrl, pdu, port)
        conn.write(frame, DDGST_SNAPLEN if cut is None else len(frame) - cut)

    def connect(cid):
        s = sqe_with_sgl(connect_sqe(cid=cid, qid=1),
                         sgl_descriptor(0x0, SGL_SUB_IN_CAPSULE,
                                        struct.pack('<Q', 0),
                                        DDGST_CONNECT_LEN, bytes(3)))
        return capsule_cmd_pdu(s, data=DDGST_CONNECT_DATA, pdo=72, ddgst=True)

    def read(cid):
        return capsule_cmd_pdu(sqe(IOQ_READ, cid=cid, nsid=1,
                                   cdw12=(DDGST_READ_LEN // 512) - 1))

    def data(cid):
        return c2h_data_pdu(cid=cid, payload=DDGST_READ_DATA, pdo=24,
                            ddgst=True)

    for port, cut in ((DDGST_CUT_PORT, (4, 2)),
                      (DDGST_SNAP_PORT, (None, None))):
        emit(port, connect(1), True, cut=cut[0])                # F1 / F6
        emit(port, capsule_resp_pdu(cid=1), False)              # F2 / F7
        emit(port, read(2), True)                               # F3 / F8
        emit(port, data(2), False, cut=cut[1])                  # F4 / F9
        emit(port, capsule_resp_pdu(cid=2, sqhd=1), False)      # F5 / F10
    pdu = connect(1)
    emit(DDGST_SPLIT_PORT, pdu[:-4], True)                      # F11
    emit(DDGST_SPLIT_PORT, pdu[-4:], True)                      # F12
    emit(DDGST_SPLIT_PORT, capsule_resp_pdu(cid=1), False)      # F13
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F157-F173: native Security Send/Receive windows
# ---------------------------------------------------------------------------
# An Identify, then whole, short, padded and windowed Security Send (81h) and
# Receive (82h) transfers of TCG data, and data in the wrong direction.

AQ_SECURITY_SEND = 0x81
AQ_SECURITY_RECV = 0x82


def security_cdw10(secp, spsp):
    """Security Send/Receive Command Dword 10 (NSSF unused)."""
    return ((secp & 0xff) << 24) | ((spsp & 0xffff) << 8)


def tcg_l0_feature(code, version, data):
    """Level 0 feature descriptor: Code(2) + Version(7:4 of byte 2) + Length."""
    return struct.pack('>HBB', code, (version & 0x0f) << 4, len(data)) + data


def tcg_compacket(payload, comid):
    """ComPacket: Reserved(4) + ComID(2) + Ext(2) + Outstanding(4) +
    MinTransfer(4) + Length(4), then the payload."""
    return struct.pack('>IHHIII', 0, comid, 0, 0, 0, len(payload)) + payload


def security_native_packets():
    """The Ethernet frames of nvme-tcp-io.pcapng F157-F173, in order."""
    packets = []
    sequence = [1, 1]

    host = (HOST_PORT, HOST_IP, HOST_MAC)
    ctrl = (CTRL_PORT, CTRL_IP, CTRL_MAC)

    def emit(pdu, send):
        side = 0 if send else 1
        (sport, sip, smac), (dport, dip, dmac) = (host, ctrl) if send else (ctrl, host)
        segment = tcp(sport, dport, sequence[side], sequence[1 - side], pdu)
        packets.append(eth(dmac, smac, ipv4(sip, dip, segment, 0x5000 + len(packets))))
        sequence[side] += len(pdu)

    def command(cid, send, xfer, spsp=0x1000, inline=b''):
        entry = sqe(AQ_SECURITY_SEND if send else AQ_SECURITY_RECV, cid,
                    cdw10=security_cdw10(1, spsp), cdw11=xfer)
        pdu = capsule_cmd_pdu(entry)
        if inline:
            pdu = struct.pack('<BBBBI', 4, 0, 72, 72, 72 + len(inline)) + entry + inline
        emit(pdu, True)

    def response(cid, data, offset=0):
        emit(c2h_data_pdu(cid, data, datao=offset, pdo=24), False)

    empty = tcg_compacket(b'', 0x1000)
    emit(capsule_cmd_pdu(sqe(6, 1, cdw10=1)), True)
    command(2, True, 20, inline=empty)
    command(3, True, 20, inline=empty[:16])
    command(4, True, 20, inline=empty + b'\xfa' * 4)
    level0 = (struct.pack('>IHH', 76, 0, 1) + bytes(40)
              + tcg_l0_feature(1, 1, b'\x41' + bytes(11))
              + tcg_l0_feature(2, 1, b'\x03' + bytes(11)))
    command(5, False, 16, spsp=1)
    response(5, level0[:16])
    command(6, False, 64)
    response(6, empty, 4)
    command(7, False, 20)
    response(7, empty + b'\xfa' * 4)
    command(8, False, 20)
    response(8, empty)
    command(9, False, 80, spsp=1)
    response(9, level0[:68])
    command(10, True, 20)
    response(10, empty)  # wrong native transaction half, not Security Send data
    command(11, False, 20, inline=empty)  # wrong half in the other direction
    return packets


def build_security():
    out = shb() + idb(DLT_EN10MB)
    for i, packet in enumerate(security_native_packets()):
        out += epb(packet, 1_701_000_000_000_000 + i * 1_000_000)
    return out


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F26-F76 (build_shared_decode_native): the native twin of
# nvme-mi-mi-commands.pcapng F482-F743
# ---------------------------------------------------------------------------

# Shared Admin/SECP 00h vectors; no build or dissector invocation.
#
# MI 2.2 Figures 137/139/144/148 and Base 2.3 Figures 142/215/216/220/222.
# SECP00 exercises the legacy length interpretation, not SPC-5 conformance:
# SPC-5 is not decoded. Every case is a request/response pair.
# Native twins have one initial Identify frame, then the same common pairs.

def shared_common_cases():
    cases = []

    def add(name, opcode=2, cdw10=0, cdw11=0, off=0, dlen=None,
            data=b'', cut=0):
        cases.append({'name': name, 'opcode': opcode, 'cdw10': cdw10,
                          'cdw11': cdw11, 'off': off,
                          'dlen': len(data) if dlen is None else dlen,
                          'data': data, 'cut': cut})

    for name, header, nibble in (
            ('selftest-zero', 0, 0), ('selftest-header', 0xa55a, 0),
            ('selftest-vdi', 0, 0xa0)):
        data = bytearray(32)
        struct.pack_into('<H', data, 2, header)
        data[4] = 0x10
        data[6] = nibble
        add(name, cdw10=6 | (7 << 16), data=bytes(data))
    for value in (0, 0xb0):
        add(f'egcw-{value:02x}', cdw10=9, data=bytes([value, 0, 0, 100]))
    for value in (0, 1, 2, 255):
        add(f'tcda-{value:02x}', cdw10=8 | (127 << 16),
            off=380, data=bytes([0, 1, value, 0]))
    # Raw RAE=1 control; all preceding Get Log Page commands have wire RAE=0.
    add('rae-one', cdw10=8 | 0x8000 | (127 << 16),
        off=380, data=bytes([0, 1, 1, 0]))

    for spsp, prefix in ((0, 'list'), (1, 'cert')):
        header = 8 if spsp == 0 else 4
        for name, declared, al, dlen, cut in (
                ('exact', 4, header + 4, header + 4, 0),
                ('contradiction', 8, header + 8, header + 8, 0),
                ('allocation-prefix', 8, header + 4, header + 4, 0),
                ('selected-prefix', 8, header + 8, header + 4, 0),
                ('tail', 2, header + 4, header + 4, 0),
                ('captured-prefix', 8, header + 8, header + 8, 4)):
            body = b'\x00\x01\x02\xee'
            if cut:
                body += b'\xaa\xbb\xcc\xdd'
            data = bytes(header - 2) + struct.pack('>H', declared) + body
            add(f'{prefix}-{name}', opcode=0x82, cdw10=spsp << 8,
                cdw11=al, dlen=dlen, data=data, cut=cut)
    add('list-short-header', opcode=0x82, cdw11=4, data=bytes(4))
    add('list-later-window', opcode=0x82, cdw11=16, off=4,
        data=b'\x00\x04\x01\xee')
    add('secp00-unknown-selector', opcode=0x82, cdw10=3 << 8,
        cdw11=4, data=b'\xde\xad\xbe\xef')
    return cases


def build_shared_decode_native():
    out = shb() + idb(DLT_EN10MB)
    seq = [1, 1]
    frame = 0

    def emit(request, pdu, cut=0):
        nonlocal out, frame
        frame += 1
        sender = 0 if request else 1
        ip = (HOST_IP, CTRL_IP)
        mac = (HOST_MAC, CTRL_MAC)
        port = (HOST_PORT, CTRL_PORT)
        packet = eth(mac[1-sender], mac[sender],
            ipv4(ip[sender], ip[1-sender],
                tcp(port[sender], port[1-sender], seq[sender],
                           seq[1-sender], pdu), frame))
        seq[sender] += len(pdu)
        out += epb(packet, 1730000000000000 + frame * 1000,
                           caplen=len(packet)-cut)

    emit(True, capsule_cmd_pdu(sqe(6, 1, cdw10=1)))
    for cid, case in enumerate(shared_common_cases(), 2):
        # A native allocation prefix is the analogue of an MI-selected prefix.
        al = case['cdw11']
        if case['name'].endswith('selected-prefix'):
            al = case['dlen']
        emit(True, capsule_cmd_pdu(sqe(
            case['opcode'], cid, cdw10=case['cdw10'], cdw11=al)))
        emit(False, c2h_data_pdu(
            cid, case['data'], datao=case['off'], pdo=24), case['cut'])
        print(f"TCP {frame-1:3}/{frame:3} {case['name']}")
    return out


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F83-F96 (build_prop_offset) - a Property Get or Set
# CQE names the property its command named
# ---------------------------------------------------------------------------
#
# OFST is bytes 47:44 of a Property Get or Set (NVMe Base 2.3 Figures 585 and
# 587). In brackets: the register that OFST's low byte alone would name.
#
#   F1-F2    Property Get, OFST 108h,  PRS 000b   [VS]
#   F3-F4    Property Get, OFST 1000h, PRS 001b   [CAP]
#   F5-F6    Property Get, OFST 1014h, PRS 000b   [CC]
#   F7-F8    Property Get, OFST 1300h, PRS 001b   [CAP], Vendor Specific
#   F9-F10   Property Set, OFST 1014h, PUS 000b   [CC]
#   F11-F12  Property Get, OFST 14h (CC)          -> control
#   F13-F14  Property Set, OFST 14h (CC)          -> control

PROP_VENDOR_VALUE = 0x0123456789ABCDEF
PROP_CC_VALUE = 0x00460001       # EN, IOSQES 6, IOCQES 4 (Figure 41)


def build_prop_offset():
    conn = Conn(0x6200, 1_701_100_000_000_000)
    emit = conn.emit


    def prop_get(cid, ofst, prs, value=0):
        emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_PROP_GET,
                                       cdw10=prs, cdw11=ofst)))
        emit(False, capsule_resp_pdu(cid=cid, dw0=value & 0xFFFFFFFF,
                                     dw1=value >> 32))

    def prop_set(cid, ofst, value=0):
        emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_PROP_SET,
                                       cdw11=ofst, cdw12=value)))
        emit(False, capsule_resp_pdu(cid=cid))

    prop_get(1, 0x00000108, 0)                              # F1-F2
    prop_get(2, 0x00001000, 1)                              # F3-F4
    prop_get(3, 0x00001014, 0)                              # F5-F6
    prop_get(4, 0x00001300, 1, PROP_VENDOR_VALUE)           # F7-F8
    prop_set(5, 0x00001014)                                 # F9-F10
    prop_get(6, PROP_OFFSET_CC, 0, PROP_CC_VALUE)           # F11-F12
    prop_set(7, PROP_OFFSET_CC, PROP_CC_VALUE)              # F13-F14
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F97-F100 (build_capsule_size) - IOCCSZ and IORCSZ byte
# counts past 32 bits
# ---------------------------------------------------------------------------
#
# IOCCSZ (bytes 1795:1792) and IORCSZ (1799:1796) are 32-bit counts of 16-byte
# units (NVMe Base 2.3 Figure 328), so a byte count takes up to 36 bits.
#
#   F1-F2  Identify Controller, IOCCSZ FFFFFFFFh, IORCSZ 10000000h, ICDOFF FFFFh
#   F3-F4  Identify Controller, IOCCSZ 10000000h, IORCSZ FFFFFFFFh, ICDOFF 2h

CAPSULE_SIZE_CASES = (
    # (IOCCSZ, IORCSZ, ICDOFF)
    (0xFFFFFFFF, 0x10000000, 0xFFFF),
    (0x10000000, 0xFFFFFFFF, 0x0002),
)


def build_capsule_size():
    conn = Conn(0x6300, 1_701_110_000_000_000)
    emit = conn.emit


    for cid, (ioccsz, iorcsz, icdoff) in enumerate(CAPSULE_SIZE_CASES, 1):
        data = bytearray(4096)
        struct.pack_into('<I', data, 80, IDCTRL_VER)        # VER
        struct.pack_into('<IIH', data, 1792, ioccsz, iorcsz, icdoff)
        emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid,
                                       cdw10=IDENTIFY_CNS_CTRL)))
        emit(False, c2h_data_pdu(cid=cid, payload=bytes(data),
                                 pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F101-F116 (build_ana_split) - an ANA log read whose
# C2HData PDUs split a descriptor field
# ---------------------------------------------------------------------------
#
# DATAO and DATAL are dword multiples (NVMe/TCP 1.3 Figure 33), so a PDU can
# end inside a descriptor field (NVMe Base 2.3 Figure 228); the next one
# resumes at that byte.
#
# The page is build_ana_redecode's.
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-4   Get Log Page CID 2, LID 0Ch, 96 bytes; C2HData DATAO 0
#                page[0:28], DATAO 28 page[28:96]  (cut at Descriptor 0
#                byte 12, inside CHGC)
#   Frames 5-7   CID 3, cut at page byte 36 (Descriptor 0 byte 20, Reserved)
#   Frames 8-10  CID 4, cut at page byte 40 (Descriptor 0 byte 24, Reserved)
#   Frames 11-13 CID 5, cut at page byte 44 (Descriptor 0 byte 28, Reserved)
#   Frames 14-16 CID 6, cut at page byte 60 (the Descriptor 1 boundary; the
#                control)

ANA_SPLIT_CUTS = (28, 36, 40, 44, 60)


def build_ana_split():
    conn = Conn(0x6400, 1_701_120_000_000_000)
    emit = conn.emit
    hdr = struct.pack('<QH6x', 5, 2)
    d0 = struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
    d1 = struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)
    page = hdr + d0 + d1


    cdw10 = NVME_LID_ANA | (((len(page) // 4) - 1) << 16)
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, cut in enumerate(ANA_SPLIT_CUTS, 2):
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10)))
        for datao, payload in ((0, page[:cut]), (cut, page[cut:])):
            emit(False, c2h_data_pdu(cid=cid, payload=payload, datao=datao,
                                     pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F117-F121 (build_ana_unplaced) - a C2HData PDU whose
# data span cannot be resolved leaves the ANA walk alone
# ---------------------------------------------------------------------------
#
# A C2HData PDU with DATAL 0 has no data span, so it must not restart the
# descriptor walk; the next PDU continues the first one's.
#
# The page is build_ana_redecode's.
#
#   Frame 1  Identify (06h) CID 1               -> pins the queue as admin
#   Frame 2  Get Log Page CID 2, LID 0Ch, 96 bytes
#   Frame 3  C2HData CID 2, DATAO 0, page[0:56] (ends inside Descriptor 0's
#            NSID list)
#   Frame 4  C2HData CID 2, DATAO 56, DATAL 0 -- no data span
#   Frame 5  C2HData CID 2, DATAO 56, page[56:96] -- continues frame 3's walk

def build_ana_unplaced():
    conn = Conn(0x6500, 1_701_130_000_000_000)
    emit = conn.emit
    hdr = struct.pack('<QH6x', 5, 2)
    d0 = struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
    d1 = struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)
    page = hdr + d0 + d1


    cdw10 = NVME_LID_ANA | (((len(page) // 4) - 1) << 16)
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=2, cdw10=cdw10)))
    for datao, payload in ((0, page[:56]), (56, b''), (56, page[56:])):
        emit(False, c2h_data_pdu(cid=2, payload=payload, datao=datao,
                                 pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F122-F139 (build_ana_gap) - a C2HData PDU after a gap
# in an ANA log read is not decoded from the walk
# ---------------------------------------------------------------------------
#
# Descriptors are variable-length (NVMe Base 2.3 Figure 228), so a window after
# a lost or unplaced PDU cannot be decoded from the walk.
#
# The page is build_ana_redecode's: Descriptor 0 is bytes 16-59, Descriptor 1
# bytes 60-95.
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-4   Get Log Page CID 2; C2HData DATAO 0 page[0:60] (ends on the
#                Descriptor 1 boundary); DATAO 60 page[60:76] is not captured
#                (a TCP sequence gap); DATAO 76 page[76:96]
#   Frames 5-7   CID 3, the same with DATAO 0 page[0:56] (ends inside
#                Descriptor 0's NSID list) and DATAO 56 page[56:76] lost
#   Frames 8-11  CID 4: DATAO 0 page[0:56]; PDO 0 DATAO 56 page[56:60]
#                (unplaced); DATAO 60 page[60:96]
#   Frames 12-15 CID 5: DATAO 0 page[0:56]; PDO 0 DATAO 56 page[56:76]
#                (unplaced); DATAO 76 page[76:96]
#   Frames 16-18 CID 6, no gap: DATAO 0 page[0:22] ends inside Descriptor 0's
#                NNV (a DATAL that is not a dword multiple), so the walk loses
#                the descriptor's end; DATAO 22 page[22:96] is not decoded

ANA_GAP_READS = (
    # (cid, ((DATAO, end, how), ...)); each PDU carries page[DATAO:end]
    (2, ((0, 60, 'placed'), (60, 76, 'lost'), (76, 96, 'placed'))),
    (3, ((0, 56, 'placed'), (56, 76, 'lost'), (76, 96, 'placed'))),
    (4, ((0, 56, 'placed'), (56, 60, 'unplaced'), (60, 96, 'placed'))),
    (5, ((0, 56, 'placed'), (56, 76, 'unplaced'), (76, 96, 'placed'))),
    (6, ((0, 22, 'placed'), (22, 96, 'placed'))),
)


def build_ana_gap():
    hdr = struct.pack('<QH6x', 5, 2)
    d0 = struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
    d1 = struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)
    page = hdr + d0 + d1

    conn = Conn(0x6600, 1_701_140_000_000_000)

    def emit(to_ctrl, pdu, captured=True):
        frame = conn.segment(to_ctrl, pdu)
        if captured:
            conn.write(frame)

    cdw10 = NVME_LID_ANA | (((len(page) // 4) - 1) << 16)
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, pdus in ANA_GAP_READS:
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10)))
        for datao, end, how in pdus:
            pdo = 0 if how == 'unplaced' else NVME_TCP_DATA_PDU_SIZE
            emit(False, c2h_data_pdu(cid=cid, payload=page[datao:end], datao=datao,
                                     pdo=pdo),
                 captured=how != 'lost')
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F140-F150 (build_discovery_extdlpe) - Discovery reads
# that start past the header, with and without LSP EXTDLPE
# ---------------------------------------------------------------------------
#
# A Discovery window that starts at page byte 1024 holds neither DLPF (byte 18)
# nor TDLPL (23:20), so only the request can say that its entries may be
# Extended Discovery Log Page Entries, each TEL bytes long: LSP bit 0, EXTDLPE
# (NVMe Base 2.3 Figure 309).
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-3   CID 2, LSP 01h, LPO 0: the whole extended page; the header's
#                DLPF EXTEND places both TEL 1040 entries
#   Frames 4-5   CID 3, LSP 01h, LPO 1024: the same two entries, no header
#   Frames 6-7   CID 4, LSP 00h, LPO 1024: the same bytes without EXTDLPE keep
#                Figure 312's 1,024-byte grid
#   Frames 8-9   CID 5, LSP 01h, LPO 0: discovery_log_page(2, 2), DLPF 0
#   Frames 10-11 CID 6, LSP 01h, LPO 1024: its two 1,024-byte entries, no
#                header; where a TEL would be are DLE1's TRTYPE, ADRFAM,
#                SUBTYPE and TREQ, which are not a valid TEL

DISCOVERY_EXT_TEL = 1040


def discovery_extended_page():
    """discovery_log_page(2, 2) with both entries extended (Figure 311): TEL
    1040, NUMEXAT 1 and one Vendor Specific (FF01h) attribute with a 4-byte
    value (1032 + 4 + 4); the header sets DLPF EXTEND and TDLPL 3104."""
    legacy = discovery_log_page(numrec=2, nentries=2)
    hdr = bytearray(legacy[:DISCOVERY_HDR_LEN])
    hdr[18] = 0x01                                       # DLPF: EXTEND
    struct.pack_into('<I', hdr, 20, DISCOVERY_HDR_LEN + 2 * DISCOVERY_EXT_TEL)
    out = bytes(hdr)
    for i in range(2):
        start = DISCOVERY_HDR_LEN + i * DISCOVERY_RCRD_LEN
        out += legacy[start:start + DISCOVERY_RCRD_LEN]
        out += struct.pack('<IHH', DISCOVERY_EXT_TEL, 1, 0)  # TEL, NUMEXAT
        out += struct.pack('<HH', 0xFF01, 4) + bytes([0xA1 + i, 0xB2, 0xC3, 0xD4])
    assert len(out) == DISCOVERY_HDR_LEN + 2 * DISCOVERY_EXT_TEL
    return out


def build_discovery_extdlpe():
    conn = Conn(0x6700, 1_701_150_000_000_000)
    emit = conn.emit
    extended = discovery_extended_page()
    legacy = discovery_log_page(numrec=2, nentries=2)


    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, lsp, lpo, page in ((2, 1, 0, extended), (3, 1, 1024, extended),
                                (4, 0, 1024, extended), (5, 1, 0, legacy),
                                (6, 1, 1024, legacy)):
        data = page[lpo:]
        cdw10 = NVME_LID_DISCOVERY | (lsp << 8) | (((len(data) // 4) - 1) << 16)
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10,
                                       cdw12=lpo)))
        emit(False, c2h_data_pdu(cid=cid, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F151-F183 (build_ana_revisit) - ANA log reads in three
# C2HData PDUs, for re-dissecting one PDU out of order
# ---------------------------------------------------------------------------
#
# The GUI re-dissects whichever frame is selected, so a later window must not
# be decoded from the state the read's last window left. tshark -2 cannot show
# this; the test drives sharkd.
#
# The page is build_ana_redecode's: Descriptor 0 is bytes 16-59, Descriptor 1
# bytes 60-95.
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   then per read a Get Log Page and its three C2HData PDUs:
#   Frames 2-5   CID 2 NUMD 96: [0:56] [56:76] [76:96]
#   Frames 6-9   CID 3 NUMD 96: [0:16] [16:60] [60:96]  (second PDU at byte 16)
#   Frames 10-13 CID 4 NUMD 96: [0:12] [12:60] [60:96]  (inside the header,
#                                                         past NAGD)
#   Frames 14-17 CID 5 NUMD 96: [0:8]  [8:60]  [60:96]  (holds NAGD)
#   Frames 18-29 CID 6-8 NUMD 76: the same three second-PDU starts, the read
#                ending at byte 76, inside Descriptor 1, so the last walked
#                window leaves a descriptor in progress
#   Frames 30-33 CID 9 NUMD 96: [0:12] [12:62] [62:96]; the second PDU ends
#                inside Descriptor 1's AGID (a DATAL that is not a dword
#                multiple), so the walk loses its framing there

ANA_REVISIT_READS = (
    # (cid, transfer length, the two cuts)
    (2, 96, (56, 76)),
    (3, 96, (16, 60)),
    (4, 96, (12, 60)),
    (5, 96, (8, 60)),
    (6, 76, (16, 56)),
    (7, 76, (12, 56)),
    (8, 76, (8, 56)),
    (9, 96, (12, 62)),
)


def build_ana_revisit():
    conn = Conn(0x6800, 1_701_160_000_000_000)
    emit = conn.emit
    hdr = struct.pack('<QH6x', 5, 2)
    d0 = struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
    d1 = struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)
    page = hdr + d0 + d1


    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, total, cuts in ANA_REVISIT_READS:
        cdw10 = NVME_LID_ANA | (((total // 4) - 1) << 16)
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10)))
        bounds = (0, *cuts, total)
        for start, end in itertools.pairwise(bounds):
            emit(False, c2h_data_pdu(cid=cid, payload=page[start:end], datao=start,
                                     pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F184-F194 (build_h2c_lbart) - H2CData windows placed
# by their Data Offset
# ---------------------------------------------------------------------------
#
# DATAO places each H2CData PDU in the data buffer (NVMe/TCP 1.3 Figure 32), so
# the 64-byte LBA Range Type entries (NVM Command Set 1.2 Figure 95) of a later
# window are framed and numbered from it.
#
# The buffer is the whole 4,096-byte LBA Range Type data structure, 64
# entries: entry i is Type 0, Attributes 01h, SLBA 10000h + i * 100h, NLB FFh
# and a GUID of sixteen bytes i.
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-6   Set Features CID 2, FID 03h, NUM 63; R2T 0/1000, H2CData
#                DATAO 0 buffer[0:1000]; R2T 1000/3096, H2CData DATAO 1000
#                buffer[1000:4096] (starts at entry 15's byte 40)
#   Frames 7-11  CID 3, the same, with the second H2CData in the legacy PDO 0
#                shape: no data span, so it stays at offset 0

LBART_FID = 0x03
LBART_LEN = 4096
LBART_SPLIT = 1000


def lbart_entry(i):
    """NVM CS 1.2 Figure 95: Type, Attributes, Reserved 15:02, SLBA 23:16,
    NLB 31:24 (0's based), GUID 47:32, Reserved 63:48."""
    return (struct.pack('<BB14xQQ', 0x00, 0x01, 0x10000 + i * 0x100, 0xFF)
            + bytes([i] * 16) + bytes(16))


def build_h2c_lbart():
    conn = Conn(0x6900, 1_701_170_000_000_000)
    emit = conn.emit
    data = b''.join(lbart_entry(i) for i in range(LBART_LEN // 64))


    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    ttag = 1
    for cid, second_pdo in ((2, NVME_TCP_DATA_PDU_SIZE), (3, 0)):
        emit(True, capsule_cmd_pdu(sqe_with_sgl(
            sqe(AQ_SET_FEATURES, cid=cid, cdw10=LBART_FID, cdw11=LBART_LEN // 64 - 1),
            sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0),
                           LBART_LEN, bytes(3)))))
        for start, end, pdo in ((0, LBART_SPLIT, NVME_TCP_DATA_PDU_SIZE),
                                (LBART_SPLIT, LBART_LEN, second_pdo)):
            emit(False, r2t_pdu(cid=cid, ttag=ttag, r2to=start, r2tl=end - start))
            emit(True, h2c_data_pdu(cid=cid, payload=data[start:end], datao=start,
                                    pdo=pdo, ttag=ttag, last=True))
            ttag += 1
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F195-F206 (build_stale_cid) - data PDUs that carry the
# CID of a command that has already completed
# ---------------------------------------------------------------------------
#
# A CID names a command only until its CapsuleResp (NVMe Base 2.3 Figure 91).
# Data that arrives for it later belongs to a command the capture does not
# hold.
#
#   Frame 1   Identify (06h) CID 10h, CNS 01h
#   Frame 2   C2HData CID 10h, the 4,096-byte Identify Controller structure
#   Frame 3   CapsuleResp CID 10h
#   Frame 4   C2HData CID 10h, 4,096 bytes of AAh (the dropped command's data)
#   Frame 5   CapsuleResp CID 10h (the dropped command's completion)
#   Frame 6   Set Features CID 20h, FID 03h, NUM 0: one 64-byte LBA Range entry
#   Frames 7-9  R2T, H2CData DATAO 0 (64 bytes), CapsuleResp CID 20h
#   Frames 10-12  R2T, H2CData and CapsuleResp CID 20h of a dropped write
#
# Frames 4, 5, 11 and 12 must render as unknown data, and frames 1 and 6 keep
# the links to their own transfers.

STALE_IDENTIFY_CID = 0x10
STALE_SETF_CID = 0x20


def build_stale_cid():
    conn = Conn(0x6A00, 1_701_180_000_000_000)
    emit = conn.emit


    cid = STALE_IDENTIFY_CID
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid, cdw10=IDENTIFY_CNS_CTRL)))
    emit(False, c2h_data_pdu(cid=cid, payload=IDCTRL.ljust(4096, b'\x00'),
                             pdo=NVME_TCP_DATA_PDU_SIZE))
    emit(False, capsule_resp_pdu(cid=cid))
    emit(False, c2h_data_pdu(cid=cid, payload=b'\xAA' * 4096,
                             pdo=NVME_TCP_DATA_PDU_SIZE))
    emit(False, capsule_resp_pdu(cid=cid))

    cid = STALE_SETF_CID
    emit(True, capsule_cmd_pdu(sqe_with_sgl(
        sqe(AQ_SET_FEATURES, cid=cid, cdw10=LBART_FID, cdw11=0),
        sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0),
                       64, bytes(3)))))
    for ttag, payload in ((1, lbart_entry(0)), (2, b'\xBB' * 64)):
        emit(False, r2t_pdu(cid=cid, ttag=ttag, r2to=0, r2tl=64))
        emit(True, h2c_data_pdu(cid=cid, payload=payload,
                                pdo=NVME_TCP_DATA_PDU_SIZE, ttag=ttag, last=True))
        emit(False, capsule_resp_pdu(cid=cid))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F207-F215 (build_c2h_success) - commands completed by
# a C2HData PDU's SUCCESS flag, with no CapsuleResp
# ---------------------------------------------------------------------------
#
# SUCCESS in the last C2HData PDU completes the command, and no CapsuleResp
# follows (NVMe/TCP 1.3 Figure 33 and section 3.3.2.1). SUCCESS without
# LAST_PDU completes nothing.
#
#   Frame 1   Identify (06h) CID 30h, CNS 01h
#   Frame 2   C2HData CID 30h, LAST_PDU|SUCCESS, Identify Controller
#   Frame 3   Identify CID 31h, CNS 01h
#   Frame 4   C2HData CID 31h, LAST_PDU|SUCCESS, Identify Controller
#   Frame 5   C2HData CID 31h, 4,096 bytes of AAh (after the completion)
#   Frame 6   CapsuleResp CID 31h (none is sent after SUCCESS)
#   Frame 7   Identify CID 32h, CNS 01h
#   Frame 8   C2HData CID 32h, SUCCESS without LAST_PDU (no completion)
#   Frame 9   CapsuleResp CID 32h
#
# Frames 2 and 4 complete frames 1 and 3, so frames 5 and 6 are unknown data;
# frame 9, not frame 8, completes frame 7.

C2H_SUCCESS_CIDS = (0x30, 0x31, 0x32)


def build_c2h_success():
    conn = Conn(0x6B00, 1_701_190_000_000_000)
    emit = conn.emit
    data = IDCTRL.ljust(4096, b'\x00')


    def identify(cid, **flags):
        emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid, cdw10=IDENTIFY_CNS_CTRL)))
        emit(False, c2h_data_pdu(cid=cid, payload=data,
                                 pdo=NVME_TCP_DATA_PDU_SIZE, **flags))

    first, second, third = C2H_SUCCESS_CIDS
    identify(first, last=True, success=True)
    identify(second, last=True, success=True)
    emit(False, c2h_data_pdu(cid=second, payload=b'\xAA' * 4096,
                             pdo=NVME_TCP_DATA_PDU_SIZE))
    emit(False, capsule_resp_pdu(cid=second))
    identify(third, success=True)
    emit(False, capsule_resp_pdu(cid=third))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F216-F223 (build_missing_cqe) - commands whose
# completion the capture does not hold
# ---------------------------------------------------------------------------
#
# A capture that stops early, or drops a segment, leaves commands without a
# CapsuleResp. They must keep the links to their data on every pass.
#
#   Frame 1   Identify (06h) CID 40h, CNS 01h
#   Frame 2   C2HData CID 40h, LAST_PDU, Identify Controller; no CapsuleResp
#   Frame 3   Set Features CID 41h, FID 03h, NUM 0: one 64-byte LBA Range entry
#   Frame 4   R2T CID 41h, TTAG 1, 0/64
#   Frame 5   H2CData CID 41h, DATAO 0, LAST_PDU (entry 0); no CapsuleResp
#   Frame 6   Identify CID 42h, CNS 01h (the control: it completes)
#   Frame 7   C2HData CID 42h, LAST_PDU, Identify Controller
#   Frame 8   CapsuleResp CID 42h
#
# On a second pass frame 1 links to frame 2 and frame 3 to frame 5, as frame
# 6 links to frames 7 and 8.

MISSING_CQE_CIDS = (0x40, 0x41, 0x42)


def build_missing_cqe():
    conn = Conn(0x6C00, 1_701_200_000_000_000)
    emit = conn.emit
    data = IDCTRL.ljust(4096, b'\x00')


    read, write, control = MISSING_CQE_CIDS
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=read, cdw10=IDENTIFY_CNS_CTRL)))
    emit(False, c2h_data_pdu(cid=read, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE,
                             last=True))
    emit(True, capsule_cmd_pdu(sqe_with_sgl(
        sqe(AQ_SET_FEATURES, cid=write, cdw10=LBART_FID, cdw11=0),
        sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0),
                       64, bytes(3)))))
    emit(False, r2t_pdu(cid=write, ttag=1, r2to=0, r2tl=64))
    emit(True, h2c_data_pdu(cid=write, payload=lbart_entry(0),
                            pdo=NVME_TCP_DATA_PDU_SIZE, ttag=1, last=True))
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=control, cdw10=IDENTIFY_CNS_CTRL)))
    emit(False, c2h_data_pdu(cid=control, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE,
                             last=True))
    emit(False, capsule_resp_pdu(cid=control))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F224-F228 (build_midstream_start) - a capture that
# starts in the middle of two connections
# ---------------------------------------------------------------------------
#
# The first segment seen may be the middle of a PDU or of a TLS record. Each
# PDU type has a fixed HLEN (NVMe/TCP 1.3 Figures 26-37), so neither is taken
# for a PDU start.
#
#   Frame 1   controller to host, host port 55180: the tail of a C2HData
#             PDU's data, reading 05 00 30 00 00 00 10 00 (CapsuleResp, HLEN
#             30h, PLEN 1 MiB)
#   Frame 2   Get Features (0Ah) CID 50h, FID 07h Number of Queues
#   Frame 3   CapsuleResp CID 50h
#   Frame 4   controller to host, host port 55181: the middle of a TLS
#             record, reading 07 5a 2c 91 e3 40 7d 1b (C2HData, HLEN 2Ch)
#   Frame 5   a TLS application-data record
#
# Frames 1 and 4 are not NVMe/TCP; frame 2 starts the PDUs on its connection,
# frame 3 completes it, and frame 5 is TLS.

MIDSTREAM_CID = 0x50
MIDSTREAM_FID = 0x07                        # Number of Queues: no data
MIDSTREAM_CONTINUATION = (bytes.fromhex('0500300000001000')
                          + bytes(((i * 37 + 3) & 0xFF) for i in range(56)))
MIDSTREAM_CIPHERTEXT = (bytes.fromhex('075a2c91e3407d1b')
                        + bytes(((i * 53 + 9) & 0xFF) for i in range(56)))
MIDSTREAM_TLS_RECORD = (bytes.fromhex('1703030020')
                        + bytes(((i * 29 + 1) & 0xFF) for i in range(32)))


def build_midstream_start():
    conn = Conn(0x6D00, 1_701_210_000_000_000)
    # Mid-connection: neither direction starts at sequence 1.
    conn.seq = {(port, to_ctrl): base for port in (HOST_PORT, HOST_PORT + 1)
                for to_ctrl, base in ((True, 0x00051001), (False, 0x00C30001))}

    def emit(port, to_ctrl, payload):
        conn.emit(to_ctrl, payload, port)

    emit(HOST_PORT, False, MIDSTREAM_CONTINUATION)
    emit(HOST_PORT, True, capsule_cmd_pdu(sqe(AQ_GET_FEATURES, cid=MIDSTREAM_CID,
                                              cdw10=MIDSTREAM_FID)))
    emit(HOST_PORT, False, capsule_resp_pdu(cid=MIDSTREAM_CID, dw0=0x003F003F))
    emit(HOST_PORT + 1, False, MIDSTREAM_CIPHERTEXT)
    emit(HOST_PORT + 1, False, MIDSTREAM_TLS_RECORD)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F229-F243 (build_wrong_direction) - Admin data that
# travels against its opcode's data direction
# ---------------------------------------------------------------------------
#
# Each Admin opcode moves data one way (NVMe Base 2.3 Figure 142), and so does
# each PDU type (NVMe/TCP 1.3 Figures 30, 32 and 33). Data against the opcode's
# direction is not its structure.
#
#   Frame 1   Identify (06h) CID 60h, CNS 01h, with the 4,096-byte Identify
#             Controller structure as in-capsule data
#   Frame 2   CapsuleResp CID 60h
#   Frame 3   Set Features (09h) CID 61h, FID 03h, NUM 0: one 64-byte entry
#   Frame 4   C2HData CID 61h, LAST_PDU, LBA Range entry 0 (SLBA 10000h)
#   Frame 5   CapsuleResp CID 61h
#   Frame 6   Identify CID 62h, CNS 01h
#   Frame 7   H2CData CID 62h, DATAO 0, LAST_PDU, Identify Controller (no R2T:
#             nothing asks for it)
#   Frame 8   CapsuleResp CID 62h
#   Frames 9-11   Identify CID 63h with its C2HData and CapsuleResp (control)
#   Frames 12-15  Set Features CID 64h, FID 03h, with R2T, H2CData of entry 0
#                 and CapsuleResp (control)
#
# Frames 1, 4 and 7 carry the wrong-direction note and raw data; frames 10
# and 14 decode as before.

WRONG_DIR_CIDS = (0x60, 0x61, 0x62, 0x63, 0x64)


def build_wrong_direction():
    conn = Conn(0x6E00, 1_701_220_000_000_000)
    emit = conn.emit
    data = IDCTRL.ljust(4096, b'\x00')


    def set_features(cid):
        emit(True, capsule_cmd_pdu(sqe_with_sgl(
            sqe(AQ_SET_FEATURES, cid=cid, cdw10=LBART_FID, cdw11=0),
            sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0),
                           64, bytes(3)))))

    in_capsule, c2h, h2c, read, write = WRONG_DIR_CIDS
    emit(True, capsule_cmd_pdu(sqe_with_sgl(
        sqe(AQ_IDENTIFY, cid=in_capsule, cdw10=IDENTIFY_CNS_CTRL),
        sgl_descriptor(0x0, SGL_SUB_IN_CAPSULE, struct.pack('<Q', 0),
                       len(data), bytes(3))), data=data, pdo=72))
    emit(False, capsule_resp_pdu(cid=in_capsule))
    set_features(c2h)
    emit(False, c2h_data_pdu(cid=c2h, payload=lbart_entry(0),
                             pdo=NVME_TCP_DATA_PDU_SIZE, last=True))
    emit(False, capsule_resp_pdu(cid=c2h))
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=h2c, cdw10=IDENTIFY_CNS_CTRL)))
    emit(True, h2c_data_pdu(cid=h2c, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE,
                            last=True))
    emit(False, capsule_resp_pdu(cid=h2c))

    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=read, cdw10=IDENTIFY_CNS_CTRL)))
    emit(False, c2h_data_pdu(cid=read, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE,
                             last=True))
    emit(False, capsule_resp_pdu(cid=read))
    set_features(write)
    emit(False, r2t_pdu(cid=write, ttag=1, r2to=0, r2tl=64))
    emit(True, h2c_data_pdu(cid=write, payload=lbart_entry(0),
                            pdo=NVME_TCP_DATA_PDU_SIZE, ttag=1, last=True))
    emit(False, capsule_resp_pdu(cid=write))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F244-F251 (build_prop_size) - a Property Get CQE takes
# its value width from the command's PRS
# ---------------------------------------------------------------------------
#
# PRS is 000b for a 4-byte and 001b for an 8-byte property (NVMe Base 2.3
# Figure 585); a 4-byte VALUE is bytes 03:00, and bytes 07:04 are reserved
# (Figure 586).
#
#   F1-F2  Property Get, OFST 68h (CRTO),   PRS 000b, VALUE 00280050h
#   F3-F4  Property Get, OFST 64h (NSSD),   PRS 000b, VALUE 0h, Dword 1
#          DEADBEEFh: a reserved dword that is not 0h, shown, not merged
#   F5-F6  Property Get, OFST 1304h,        PRS 000b, VALUE 89ABCDEFh
#   F7-F8  Property Get, OFST 1308h,        PRS 001b  -> 8-byte control

PROP_OFFSET_NSSD = 0x64
PROP_OFFSET_CRTO = 0x68
PROP_CRTO_VALUE = 0x00280050     # CRIMT 28h, CRWMT 50h (Figure 57)


def build_prop_size():
    conn = Conn(0x6F00, 1_701_230_000_000_000)
    emit = conn.emit


    def prop_get(cid, ofst, prs, dw0, dw1=0):
        emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_PROP_GET,
                                       cdw10=prs, cdw11=ofst)))
        emit(False, capsule_resp_pdu(cid=cid, dw0=dw0, dw1=dw1))

    prop_get(1, PROP_OFFSET_CRTO, 0, PROP_CRTO_VALUE)               # F1-F2
    prop_get(2, PROP_OFFSET_NSSD, 0, 0, 0xDEADBEEF)                 # F3-F4
    prop_get(3, 0x00001304, 0, 0x89ABCDEF)                          # F5-F6
    prop_get(4, 0x00001308, 1, PROP_VENDOR_VALUE & 0xFFFFFFFF,
             PROP_VENDOR_VALUE >> 32)                               # F7-F8
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F252-F264 (build_discovery_numrec) - Discovery reads
# past the end of the page, delivered in C2HData windows at DATAO 2048 and 3072
# ---------------------------------------------------------------------------
#
# NUMREC is the number of records in the page (NVMe Base 2.3 Figure 312), and
# a host may read past its end: the controller returns the page "with
# undefined results for dwords beyond the end of the log page" (Figure 201).
# A later window that starts on an entry boundary decodes no entries past the
# last record.
#
# Pages: discovery_log_page(2, 2) (3,072 bytes) read as 4,096 bytes, the
# last 1,024 zero; and discovery_log_page(3, 3), exactly 4,096 bytes.
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-4   CID 2, NUMREC 2: DATAO 0 page[0:2048] (header, DLE0);
#                DATAO 2048 page[2048:4096] (DLE1, then zero fill)
#   Frames 5-8   CID 3, NUMREC 2: DATAO 0 page[0:2048]; DATAO 2048
#                page[2048:3072] (DLE1); DATAO 3072 page[3072:4096] (zero
#                fill only: no entry)
#   Frames 9-11  CID 4, NUMREC 3: DATAO 0 page[0:2048]; DATAO 2048
#                page[2048:4096] (DLE1 and DLE2, both real)
#   Frames 12-13 CID 5, NUMREC 2: one C2HData with all 4,096 bytes

DISCOVERY_NUMREC_READ = 4096
DISCOVERY_NUMREC_READS = (
    # (cid, NUMREC, DATAO of each C2HData PDU)
    (2, 2, (0, 2048)),
    (3, 2, (0, 2048, 3072)),
    (4, 3, (0, 2048)),
    (5, 2, (0,)),
)


def build_discovery_numrec():
    conn = Conn(0x7000, 1_701_240_000_000_000)
    emit = conn.emit


    cdw10 = NVME_LID_DISCOVERY | (((DISCOVERY_NUMREC_READ // 4) - 1) << 16)
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, numrec, windows in DISCOVERY_NUMREC_READS:
        page = discovery_log_page(numrec=numrec, nentries=numrec)
        page += bytes(DISCOVERY_NUMREC_READ - len(page))
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10)))
        for datao, end in zip(windows, windows[1:] + (DISCOVERY_NUMREC_READ,)):
            emit(False, c2h_data_pdu(cid=cid, payload=page[datao:end], datao=datao,
                                     pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F265-F276 (build_discovery_tel_window) - Discovery
# windows that end inside an entry's TEL
# ---------------------------------------------------------------------------
#
# When a Discovery log page may hold Extended Discovery Log Page Entries, an
# entry's length is its TEL at bytes 1027:1024 (NVMe Base 2.3 Figures 311 and
# 312).  A window that ends before the TEL cannot say where the entry ends.
# The windows below end 2 bytes into a TEL, which a dword-aligned transfer
# never does; they stand for a malformed or cut-short response.
#
# Pages, all read with LSP 01h (EXTDLPE): discovery_extended_page() (two TEL
# 1040 entries, DLPF EXTEND, TDLPL 3104), and a mixed page with the same
# header flags whose Entry 0 is a 1,024-byte Discovery Log Page Entry and
# whose Entry 1 is a TEL 1040 entry (TDLPL 3088).
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-4   CID 2, LPO 0: DATAO 0 page[0:2050] (header, Entry 0, then 2
#                bytes of its TEL); DATAO 2050 page[2050:3104]
#   Frames 5-7   CID 3, LPO 0: DATAO 0 page[0:3090] (header, Entry 0, Entry 1
#                and 2 bytes of its TEL: NUMREC stops the walk first);
#                DATAO 3090 page[3090:3104]
#   Frames 8-10  CID 4, LPO 1024: DATAO 0 page[1024:2050] (Entry 0 and 2 bytes
#                of its TEL; no header, so only EXTDLPE says a TEL is there);
#                DATAO 1026 page[2050:3104]
#   Frames 11-12 CID 5, LPO 0: the mixed page in one window; Entry 0's
#                missing TEL is Entry 1's first 4 bytes, not a valid TEL

DISCOVERY_TEL_WINDOW_READS = (
    # (cid, LPO, page byte where each C2HData PDU's data starts)
    (2, 0, (0, 2050)),
    (3, 0, (0, 3090)),
    (4, 1024, (1024, 2050)),
)


def discovery_mixed_page():
    """discovery_extended_page() with Entry 0 replaced by the 1,024-byte
    Discovery Log Page Entry it extends (Figure 310): TDLPL 3088."""
    ext = discovery_extended_page()
    hdr = bytearray(ext[:DISCOVERY_HDR_LEN])
    struct.pack_into('<I', hdr, 20, 2 * DISCOVERY_HDR_LEN + DISCOVERY_EXT_TEL)
    entry0 = ext[DISCOVERY_HDR_LEN:DISCOVERY_HDR_LEN + DISCOVERY_RCRD_LEN]
    out = bytes(hdr) + entry0 + ext[DISCOVERY_HDR_LEN + DISCOVERY_EXT_TEL:]
    assert len(out) == 2 * DISCOVERY_HDR_LEN + DISCOVERY_EXT_TEL
    return out


def build_discovery_tel_window():
    conn = Conn(0x7100, 1_701_250_000_000_000)
    emit = conn.emit
    extended = discovery_extended_page()


    def read(cid, lpo, page, starts):
        data = len(page) - lpo
        cdw10 = NVME_LID_DISCOVERY | (1 << 8) | ((((data + 3) // 4) - 1) << 16)
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10,
                                       cdw12=lpo)))
        for start, end in zip(starts, starts[1:] + (len(page),)):
            emit(False, c2h_data_pdu(cid=cid, payload=page[start:end],
                                     datao=start - lpo, pdo=NVME_TCP_DATA_PDU_SIZE))

    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, lpo, starts in DISCOVERY_TEL_WINDOW_READS:
        read(cid, lpo, extended, starts)
    read(5, 0, discovery_mixed_page(), (0,))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F277-F287 (build_discovery_index_tsas) - an indexed
# Discovery entry split across C2HData PDUs
# ---------------------------------------------------------------------------
#
# With OT set, LPO 1 selects Entry 0 of the Discovery log page (NVMe Base 2.3
# section 5.2.12.3.3), so the transfer is that one 1,024-byte entry.  The
# entry's TRTYPE (byte 00) selects the layout of its TSAS (bytes 1023:768,
# Figure 310; NVMe/TCP 1.3 Figure 17, NVMe/RDMA 1.3 Figure 3).  Here TRTYPE
# is in the DATAO 0 PDU and TSAS in the DATAO 512 PDU of the same command.
#
#   Frame 1      Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-4   CID 2: TCP entry (TRTYPE 03h, SECTYPE 02h), DATAO 0 and 512
#   Frames 5-6   CID 3: the same entry in one C2HData (control)
#   Frames 7-9   CID 4: RDMA entry (TRTYPE 01h, RDMA_QPTYPE 1, RDMA_PRTYPE 4,
#                RDMA_CMS 1, RDMA_PKEY 8001h), DATAO 0 and 512
#   Frames 10-11 CID 5: the TCP entry's DATAO 512 PDU only; with no TRTYPE
#                seen, TSAS stays raw

DISCOVERY_INDEX_TSAS_READS = (
    # (cid, TRTYPE, DATAO of each C2HData PDU)
    (2, 0x03, (0, 512)),
    (3, 0x03, (0,)),
    (4, 0x01, (0, 512)),
    (5, 0x03, (512,)),
)


def discovery_index_entry(trtype):
    """Entry 0 of discovery_log_page() with TRTYPE `trtype` and a TSAS for
    that transport: SECTYPE 02h (TLS 1.3) for TCP, or RDMA_QPTYPE 1,
    RDMA_PRTYPE 4, RDMA_CMS 1 and RDMA_PKEY 8001h for RDMA."""
    r = bytearray(discovery_log_page(1, 1)[DISCOVERY_HDR_LEN:])
    r[0] = trtype
    if trtype == 0x03:
        r[768] = 0x02
    else:
        r[768:771] = b'\x01\x04\x01'
        struct.pack_into('<H', r, 776, 0x8001)
    return bytes(r)


def build_discovery_index_tsas():
    conn = Conn(0x7200, 1_701_260_000_000_000)
    emit = conn.emit


    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, trtype, starts in DISCOVERY_INDEX_TSAS_READS:
        entry = discovery_index_entry(trtype)
        cdw10 = NVME_LID_DISCOVERY | (((len(entry) // 4) - 1) << 16)
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10,
                                       cdw12=1, cdw14=1 << 23)))     # OT, index 1
        for start, end in zip(starts, starts[1:] + (len(entry),)):
            emit(False, c2h_data_pdu(cid=cid, payload=entry[start:end],
                                     datao=start, pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F288-F298 (build_ana_inferred) - ANA log reads that
# start past the header, so no window holds the descriptor count
# ---------------------------------------------------------------------------
#
# With LPO 16 (dword aligned, NVMe Base 2.3 Figure 203) the transfer starts at
# ANA Group Descriptor 0, so NAGD (Figure 227, bytes 09:08) is in no window:
# each window walks the descriptors it holds and notes that their count is
# inferred, and the next window keeps the note.  A window that starts inside
# a descriptor can hold one piece more than its length / 32, so the inferred
# bound allows for the carried-over descriptor.
#
# Page A is build_ana_redecode's: Descriptor 0 is bytes 16-59, Descriptor 1
# bytes 60-95.
# Page B: header CHGC 5, NAGD 4; Descriptor 0 = AGID 1, NNV 0 (16-47);
# Descriptor 1 = AGID 2, NNV 1, NSID 9 (48-83); Descriptor 2 = AGID 3, NNV 0
# (84-115); Descriptor 3 = AGID 4, NNV 1, NSID 0Bh (116-151).
# Each read is LPO 16 to the page end, so a PDU's DATAO is its page byte - 16.
#
#   Frame 1     Identify (06h) CID 1          -> pins the queue as admin
#   Frames 2-4  CID 2, page A: DATAO 0 page[16:68] (all of Descriptor 0,
#               then Descriptor 1's AGID and NNV); DATAO 52 page[68:96]
#   Frames 5-7  CID 3, page A, the control: DATAO 0 page[16:56] (ends inside
#               Descriptor 0's NSID list, so none completes); DATAO 40
#               page[56:96]
#   Frames 8-11 CID 4, page B: DATAO 0 page[16:80]; DATAO 64 page[80:140]
#               (60 bytes: the end of Descriptor 1, all of Descriptor 2, the
#               start of Descriptor 3, three pieces); DATAO 124 page[140:152]

ANA_INFERRED_LPO = 16
ANA_INFERRED_READS = (
    # (cid, page, page bytes at which each C2HData PDU starts, then the end)
    (2, 'A', (16, 68, 96)),
    (3, 'A', (16, 56, 96)),
    (4, 'B', (16, 80, 140, 152)),
)


def build_ana_inferred():
    conn = Conn(0x7300, 1_701_270_000_000_000)
    emit = conn.emit
    pages = {
        'A': (struct.pack('<QH6x', 5, 2)
              + struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
              + struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)),
        'B': (struct.pack('<QH6x', 5, 4)
              + struct.pack('<IIQB15x', 1, 0, 7, 1)
              + struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9)
              + struct.pack('<IIQB15x', 3, 0, 9, 1)
              + struct.pack('<IIQB15x', 4, 1, 10, 3) + struct.pack('<I', 11)),
    }


    lpo = ANA_INFERRED_LPO
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, name, bounds in ANA_INFERRED_READS:
        page = pages[name]
        cdw10 = NVME_LID_ANA | ((((len(page) - lpo) // 4) - 1) << 16)
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid, cdw10=cdw10,
                                       cdw12=lpo)))
        for start, end in itertools.pairwise(bounds):
            emit(False, c2h_data_pdu(cid=cid, payload=page[start:end],
                                     datao=start - lpo, pdo=NVME_TCP_DATA_PDU_SIZE))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F299-F301 (build_shared_cid_frame) - one frame holds a
# completion and a new command with the same CID
# ---------------------------------------------------------------------------
#
# A CID may be reused once its command completes (NVMe Base 2.3 Figures 91 and
# 98). One segment with both directions is not conformant (NVMe/TCP 1.3 Figure
# 10), but the dissector reads PDUs by type, and both commands must keep their
# own links.
#
#   Frame 1   Get Features (0Ah) CID 70h, FID 07h Number of Queues
#   Frame 2   one host-to-controller segment: CapsuleResp CID 70h (frame 1's
#             completion), then Set Features (09h) CID 70h, FID 07h
#   Frame 3   CapsuleResp CID 70h (frame 2's command's completion)
#
# On every pass frame 2's CQE links to frame 1 and its command to frame 3.

SHARED_CID = 0x70
SHARED_CID_FID = 0x07                       # Number of Queues: no data


def build_shared_cid_frame():
    conn = Conn(0x7400, 1_701_280_000_000_000)
    emit = conn.emit


    cid, fid = SHARED_CID, SHARED_CID_FID
    emit(True, capsule_cmd_pdu(sqe(AQ_GET_FEATURES, cid=cid, cdw10=fid)))
    emit(True, capsule_resp_pdu(cid=cid, dw0=0x003F003F)
         + capsule_cmd_pdu(sqe(AQ_SET_FEATURES, cid=cid, cdw10=fid, cdw11=0x001F001F)))
    emit(False, capsule_resp_pdu(cid=cid, dw0=0x001F001F))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F302-F309 (build_ic_pin) - only an ICReq or ICResp
# pins a connection
# ---------------------------------------------------------------------------
#
# Only the ICReq/ICResp exchange (NVMe/TCP 1.3 section 3.1) says that the
# capture has every PDU boundary from there on. After any other PDU start, the
# other direction may still be in the middle of a PDU.
#
#   Frame 1   host port 55260, mid-connection: Get Features (0Ah) CID 80h,
#             FID 07h Number of Queues
#   Frame 2   64 bytes from the middle of a controller PDU, reading
#             5a 11 22 33 04 05 06 07 (a reserved type; PLEN 07060504h)
#   Frame 3   CapsuleResp CID 80h
#   Frame 4   host port 55261: ICReq
#   Frame 5   ICResp
#   Frame 6   H2CTermReq with HLEN = PLEN = 20 (< the 24-byte header)
#   Frame 7   host port 55262: ICResp (the ICReq was not captured)
#   Frame 8   H2CTermReq with HLEN = PLEN = 20
#
# Frame 2 is not NVMe/TCP and frame 3 completes frame 1.  No PDU start has
# HLEN 20, so frames 6 and 8 reach the PLEN guard only because frames 4 and 7
# pinned their connections.

IC_PIN_CID = 0x80
IC_PIN_FID = 0x07                           # Number of Queues: no data
IC_PIN_CONTINUATION = (bytes.fromhex('5a11223304050607')
                       + bytes(((i * 41 + 7) & 0xFF) for i in range(56)))


def build_ic_pin():
    conn = Conn(0x7500, 1_701_290_000_000_000)
    # HOST_PORT starts mid-connection; HOST_PORT + 2's ICReq was not captured.
    conn.seq = {(HOST_PORT, True): 0x00051001, (HOST_PORT, False): 0x00C30001,
                (HOST_PORT + 2, True): 1 + NVME_TCP_IC_PDU_SIZE}

    def emit(port, to_ctrl, payload):
        conn.emit(to_ctrl, payload, port)

    emit(HOST_PORT, True, capsule_cmd_pdu(sqe(AQ_GET_FEATURES, cid=IC_PIN_CID,
                                              cdw10=IC_PIN_FID)))
    emit(HOST_PORT, False, IC_PIN_CONTINUATION)
    emit(HOST_PORT, False, capsule_resp_pdu(cid=IC_PIN_CID, dw0=0x003F003F))
    emit(HOST_PORT + 1, True, icreq_pdu())
    emit(HOST_PORT + 1, False, icresp_pdu())
    emit(HOST_PORT + 1, True, h2ctermreq_pdu(SHORT_TERMREQ_PLEN))
    emit(HOST_PORT + 2, False, icresp_pdu())
    emit(HOST_PORT + 2, True, h2ctermreq_pdu(SHORT_TERMREQ_PLEN))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F310-F324 (build_subnqn_ver_order) - Identify
# Controller data whose VER and SUBNQN come in separate C2HData PDUs
# ---------------------------------------------------------------------------
#
# SUBNQN (bytes 1023:768) is decoded whatever VER (83:80) the Identify data
# reports, so the order of the DATAO 0 and DATAO 768 PDUs does not matter
# (NVMe/TCP 1.3 section 3.3.2.1).
#
#   Frames 1-2    ICReq, ICResp
#   Frames 3-6    Identify CNS 01h CID 90h: DATAO 768 (SUBNQN), then DATAO 0
#                 (VER 1.2.0), CapsuleResp
#   Frames 7-10   CID 91h: DATAO 0 (VER 1.2.0), DATAO 768, CapsuleResp
#   Frames 11-15  CID 92h: DATAO 0 (VER 1.2.0), DATAO 768, DATAO 0 (VER
#                 2.3.0), CapsuleResp
#
# On every pass frames 4, 9 and 13 are SUBNQN.

SUBNQN_VER_CIDS = (0x90, 0x91, 0x92)
SUBNQN_VER_OLD = 0x00010200                 # 1.2.0
SUBNQN_VER_NQN = b'nqn.2026-10.com.example:subnqn-order'


def build_subnqn_ver_order():
    conn = Conn(0x7700, 1_701_310_000_000_000)
    emit = conn.emit

    def head(ver):
        data = bytearray(768)
        struct.pack_into('<I', data, 80, ver)           # VER
        return bytes(data)

    nqn = SUBNQN_VER_NQN.ljust(256, b'\0')
    reversed_, in_order, repeated = SUBNQN_VER_CIDS
    emit(True, icreq_pdu())
    emit(False, icresp_pdu())
    for cid, blocks in (
            (reversed_, ((768, nqn), (0, head(SUBNQN_VER_OLD)))),
            (in_order, ((0, head(SUBNQN_VER_OLD)), (768, nqn))),
            (repeated, ((0, head(SUBNQN_VER_OLD)), (768, nqn),
                        (0, head(IDCTRL_VER))))):
        emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid,
                                       cdw10=IDENTIFY_CNS_CTRL)))
        for datao, payload in blocks:
            emit(False, c2h_data_pdu(cid=cid, payload=payload, datao=datao,
                                     pdo=NVME_TCP_DATA_PDU_SIZE))
        emit(False, capsule_resp_pdu(cid=cid))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F325-F338 (build_rab_mdts) - RAB and MDTS exponents of
# 64 and up
# ---------------------------------------------------------------------------
#
# RAB (byte 72) and MDTS (byte 77) are exponents n of 2^n with no upper bound
# (NVMe Base 2.3 Figure 328); MDTS 0h means no limit.
#
#   Frames 1-2    ICReq, ICResp
#   Frames 3-5    Identify CNS 01h CID A0h, RAB 00h, MDTS 00h: C2HData, CapsuleResp
#   Frames 6-8    CID A1h, RAB 3Fh, MDTS 3Fh (the largest exact 2^n)
#   Frames 9-11   CID A2h, RAB 40h, MDTS 80h
#   Frames 12-14  CID A3h, RAB FFh, MDTS FFh

RAB_MDTS_CASES = (
    # (CID, RAB, MDTS)
    (0xA0, 0x00, 0x00),
    (0xA1, 0x3F, 0x3F),
    (0xA2, 0x40, 0x80),
    (0xA3, 0xFF, 0xFF),
)


def build_rab_mdts():
    conn = Conn(0x7800, 1_701_320_000_000_000)
    emit = conn.emit


    emit(True, icreq_pdu())
    emit(False, icresp_pdu())
    for cid, rab, mdts in RAB_MDTS_CASES:
        data = bytearray(4096)
        data[72] = rab
        data[77] = mdts
        struct.pack_into('<I', data, 80, IDCTRL_VER)        # VER
        emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid,
                                       cdw10=IDENTIFY_CNS_CTRL)))
        emit(False, c2h_data_pdu(cid=cid, payload=bytes(data),
                                 pdo=NVME_TCP_DATA_PDU_SIZE))
        emit(False, capsule_resp_pdu(cid=cid))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F339-F344 (build_cap_labels) - the CAP fields with
# custom labels
# ---------------------------------------------------------------------------
#
# A Property Get of CAP (OFST 0h, PRS 001b: 8 bytes, NVMe Base 2.3 Figures 33
# and 585) answered with two CAP values (Figure 36).  MQES, TO, DSTRD, CSS,
# MPSMIN and MPSMAX are 64-bit fields with custom labels; the labels must
# show the field's own bits for every value the field can hold.
#
#   Frames 1-2  ICReq, ICResp
#   Frames 3-4  Property Get CAP CID 1: MQES 3FFh, CQR, TO 1Eh, DSTRD 0h,
#               CSS 41h (IOCSS, NCSS), MPSMIN 0h, MPSMAX 4h
#   Frames 5-6  Property Get CAP CID 2: every bit set, so each field holds its
#               largest value

CAP_TYPICAL = (0x03FF                 # MQES 15:00, 0's based
               | 1 << 16              # CQR, 1 for a message-based controller
               | 0x1E << 24           # TO 31:24, 500 ms units
               | 0x41 << 37           # CSS 44:37: IOCSS, NCSS
               | 4 << 52)             # MPSMAX 55:52; DSTRD, MPSMIN 0h
CAP_ALL_ONES = 0xFFFFFFFFFFFFFFFF


def build_cap_labels():
    conn = Conn(0x7900, 1_701_330_000_000_000)
    emit = conn.emit


    emit(True, icreq_pdu())
    emit(False, icresp_pdu())
    for cid, cap in ((1, CAP_TYPICAL), (2, CAP_ALL_ONES)):
        emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_PROP_GET,
                                       cdw10=1, cdw11=0)))       # PRS 001b, CAP
        emit(False, capsule_resp_pdu(cid=cid, dw0=cap & 0xFFFFFFFF, dw1=cap >> 32))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-data-ends.pcapng F63-F67 (build_split_header) - a PDU header split
# where a reassembled PDU ends
# ---------------------------------------------------------------------------
#
# No ICReq, so the connection is never pinned and each segment that is not
# inside a reassembly goes back to the heuristic.  When the multi-segment
# C2HData completes, TCP hands the rest of its last segment, the first 4
# bytes of the CapsuleResp header, to the heuristic on its own.  That is too
# short for test_nvme() to check.
#
#   Frame 1   mid-connection: Identify (06h) CNS 01h CID 81h
#   Frame 2   C2HData CID 81h, 4,096 bytes, LAST_PDU: first 1,448 bytes
#   Frame 3   the next 1,448 bytes
#   Frame 4   the last 1,224 bytes of the C2HData, then 4 bytes of the
#             CapsuleResp header
#   Frame 5   the last 20 bytes of the CapsuleResp CID 81h
#
# Frame 5 completes frame 1.  A capture of its own, like plen-zero: TCP
# itself gives frames 2-3 a different Protocol and Info column on a second
# pass ([TCP PDU reassembled in 4]), so the capture-wide pass-parity test
# cannot hold for it.

SPLIT_HDR_CID = 0x81
SPLIT_HDR_CUT = 4                           # CapsuleResp bytes in frame 4
SPLIT_HDR_MSS = 1448


def build_split_header():
    conn = Conn(0x7600, 1_701_300_000_000_000)
    conn.seq = {(HOST_PORT, True): 0x00052001, (HOST_PORT, False): 0x00C40001}
    emit = conn.emit

    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=SPLIT_HDR_CID, cdw10=1)))
    data = c2h_data_pdu(SPLIT_HDR_CID, bytes(((i * 7 + 3) & 0xFF) for i in range(4096)),
                        last=True)
    stream = data + capsule_resp_pdu(cid=SPLIT_HDR_CID, sqhd=1)
    cuts = (SPLIT_HDR_MSS, 2 * SPLIT_HDR_MSS, len(data) + SPLIT_HDR_CUT, len(stream))
    start = 0
    for end in cuts:
        emit(False, stream[start:end])
        start = end
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-fdp-events.pcapng (build_fdp_events) - Get Features FDP Events data
# that arrives before the completion carrying its count
# ---------------------------------------------------------------------------
#
# Only Dword 0 of a successful completion carries the descriptor count, NOET
# (NVMe Base 2.3 Figures 436, 440 and 441), and it arrives after the data.
# CDW11 NOET is ignored (Figure 437), so every command sets it to 7. The buffer
# holds three descriptors (01h enabled, 02h disabled, 03h enabled) and two
# trailing bytes (7Fh, 01h).
#
#   Frames 1-2    ICReq, ICResp
#   Frames 3-5    CID B0h: C2HData DATAO 0, 8 bytes, LAST; CapsuleResp, DW0 3
#   Frames 6-9    CID B1h: C2HData DATAO 0 (bytes 0-3), C2HData DATAO 4
#                 (bytes 4-7, LAST); CapsuleResp, DW0 3
#   Frames 10-12  CID B2h: C2HData, 8 bytes, LAST; CapsuleResp status 29h
#                 (FDP Disabled, Figure 102; the status word is SC << 1),
#                 DW0 3
#   Frames 13-14  CID B3h: C2HData, 8 bytes, LAST and SUCCESS, no CapsuleResp
#                 (NVMe/TCP 1.3 section 3.3.2.1: the synthesized completion's
#                 Command Specific field is 0h)
#
# A capture of its own: the descriptors of CID B0h and B1h decode only once
# the completion has been seen, so the capture-wide pass-parity test cannot
# hold for it.

FDP_EVENTS_FID = 0x1E
FDP_EVENTS_DESC = bytes.fromhex('0101020003017f01')
FDP_EVENTS_NOET = 3
FDP_DISABLED = 0x29 << 1


def build_fdp_events():
    conn = Conn(0x7A00, 1_701_340_000_000_000)
    emit = conn.emit


    def get_features(cid):
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_FEATURES, cid=cid, nsid=1,
                                       cdw10=FDP_EVENTS_FID, cdw11=0x00070000)))

    def data(cid, payload, datao=0, **flags):
        emit(False, c2h_data_pdu(cid, payload, datao=datao,
                                 pdo=NVME_TCP_DATA_PDU_SIZE, **flags))

    emit(True, icreq_pdu())
    emit(False, icresp_pdu())

    get_features(0xB0)
    data(0xB0, FDP_EVENTS_DESC, last=True)
    emit(False, capsule_resp_pdu(cid=0xB0, dw0=FDP_EVENTS_NOET))

    get_features(0xB1)
    data(0xB1, FDP_EVENTS_DESC[:4])
    data(0xB1, FDP_EVENTS_DESC[4:], datao=4, last=True)
    emit(False, capsule_resp_pdu(cid=0xB1, dw0=FDP_EVENTS_NOET))

    get_features(0xB2)
    data(0xB2, FDP_EVENTS_DESC, last=True)
    emit(False, capsule_resp_pdu(cid=0xB2, dw0=FDP_EVENTS_NOET, status=FDP_DISABLED))

    get_features(0xB3)
    data(0xB3, FDP_EVENTS_DESC, last=True, success=True)
    return bytes(conn.out)


def with_host_ports(data, ports):
    """`data` (a pcapng section) with each TCP port P in `ports` rewritten to
    ports[P].  A merged capture appends each source capture as a section of
    its own, but TCP conversations, and so NVMe/TCP queue state, are keyed by
    address and port, not by section; a host port per section keeps them
    apart.  TCP checksums are left 0 here, so nothing else changes."""
    out, pos = bytearray(data), 0
    while pos < len(out):
        block_type, block_len = struct.unpack_from('<II', out, pos)
        if block_type == 6:                       # Enhanced Packet Block
            caplen = struct.unpack_from('<I', out, pos + 20)[0]
            packet = pos + 28
            if caplen >= 34 and out[packet + 12:packet + 14] == b'\x08\x00' \
                    and out[packet + 23] == 6:     # IPv4, TCP
                tcp_at = packet + 14 + (out[packet + 14] & 0x0F) * 4
                for field in (tcp_at, tcp_at + 2):
                    if field + 2 <= packet + caplen:
                        port = struct.unpack_from('>H', out, field)[0]
                        struct.pack_into('>H', out, field, ports.get(port, port))
        pos += block_len
    return bytes(out)


def build_admin_capture():
    """nvme-tcp-admin.pcapng: build()'s F1-F8, then the other Admin-queue
    captures as sections of their own (frame maps in their builders):

      F9-F10   build_css                   host port 55010
      F11-F13  build_discovery             host port 55020
      F14-F17  build_logpage_datal         host port 55030
      F18-F25  build_aer_immediate         host port 55040
      F26-F76  build_shared_decode_native      host port 55050
      F77-F82  build_ana_redecode          host port 55060
      F83-F96  build_prop_offset           host port 55070
      F97-F100 build_capsule_size          host port 55080
      F101-F116 build_ana_split            host port 55090
      F117-F121 build_ana_unplaced         host port 55100
      F122-F139 build_ana_gap              host port 55110
      F140-F150 build_discovery_extdlpe    host port 55120
      F151-F183 build_ana_revisit          host port 55130
      F184-F194 build_h2c_lbart            host port 55140
      F195-F206 build_stale_cid            host port 55150
      F207-F215 build_c2h_success          host port 55160
      F216-F223 build_missing_cqe          host port 55170
      F224-F228 build_midstream_start      host ports 55180/55181
      F229-F243 build_wrong_direction      host port 55190
      F244-F251 build_prop_size            host port 55200
      F252-F264 build_discovery_numrec     host port 55210
      F265-F276 build_discovery_tel_window host port 55220
      F277-F287 build_discovery_index_tsas host port 55230
      F288-F298 build_ana_inferred         host port 55240
      F299-F301 build_shared_cid_frame     host port 55250
      F302-F309 build_ic_pin               host ports 55260-55262
      F310-F324 build_subnqn_ver_order     host port 55270
      F325-F338 build_rab_mdts             host port 55280
      F339-F344 build_cap_labels           host port 55290
      F345-F350 build_ana_one_segment      host port 55300
      F351-F357 build_connect_nqn          host port 55310
      F358-F359 build_connect_pdo          host port 55320
      F360-F365 build_termreq_fes          host port 55330
      F366-F376 build_dnps_window_end      host port 55340
      F377-F383 build_scc_window           host port 55350
      F384-F399 build_admin_labels         host port 55360
      F400-F411 build_features_labels      host port 55370
      F412-F437 build_fabric_cqe_status    host ports 55380/55381
      F438-F467 build_fabric_cqe_dw0       host ports 55390/55391
      F468-F481 build_fabrics_sqe_fields   host ports 55410/55411
      F482-F507 build_prop_fields          host port 55420
      F508-F521 build_fabrics_h2c_data     host port 55430
      F522-F530 build_value_names          host port 55440
      F531-F548 build_aer_dw1              host port 55450
      F549-F567 build_admin_cqe_dw0        host port 55460
      F568-F589 build_status_names         host ports 55470-55472
      F590-F658 build_cut_commands         host ports 55480/55481
      F659-F676 build_pdu_fields           host ports 55490/55491
      F677-F763 build_list_ends            host port 55500
      F764-F803 build_special_values       host ports 55700/55701
      F804-F828 build_admin_dword_bits     host port 55590
      F829-F865 build_identify_values      host port 55800
      F866-F915 build_spec_names           host port 55900
      F916-F928 build_connect_small_windows host port 55910
    """
    return b''.join((
        build(),
        with_host_ports(build_css(), {HOST_PORT: 55010}),
        with_host_ports(build_discovery(), {HOST_PORT: 55020}),
        with_host_ports(build_logpage_datal(), {HOST_PORT: 55030}),
        with_host_ports(build_aer_immediate(), {HOST_PORT: 55040}),
        with_host_ports(build_shared_decode_native(), {HOST_PORT: 55050}),
        with_host_ports(build_ana_redecode(), {HOST_PORT: 55060}),
        with_host_ports(build_prop_offset(), {HOST_PORT: 55070}),
        with_host_ports(build_capsule_size(), {HOST_PORT: 55080}),
        with_host_ports(build_ana_split(), {HOST_PORT: 55090}),
        with_host_ports(build_ana_unplaced(), {HOST_PORT: 55100}),
        with_host_ports(build_ana_gap(), {HOST_PORT: 55110}),
        with_host_ports(build_discovery_extdlpe(), {HOST_PORT: 55120}),
        with_host_ports(build_ana_revisit(), {HOST_PORT: 55130}),
        with_host_ports(build_h2c_lbart(), {HOST_PORT: 55140}),
        with_host_ports(build_stale_cid(), {HOST_PORT: 55150}),
        with_host_ports(build_c2h_success(), {HOST_PORT: 55160}),
        with_host_ports(build_missing_cqe(), {HOST_PORT: 55170}),
        with_host_ports(build_midstream_start(),
                        {HOST_PORT: 55180, HOST_PORT + 1: 55181}),
        with_host_ports(build_wrong_direction(), {HOST_PORT: 55190}),
        with_host_ports(build_prop_size(), {HOST_PORT: 55200}),
        with_host_ports(build_discovery_numrec(), {HOST_PORT: 55210}),
        with_host_ports(build_discovery_tel_window(), {HOST_PORT: 55220}),
        with_host_ports(build_discovery_index_tsas(), {HOST_PORT: 55230}),
        with_host_ports(build_ana_inferred(), {HOST_PORT: 55240}),
        with_host_ports(build_shared_cid_frame(), {HOST_PORT: 55250}),
        with_host_ports(build_ic_pin(), {HOST_PORT: 55260, HOST_PORT + 1: 55261,
                                         HOST_PORT + 2: 55262}),
        with_host_ports(build_subnqn_ver_order(), {HOST_PORT: 55270}),
        with_host_ports(build_rab_mdts(), {HOST_PORT: 55280}),
        with_host_ports(build_cap_labels(), {HOST_PORT: 55290}),
        with_host_ports(build_ana_one_segment(), {HOST_PORT: 55300}),
        with_host_ports(build_connect_nqn(), {HOST_PORT: 55310}),
        with_host_ports(build_connect_pdo(), {HOST_PORT: 55320}),
        with_host_ports(build_termreq_fes(), {HOST_PORT: 55330}),
        with_host_ports(build_dnps_window_end(), {HOST_PORT: 55340}),
        with_host_ports(build_scc_window(), {HOST_PORT: 55350}),
        with_host_ports(build_admin_labels(), {HOST_PORT: 55360}),
        with_host_ports(build_features_labels(), {HOST_PORT: 55370}),
        with_host_ports(build_fabric_cqe_status(),
                        {HOST_PORT: 55380, FABRIC_CQE_IOQ_PORT: 55381}),
        with_host_ports(build_fabric_cqe_dw0(),
                        {HOST_PORT: 55390, FABRIC_CQE_IOQ_PORT: 55391}),
        with_host_ports(build_fabrics_sqe_fields(),
                        {HOST_PORT: 55410, FABRICS_SQE_IOQ_PORT: 55411}),
        with_host_ports(build_prop_fields(), {HOST_PORT: 55420}),
        with_host_ports(build_fabrics_h2c_data(), {HOST_PORT: 55430}),
        with_host_ports(build_value_names(), {HOST_PORT: 55440}),
        with_host_ports(build_aer_dw1(), {HOST_PORT: 55450}),
        with_host_ports(build_admin_cqe_dw0(), {HOST_PORT: 55460}),
        with_host_ports(build_status_names(),
                        {HOST_PORT: 55470, STATUS_NAMES_IOQ_PORT: 55471,
                         STATUS_NAMES_UNKNOWN_PORT: 55472}),
        with_host_ports(build_cut_commands(),
                        {HOST_PORT: 55480, CUT_COMMANDS_PORT_B: 55481}),
        with_host_ports(build_pdu_fields(),
                        {HOST_PORT: 55490, PDU_FIELDS_PORT_B: 55491}),
        with_host_ports(build_list_ends(), {HOST_PORT: 55500}),
        with_host_ports(build_special_values(),
                        {HOST_PORT: 55700, SPECIAL_VALUES_IOQ_PORT: 55701}),
        with_host_ports(build_admin_dword_bits(), {HOST_PORT: 55590}),
        with_host_ports(build_identify_values(), {HOST_PORT: 55800}),
        with_host_ports(build_spec_names(), {HOST_PORT: 55900}),
        with_host_ports(build_connect_small_windows(), {HOST_PORT: 55910}),
    ))


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F345-F350 (build_ana_one_segment) - two ANA reads whose
# second windows share one TCP segment and one DATAO
# ---------------------------------------------------------------------------
#
# Each read walks its own page (NVMe Base 2.3 Figures 227/228), so the walk
# state a window starts with belongs to the command, not to the frame or to
# the window's offset.  Page A is build_ana_redecode's (NAGD 2, 96 bytes).
# Page B has NAGD 1: Descriptor 0 = AGID 5, NNV 1, NSID 7 (bytes 16-51), then
# 32 bytes that look like a descriptor with AGID 77h but are past NAGD.
#
#   Frame 1  Identify (06h) CID 1          -> pins the queue as admin
#   Frame 2  Get Log Page CID 2, ANA, NUMD 96 (page A)
#   Frame 3  Get Log Page CID 3, ANA, NUMD 84 (page B)
#   Frame 4  C2HData CID 2 [0:16]
#   Frame 5  C2HData CID 3 [0:16]
#   Frame 6  one segment: C2HData CID 2 [16:96], then C2HData CID 3 [16:84],
#            both at DATAO 16

def build_ana_one_segment():
    conn = Conn(0x7B00, 1_701_350_000_000_000)
    emit = conn.emit
    page_a = (struct.pack('<QH6x', 5, 2)
              + struct.pack('<IIQB15x', 1, 3, 7, 1) + struct.pack('<III', 1, 2, 3)
              + struct.pack('<IIQB15x', 2, 1, 8, 2) + struct.pack('<I', 9))
    page_b = (struct.pack('<QH6x', 6, 1)
              + struct.pack('<IIQB15x', 5, 1, 9, 1) + struct.pack('<I', 7)
              + struct.pack('<IIQB15x', 0x77, 0, 10, 1))

    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, page in ((2, page_a), (3, page_b)):
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LOG_PAGE, cid=cid,
                                       cdw10=NVME_LID_ANA | (((len(page) // 4) - 1) << 16))))
    for cid, page in ((2, page_a), (3, page_b)):
        emit(False, c2h_data_pdu(cid=cid, payload=page[:16], datao=0,
                                 pdo=NVME_TCP_DATA_PDU_SIZE))
    emit(False, b''.join(c2h_data_pdu(cid=cid, payload=page[16:], datao=16,
                                      pdo=NVME_TCP_DATA_PDU_SIZE)
                         for cid, page in ((2, page_a), (3, page_b))))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F351-F357 (build_connect_nqn) - NQN fields with and
# without a terminating NUL
# ---------------------------------------------------------------------------
#
# An NQN is null-terminated, at most 223 bytes in a 256-byte field (NVMe Base
# 2.4 section 4.7); the bytes after the NUL need not be 00h. A field without a
# NUL still shows all 256 bytes.
#
#   Frames 1-2  ICReq, ICResp
#   Frame 3     Connect CID 1, QID 0, 1024 bytes of in-capsule data: SUBNQN
#               NUL-padded with a two-byte UTF-8 character, HOSTNQN 256
#               non-NUL bytes
#   Frame 4     CapsuleResp CID 1
#   Frame 5     Identify CNS 01h CID 2
#   Frame 6     C2HData CID 2, DATAO 768: SUBNQN 256 non-NUL bytes
#   Frame 7     CapsuleResp CID 2

CONNECT_NQN_SUB = 'nqn.2026-11.com.example:caf\u00e9-subsystem'.encode('utf-8')
CONNECT_NQN_FULL = (b'nqn.2026-11.com.example:' + b'h' * 256)[:256]


def build_connect_nqn():
    conn = Conn(0x7C00, 1_701_360_000_000_000)
    emit = conn.emit
    data = bytearray(1024)
    data[256:256 + len(CONNECT_NQN_SUB)] = CONNECT_NQN_SUB
    data[512:768] = CONNECT_NQN_FULL
    emit(True, icreq_pdu())
    emit(False, icresp_pdu())
    emit(True, capsule_cmd_pdu(sqe_with_sgl(
        connect_sqe(cid=1, qid=0),
        sgl_descriptor(0x0, SGL_SUB_IN_CAPSULE, struct.pack('<Q', 0),
                       len(data), bytes(3))), data=bytes(data), pdo=72))
    emit(False, capsule_resp_pdu(cid=1))
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=2, cdw10=IDENTIFY_CNS_CTRL)))
    emit(False, c2h_data_pdu(cid=2, payload=CONNECT_NQN_FULL, datao=768,
                             pdo=NVME_TCP_DATA_PDU_SIZE))
    emit(False, capsule_resp_pdu(cid=2))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F358-F359 (build_connect_pdo) - the Connect data item
# of a capsule with a header digest, padding and a data digest
# ---------------------------------------------------------------------------
#
# PDO is 128, so the data follows the 4-byte header digest and 52 bytes of
# padding (NVMe/TCP 1.3 Figure 30), and a data digest ends the PDU. There is no
# ICReq or ICResp, which would negotiate the digests off.
#
#   Frame 1     Connect CID 1, QID 0, HDGST, DDGST, PDO 128, 1024 bytes of data
#   Frame 2     CapsuleResp CID 1

CONNECT_PDO_PDO = 128


def build_connect_pdo():
    conn = Conn(0x7D00, 1_701_370_000_000_000)
    emit = conn.emit
    data = bytes(((i * 3 + 5) & 0xFF) for i in range(1024))
    emit(True, capsule_cmd_pdu(sqe_with_sgl(
        connect_sqe(cid=1, qid=0),
        sgl_descriptor(0x0, SGL_SUB_IN_CAPSULE, struct.pack('<Q', 0),
                       len(data), bytes(3))), data=data, pdo=CONNECT_PDO_PDO,
        hdgst=True, ddgst=True))
    emit(False, capsule_resp_pdu(cid=1))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F360-F365 (build_termreq_fes) - the Fatal Error Status
# of the two Termination Requests
# ---------------------------------------------------------------------------
#
# The two PDUs name FES 05h differently: an H2CTermReq (Figure 28) reports "R2T
# Limit Exceeded", a C2HTermReq (Figure 29) "Data Transfer Limit Exceeded".  06h
# is Unsupported Parameter in both.  Each PDU is the 24-byte TermReq header plus
# the offending PDU's header, with a total PLEN of at most 152 bytes.
#
#   Frames 1-2  ICReq, ICResp
#   Frame 3     H2CTermReq, FES 05h
#   Frame 4     C2HTermReq, FES 05h
#   Frame 5     H2CTermReq, FES 06h, FEI 12
#   Frame 6     C2HTermReq, FES 06h, FEI 12

NVME_TCP_C2H_TERM = 0x03
NVME_TCP_TERMREQ_PDU_SIZE = 24
NVME_TCP_FES_R2T_LIMIT = 0x05            # H2CTermReq; C2HTermReq: data transfer limit
NVME_TCP_FES_UNSUPPORTED_PARAM = 0x06


def termreq_pdu(pdu_type, fes, fei=0):
    """H2CTermReq or C2HTermReq: HLEN 24, then FES, FEI and the 24-byte header
    of the PDU in error."""
    trailer = bytes(range(0xA0, 0xA0 + 24))
    plen = NVME_TCP_TERMREQ_PDU_SIZE + len(trailer)
    ch = struct.pack('<BBBBI', pdu_type, 0x00, NVME_TCP_TERMREQ_PDU_SIZE, 0x00, plen)
    return ch + struct.pack('<HI', fes, fei) + bytes(10) + trailer


def build_termreq_fes():
    conn = Conn(0x7E00, 1_701_380_000_000_000)
    emit = conn.emit
    emit(True, icreq_pdu())
    emit(False, icresp_pdu())
    emit(True, termreq_pdu(NVME_TCP_H2C_TERM, NVME_TCP_FES_R2T_LIMIT))
    emit(False, termreq_pdu(NVME_TCP_C2H_TERM, NVME_TCP_FES_R2T_LIMIT))
    emit(True, termreq_pdu(NVME_TCP_H2C_TERM, NVME_TCP_FES_UNSUPPORTED_PARAM, 12))
    emit(False, termreq_pdu(NVME_TCP_C2H_TERM, NVME_TCP_FES_UNSUPPORTED_PARAM, 12))
    return bytes(conn.out)


def get_log_page_sqe(cid, lid, nbytes, lpo=0, nsid=0):
    """Get Log Page with the Number of Dwords (NUMD, 0's based) of `nbytes` and
    the 64-bit Log Page Offset split over Command Dwords 12 and 13."""
    numd = nbytes // 4 - 1
    return sqe(AQ_GET_LOG_PAGE, cid=cid, nsid=nsid,
               cdw10=lid | ((numd & 0xFFFF) << 16), cdw11=numd >> 16,
               cdw12=lpo & 0xFFFFFFFF, cdw13=lpo >> 32)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F366-F376 (build_dnps_window_end) - a Dispersed
# Namespace Participating NVM Subsystems window that ends at 2^32
# ---------------------------------------------------------------------------
#
# Entry i is at byte 256 + 256 * i (NVMe Base 2.3 Figure 275). The dissector
# models 16,777,214 entries, so the last one ends at 2^32 - 256. A window that
# ends at 2^32 must keep its entries.
#
#   Frame 1      Identify CNS 01h, CID 1 -> an Admin queue
#   Frames 2-3   CID 2, LPO FFFFFC00h, 768 bytes (ends at 2^32 - 256): entries
#                16777211-16777213
#   Frames 4-5   CID 3, LPO FFFFFC00h, 1024 bytes (ends at 2^32): the same
#                three entries and a fourth that the entry cap leaves out
#   Frames 6-7   CID 4, LPO FFFFFD00h, 512 bytes (ends at 2^32 - 256):
#                entries 16777212-16777213
#   Frames 8-9   CID 5, LPO FFFFFE00h, 512 bytes (ends at 2^32): entry
#                16777213
#   Frames 10-11 CID 6, LPO FFFFFE00h, 256 bytes: the same entry, cut short
#
# Frames 2, 4, 6, 8 and 10 are the commands, the others each a C2HData.

NVME_LID_DNPS = 0x17
DNPS_ENTRY_FIRST = 256
DNPS_ENTRY_SIZE = 256
DNPS_READS = (
    # (cid, LPO, bytes)
    (2, 0xFFFFFC00, 768),
    (3, 0xFFFFFC00, 1024),
    (4, 0xFFFFFD00, 512),
    (5, 0xFFFFFE00, 512),
    (6, 0xFFFFFE00, 256),
)


def dnps_entry(lpo_byte):
    """The NQN entry that the page holds at byte `lpo_byte`."""
    slot = (lpo_byte - DNPS_ENTRY_FIRST) // DNPS_ENTRY_SIZE
    name = f'nqn.2026-11.com.example:dnps-{slot}'.encode('ascii')
    return name + bytes(DNPS_ENTRY_SIZE - len(name))


def build_dnps_window_end():
    conn = Conn(0x7F00, 1_701_390_000_000_000)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, lpo, nbytes in DNPS_READS:
        emit(True, capsule_cmd_pdu(get_log_page_sqe(cid, NVME_LID_DNPS, nbytes, lpo, nsid=1)))
        data = b''.join(dnps_entry(lpo + i) for i in range(0, nbytes, DNPS_ENTRY_SIZE))
        emit(False, c2h_data_pdu(cid=cid, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE,
                                 last=True))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F377-F383 (build_scc_window) - Supported Capacity
# Configuration List windows that do not start at LPO 0
# ---------------------------------------------------------------------------
#
# Descriptors start at byte 16 of the log page and are 32 bytes with no
# Endurance Group: CCID, DID and EGCN 0 (NVMe Base 2.3 Figures 261 and 262).  A
# window past the header does not know the descriptor count (SCCN), so the list
# ends where the bytes left in the window are all zero: the descriptors decode
# through the last non-zero byte.
#
#   Frame 1     Identify CNS 01h, CID 1 -> an Admin queue
#   Frames 2-3  CID 2, LPO 4: 12 header bytes, descriptors CCID 0101h and
#               0202h, then 96 zero bytes
#   Frames 4-5  CID 3, LPO 4: the same two descriptors, an all-zero descriptor
#               and CCID 0404h, then 64 zero bytes
#   Frames 6-7  CID 4, LPO 16: descriptors CCID 0505h and 0606h, then 64 zero
#               bytes

NVME_LID_SCC = 0x11
SCC_DESC_SIZE = 32
SCC_READS = (
    # (cid, LPO, CCIDs of the descriptors, zero bytes after them)
    (2, 4, (0x0101, 0x0202), 96),
    (3, 4, (0x0101, 0x0202, 0, 0x0404), 64),
    (4, 16, (0x0505, 0x0606), 64),
)


def scc_descriptor(ccid):
    """A descriptor of CCID `ccid`, DID `ccid` + 1 and no Endurance Group."""
    return struct.pack('<HHH', ccid, ccid + 1 if ccid else 0, 0) + bytes(26)


def build_scc_window():
    conn = Conn(0x8100, 1_701_400_000_000_000)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, lpo, ccids, zeros in SCC_READS:
        data = (bytes(16 - lpo) + b''.join(scc_descriptor(c) for c in ccids) + bytes(zeros))
        emit(True, capsule_cmd_pdu(get_log_page_sqe(cid, NVME_LID_SCC, len(data), lpo)))
        emit(False, c2h_data_pdu(cid=cid, payload=data, pdo=NVME_TCP_DATA_PDU_SIZE,
                                 last=True))
    return bytes(conn.out)


# A window of SCC_SCAN_LEN bytes at LPO 4 that is zero up to its last byte, so
# a decoder that rescans the rest of the window for every descriptor takes
# quadratic time.  It is built by the test that needs it and is not one of the
# captures main() writes.
SCC_SCAN_LEN = 1 << 20
TCP_SEGMENT_MAX = 60000


def build_scc_scan(length=SCC_SCAN_LEN):
    conn = Conn(0x8200, 1_701_410_000_000_000)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    emit(True, capsule_cmd_pdu(get_log_page_sqe(2, NVME_LID_SCC, length, 4)))
    pdu = c2h_data_pdu(cid=2, payload=bytes(length - 1) + b'\x01',
                       pdo=NVME_TCP_DATA_PDU_SIZE, last=True)
    for start in range(0, len(pdu), TCP_SEGMENT_MAX):
        emit(False, pdu[start:start + TCP_SEGMENT_MAX])
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F384-F399 (build_admin_labels) - AER, Get LBA Status
# and SGL Sub Type labels
# ---------------------------------------------------------------------------
#
#   F1/F2   AER; AET 100b AEI 03h: Voltage Threshold Event (NVMe Base 2.4
#           Figure 158)
#   F3/F4   AER; AET 011b AEI 01h LID 02h: an Immediate event has no log page
#           (Figure 151, section 5.2.2), so the LID is not named
#   F5/F6   AER; AET 001b AEI 00h LID 02h: SMART / Health Information, named
#   F7      Get LBA Status, ATYPE 02h, RL 0h: SLBA through NSZE - 1 (NVM
#           Command Set 1.3 Figure 138)
#   F8      Get LBA Status, ATYPE 02h, RL 10h
#   F9-F16  Identify with SGL Identifier 41h, 10h, 11h, 60h, 50h, F0h, FFh,
#           01h: what a Sub Type means depends on the Type (Base 2.4
#           Figure 118)

AQ_GET_LBA_STATUS = 0x86
ADMIN_LABELS_SGL_IDS = (0x41, 0x10, 0x11, 0x60, 0x50, 0xF0, 0xFF, 0x01)


def build_admin_labels():
    conn = Conn(0x8500, 1_701_440_000_000_000)
    emit = conn.emit
    for cid, dw0 in ((1, aev_dw0(AET_ONE_SHOT, 0x03)),
                     (2, aev_dw0(AET_IMMEDIATE, 0x01, lid=0x02)),
                     (3, aev_dw0(0x1, 0x00, lid=0x02))):
        emit(True, capsule_cmd_pdu(sqe(AQ_ASYNC_EVE_REQ, cid=cid)))
        emit(False, capsule_resp_pdu(cid=cid, dw0=dw0))
    for cid, rl in ((4, 0x0000), (5, 0x0010)):
        emit(True, capsule_cmd_pdu(sqe(AQ_GET_LBA_STATUS, cid=cid, nsid=1,
                                       cdw13=(0x02 << 24) | rl)))
    for cid, sgl_id in enumerate(ADMIN_LABELS_SGL_IDS, 6):
        emit(True, capsule_cmd_pdu(sqe_with_sgl(
            sqe(AQ_IDENTIFY, cid=cid, cdw10=IDENTIFY_CNS_CTRL),
            sgl_descriptor(sgl_id >> 4, sgl_id & 0xF, bytes(8), 0x1000, bytes(3)))))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F400-F411 (build_features_labels) - LBA Range Type
# Types and the entries past a Set Features NUM, and the Boot Partition Write
# Protection State of a Set Features command
# ---------------------------------------------------------------------------
#
# A Set Features LBA Range Type command describes NUM + 1 entries (0's based,
# NVM Command Set 1.3 Figure 94) and the controller ignores the rest of the
# 4,096-byte structure (section 4.1.3.2); Types 05h-7Fh are Reserved (Figure
# 96).  BP0WPS/BP1WPS 100b is Reserved for Set Features but is RPMB control in
# a Get Features completion (NVMe Base 2.4 Figure 542, note 2).
#
#   F1       Identify (06h) CID 1          -> pins the queue as admin
#   F2-F4    Set Features CID 2, FID 03h, NUM 1; R2T 0/4096, H2CData DATAO 0:
#            entries 0 (Type 05h) and 1 (Type 7Fh), then 62 unused entries
#   F5-F9    CID 3, the same buffer in two windows: R2T 0/100, H2CData DATAO 0
#            [0:100]; R2T 100/3996, H2CData DATAO 100 [100:4096] (starts at
#            entry 1's byte 36)
#   F10      Set Features CID 4, FID 85h, CDW11 24h: BP0WPS and BP1WPS 100b
#   F11/F12  Get Features CID 5, FID 85h; CapsuleResp DW0 24h

FEATURES_LABELS_NUM = 1
FEATURES_LABELS_SPLIT = 100
BPWPC_FID = 0x85
BPWPC_RPMB_BOTH = (0x4 << 3) | 0x4


def features_labels_entry(i):
    """lbart_entry(i) with Type 05h, 7Fh, then 00h (NVM CS 1.3 Figure 96)."""
    return bytes([(0x05, 0x7F)[i] if i < 2 else 0x00]) + lbart_entry(i)[1:]


def build_features_labels():
    conn = Conn(0x8600, 1_701_450_000_000_000)
    emit = conn.emit
    data = b''.join(features_labels_entry(i) for i in range(LBART_LEN // 64))

    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    ttag = 1
    for cid, windows in ((2, ((0, LBART_LEN),)),
                         (3, ((0, FEATURES_LABELS_SPLIT),
                              (FEATURES_LABELS_SPLIT, LBART_LEN)))):
        emit(True, capsule_cmd_pdu(sqe_with_sgl(
            sqe(AQ_SET_FEATURES, cid=cid, cdw10=LBART_FID, cdw11=FEATURES_LABELS_NUM),
            sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0),
                           LBART_LEN, bytes(3)))))
        for start, end in windows:
            emit(False, r2t_pdu(cid=cid, ttag=ttag, r2to=start, r2tl=end - start))
            emit(True, h2c_data_pdu(cid=cid, payload=data[start:end], datao=start,
                                    pdo=NVME_TCP_DATA_PDU_SIZE, ttag=ttag, last=True))
            ttag += 1
    emit(True, capsule_cmd_pdu(sqe(AQ_SET_FEATURES, cid=4, cdw10=BPWPC_FID,
                                   cdw11=BPWPC_RPMB_BOTH)))
    emit(True, capsule_cmd_pdu(sqe(AQ_GET_FEATURES, cid=5, cdw10=BPWPC_FID)))
    emit(False, capsule_resp_pdu(cid=5, dw0=BPWPC_RPMB_BOTH))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F412-F437 (build_fabric_cqe_status) - the
# completion of an Admin, I/O and Fabrics command over a fabric
# ---------------------------------------------------------------------------
#
# Over a fabric, CQE bytes 11:10 (SQID) and Status bit 0 (Phase Tag) are
# reserved (NVMe Base 2.4 Figures 98-100); every CQE here sets them.  A Fabrics
# command's Command Specific Status is Figure 106 for 80h-BFh and Figure 104
# otherwise (section 4.2.3.2).  An Admin or I/O command keeps Figures 104/105,
# but takes Figure 106 90h on Get Log Page and 91h on any command (NOTE 1);
# on an I/O queue 91h keeps its Figure 105 reading too (Maximum Memory Ranges
# Exceeded, by its name a Computational Programs value).
#
#   Admin queue, host port A
#   F1/F2    Connect QID 0; SC 01h            -> Invalid Queue Identifier
#   F3/F4    Property Get; SC B0h             -> Transport Specific
#   F5/F6    Property Get; SC C5h             -> Vendor Specific
#   F7/F8    Property Get; SC 8Ah             -> Reserved
#   F9/F10   Get Log Page LID 70h; SC 90h, Status bit 0 set
#                                             -> Discover Restart
#   F11/F12  Identify; SC 91h                 -> Authentication Required
#   F13/F14  Format NVM; SC 82h               -> Attempted Write to Read Only
#                                                Range (NVM CS 1.3 Figure 19)
#   F15/F16  Get Features; SC 90h             -> Invalid Program Type
#   I/O queue, host port B
#   F17/F18  Connect QID 1; success
#   F19/F20  Write; SC B9h                    -> Zone Is Full
#   F21/F22  Write; SC 80h                    -> Conflicting Attributes
#   F23/F24  Read; SC 91h                     -> both readings
#   F25/F26  Read; SC 90h                     -> Invalid Program Type

FABRIC_CQE_SQID = 0x1234
FABRIC_CQE_IOQ_PORT = HOST_PORT + 1


def sct1(sc, p=0):
    """A CQE Status Field word with SCT 1h (Command Specific) and SC `sc`."""
    return (0x1 << 9) | (sc << 1) | p


def build_fabric_cqe_status():
    conn = Conn(0x8700, 1_701_460_000_000_000)
    admin = (
        (connect_sqe(cid=1, qid=0), sct1(0x01)),
        (sqe(FABRICS_OPC, cid=2, nsid=FCTYPE_PROP_GET, cdw10=0x01), sct1(0xB0)),
        (sqe(FABRICS_OPC, cid=3, nsid=FCTYPE_PROP_GET, cdw10=0x01), sct1(0xC5)),
        (sqe(FABRICS_OPC, cid=4, nsid=FCTYPE_PROP_GET, cdw10=0x01), sct1(0x8A)),
        (get_log_page_sqe(5, NVME_LID_DISCOVERY, DISCOVERY_HDR_LEN), sct1(0x90, p=1)),
        (sqe(AQ_IDENTIFY, cid=6, cdw10=IDENTIFY_CNS_CTRL), sct1(0x91)),
        (sqe(AQ_FORMAT_NVM, cid=7, nsid=1), sct1(0x82)),
        (sqe(AQ_GET_FEATURES, cid=8, cdw10=0x04), sct1(0x90)),
    )
    io = (
        (connect_sqe(cid=1, qid=1), 0),
        (sqe(IOQ_WRITE, cid=2, nsid=1), sct1(0xB9)),
        (sqe(IOQ_WRITE, cid=3, nsid=1), sct1(0x80)),
        (sqe(IOQ_READ, cid=4, nsid=1), sct1(0x91)),
        (sqe(IOQ_READ, cid=5, nsid=1), sct1(0x90)),
    )
    for port, cases in ((HOST_PORT, admin), (FABRIC_CQE_IOQ_PORT, io)):
        for command, status in cases:
            cid = struct.unpack_from('<H', command, 2)[0]
            conn.emit(True, capsule_cmd_pdu(command), port)
            conn.emit(False, capsule_resp_pdu(cid=cid, sqid=FABRIC_CQE_SQID,
                                              status=status), port)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F438-F467 (build_fabric_cqe_dw0) - Fabrics response
# bytes 07:00 by command and status
# ---------------------------------------------------------------------------
#
# A Fabrics response's bytes 07:00 depend on the command and on the status of
# the same CQE (NVMe Base 2.4 Figures 100 and 632-644).  Connect Dword 0 is
# CNTLID and AUTHREQ on Successful Completion, IPO and IATTR on Connect Invalid
# Parameters (SCT 1h SC 82h) and Reserved otherwise (Figure 638); bytes 07:04
# are Reserved (Figure 637).  A Property Get VALUE exists only on success
# (Figure 642).  Authentication Send/Receive and Disconnect bytes 07:00 are
# Reserved (Figures 632, 634, 640); other FCTYPEs are Fabrics Response Type
# Specific (Figure 100).
#
#   Admin queue, host port A
#   F1/F2    Connect; success, DW0 000D0010h, DW1 A5A5A5A5h
#                       -> CNTLID 0010h, AUTHREQ 000Dh: ASCR, Obsolete, Reserved 1
#   F3/F4    Connect; SCT 1h SC 82h, DW0 00010010h  -> IPO 16, IATTR 01h (IPS)
#   F5/F6    Connect; SCT 1h SC 80h, DW0 00010010h  -> Reserved
#   F7/F8    Connect; SCT 0h SC 82h, DW0 00010010h  -> Reserved
#   F9/F10   Connect; SC 00h with DNR set, DW0 10h  -> CNTLID 0010h
#   F11/F12  Property Get CSTS; SC 02h, DW0 49h     -> Reserved
#   F13/F14  Property Get CSTS; success, DW0 49h    -> CSTS 00000049h
#   F15/F16  Authentication Send                    -> Reserved
#   F17/F18  Authentication Receive                 -> Reserved
#   F19/F20  FCTYPE C1h (vendor specific)           -> FRTS
#   F21/F22  FCTYPE 02h (reserved)                  -> FRTS
#   F23/F24  Property Get CSTS; SCT 1h SC 00h, DW0 49h -> Reserved
#   F25/F26  Connect; SCT 1h SC 00h, DW0 00010010h  -> Reserved
#   I/O queue, host port B
#   F27/F28  Connect QID 1; success
#   F29/F30  Disconnect                             -> Reserved
# F15-F22 and F29/F30 return DW0 76543210h, DW1 FEDCBA98h.

FCTYPE_AUTH_RECV = 0x06
FCTYPE_DISCONNECT = 0x08
PROP_OFFSET_CSTS = 0x1C
FABRIC_DW0_FILL = (0x76543210, 0xFEDCBA98)


def build_fabric_cqe_dw0():
    conn = Conn(0x8800, 1_701_470_000_000_000)
    fill = FABRIC_DW0_FILL
    prop_get_csts = {'nsid': FCTYPE_PROP_GET, 'cdw11': PROP_OFFSET_CSTS}
    admin = (
        (connect_sqe(cid=1, qid=0), 0, (0x000D0010, 0xA5A5A5A5)),
        (connect_sqe(cid=2, qid=0), sct1(0x82), (0x00010010, 0)),
        (connect_sqe(cid=3, qid=0), sct1(0x80), (0x00010010, 0)),
        (connect_sqe(cid=4, qid=0), 0x82 << 1, (0x00010010, 0)),
        (connect_sqe(cid=5, qid=0), 1 << 15, (0x00000010, 0)),
        (sqe(FABRICS_OPC, cid=6, **prop_get_csts), 0x02 << 1, (0x49, 0)),
        (sqe(FABRICS_OPC, cid=7, **prop_get_csts), 0, (0x49, 0)),
        (sqe(FABRICS_OPC, cid=8, nsid=FCTYPE_AUTH_SEND), 0, fill),
        (sqe(FABRICS_OPC, cid=9, nsid=FCTYPE_AUTH_RECV), 0, fill),
        (sqe(FABRICS_OPC, cid=10, nsid=0xC1), 0, fill),
        (sqe(FABRICS_OPC, cid=11, nsid=0x02), 0, fill),
        (sqe(FABRICS_OPC, cid=12, **prop_get_csts), sct1(0), (0x49, 0)),
        (connect_sqe(cid=13, qid=0), sct1(0), (0x00010010, 0)),
    )
    io = (
        (connect_sqe(cid=1, qid=1), 0, (0, 0)),
        (sqe(FABRICS_OPC, cid=2, nsid=FCTYPE_DISCONNECT), 0, fill),
    )
    for port, cases in ((HOST_PORT, admin), (FABRIC_CQE_IOQ_PORT, io)):
        for command, status, (dw0, dw1) in cases:
            cid = struct.unpack_from('<H', command, 2)[0]
            conn.emit(True, capsule_cmd_pdu(command), port)
            conn.emit(False, capsule_resp_pdu(cid=cid, dw0=dw0, dw1=dw1,
                                              status=status), port)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F468-F481 (build_fabrics_sqe_fields) - the
# Fabrics command SQE fields
# ---------------------------------------------------------------------------
#
# SQE byte 1 of a Fabrics command is PSDT 15:14, Reserved 13:10 and FUSE
# 09:08 (NVMe Base 2.4 Figure 96); PSDT 10b is what a host sends for a
# command that transfers data, and 00b is legal too.  Connect CATTR bit 4 is
# CONNENT and bytes 53:52 NVMSETID, ignored on the Admin Queue (Figure 635).
# Authentication Send bytes 47:44 are the Transfer Length (Figure 633),
# Authentication Receive's the Allocation Length (Figure 631).  A vendor
# specific FCTYPE (C0h-FFh) that transfers data, DTD 01b or 10b, has SGL1 at
# bytes 39:24 (Figure 95); a reserved FCTYPE is aborted, so its bytes stay
# raw.
#
#   Admin queue, host port A
#   F1/F2    Connect QID 0, byte 1 80h, CATTR 1Ch, NVMSETID 7
#                                   -> PSDT 10b, CONNENT, NVMSETID ignored
#   F3/F4    Authentication Send, TL 64          -> Transfer Length
#   F5/F6    Authentication Receive, AL 128      -> Allocation Length
#   F7/F8    FCTYPE C1h (DTD 01b), Transport SGL -> SGL1
#   F9/F10   FCTYPE C0h (DTD 00b), SGL bytes set -> Reserved 39:05
#   F11/F12  FCTYPE 21h (reserved), SGL bytes set, byte 1 86h; aborted
#                                   -> Reserved 39:05; PSDT 2, Reserved 1,
#                                      FUSE 2
#   I/O queue, host port B
#   F13/F14  Connect QID 1, byte 1 00h, CATTR 10h, NVMSETID 5
#                                   -> PSDT 00b, NVMSETID 5

FCTYPE_AUTH_RECV = 0x06
FABRICS_SQE_IOQ_PORT = HOST_PORT + 1
FABRICS_SQE_SECP = 0xE9


def with_byte1(command, byte1):
    """`command` with SQE byte 1 (PSDT, Reserved, FUSE) set to `byte1`."""
    b = bytearray(command)
    b[1] = byte1
    return bytes(b)


def connect_attrs_sqe(cid, qid, cattr, nvmsetid):
    """Fabrics Connect (NVMe Base 2.4 Figure 635) with CATTR at SQE byte 46,
    the third byte of Dword 11, and NVMSETID at bytes 53:52, the low half of
    Dword 13."""
    return sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_CONNECT, cdw10=(qid & 0xFFFF) << 16,
               cdw11=(cattr << 16) | 127, cdw13=nvmsetid)


def auth_sqe(cid, fctype, length):
    """Authentication Send or Receive (Figures 631/633): SPSP0, SPSP1 and SECP
    at SQE bytes 43:41 and TL or AL at 47:44, behind a Transport SGL."""
    return sqe_with_sgl(
        sqe(FABRICS_OPC, cid=cid, nsid=fctype,
            cdw10=(FABRICS_SQE_SECP << 24) | (0x01 << 16) | (0x01 << 8), cdw11=length),
        sgl_descriptor(0x5, 0xA, bytes(8), length, bytes(3)))


def build_fabrics_sqe_fields():
    conn = Conn(0x8A00, 1_701_490_000_000_000)
    marker = sgl_descriptor(0x5, 0xA, bytes(8), 0x200, bytes(3))
    admin = (
        (with_byte1(connect_attrs_sqe(1, 0, 0x1C, 7), 0x80), 0),
        (with_byte1(auth_sqe(2, FCTYPE_AUTH_SEND, 64), 0x80), 0),
        (with_byte1(auth_sqe(3, FCTYPE_AUTH_RECV, 128), 0x80), 0),
        (with_byte1(sqe_with_sgl(sqe(FABRICS_OPC, cid=4, nsid=0xC1), marker), 0x80), 0),
        (sqe_with_sgl(sqe(FABRICS_OPC, cid=5, nsid=0xC0), marker), 0),
        (with_byte1(sqe_with_sgl(sqe(FABRICS_OPC, cid=6, nsid=0x21), marker), 0x86),
         0x02 << 1),                              # Invalid Field in Command
    )
    io = (
        (connect_attrs_sqe(1, 1, 0x10, 5), 0),
    )
    for port, cases in ((HOST_PORT, admin), (FABRICS_SQE_IOQ_PORT, io)):
        for command, status in cases:
            cid = struct.unpack_from('<H', command, 2)[0]
            conn.emit(True, capsule_cmd_pdu(command), port)
            conn.emit(False, capsule_resp_pdu(cid=cid, status=status), port)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F482-F507 (build_prop_fields) - the CAP, CC and CSTS
# fields NVMe 2.x added, and the property map past the named offsets
# ---------------------------------------------------------------------------
#
# CAP 47:46 is CPS, bit 58 NSSS, 60:59 CRMS and 61 NSSES (NVMe Base 2.4 Figure
# 36); CC bit 24 is CRIME (Figure 41) and CSTS bit 6 Shutdown Type (Figure 42).
# 6Ch-FFFh is reserved on a message-based controller (Figure 33 note 3),
# 1000h-12FFh Reserved for Fabrics and 1300h on Vendor Specific (Figure 35).
#
#   F1-F2    Property Set CC 01460061h: CRIME, IOCQES 4, IOSQES 6, CSS 110b, EN
#   F3-F4    Property Get CC, VALUE FFFFFFFFh   -> CRIME 1, Reserved 7Fh
#   F5-F6    Property Get CSTS, VALUE 00000049h -> ST 1, SHST 10b, RDY
#   F7-F8    Property Get CSTS, VALUE FFFFFFFFh -> ST 1, Reserved 1FFFFFFh
#   F9-F10   Property Get CAP, VALUE 3C00C0000F00007Fh: NSSES, CRIMS, CRWMS,
#            NSSS, CPS 11b, TO 0Fh, MQES 7Fh
#   F11-F12  Property Get CAP, VALUE 8800400000000000h: bit 63, CRWMS, CPS 01b
#   F13-F24  Property Get, PRS 000b, OFST 44h, 6Ch, E00h, FFCh, 12FCh and
#            FFFFFFFCh: Reserved four times, Reserved for Fabrics, Vendor
#            Specific
#   F25-F26  Property Get, OFST 4h, inside CAP -> control: Unknown Property

PROP_FIELDS_CC = 0x01460061
PROP_FIELDS_CSTS = 0x00000049
PROP_FIELDS_CAP_ALL = 1 << 61 | 3 << 59 | 1 << 58 | 3 << 46 | 0x0F << 24 | 0x7F
PROP_FIELDS_CAP_ONE = 1 << 63 | 1 << 59 | 1 << 46
PROP_FIELDS_OFFSETS = (0x44, 0x6C, 0xE00, 0xFFC, 0x12FC, 0xFFFFFFFC, 0x4)


def build_prop_fields():
    conn = Conn(0x8C00, 1_701_520_000_000_000)
    emit = conn.emit

    def prop_get(cid, ofst, prs, value):
        emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=cid, nsid=FCTYPE_PROP_GET,
                                       cdw10=prs, cdw11=ofst)))
        emit(False, capsule_resp_pdu(cid=cid, dw0=value & 0xFFFFFFFF,
                                     dw1=value >> 32))

    emit(True, capsule_cmd_pdu(sqe(FABRICS_OPC, cid=1, nsid=FCTYPE_PROP_SET,
                                   cdw11=PROP_OFFSET_CC, cdw12=PROP_FIELDS_CC)))
    emit(False, capsule_resp_pdu(cid=1))                        # F1-F2
    prop_get(2, PROP_OFFSET_CC, 0, 0xFFFFFFFF)                  # F3-F4
    prop_get(3, PROP_OFFSET_CSTS, 0, PROP_FIELDS_CSTS)          # F5-F6
    prop_get(4, PROP_OFFSET_CSTS, 0, 0xFFFFFFFF)                # F7-F8
    prop_get(5, 0, 1, PROP_FIELDS_CAP_ALL)                      # F9-F10
    prop_get(6, 0, 1, PROP_FIELDS_CAP_ONE)                      # F11-F12
    for cid, ofst in enumerate(PROP_FIELDS_OFFSETS, start=7):
        prop_get(cid, ofst, 0, 0)                               # F13-F26
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F85-F93 (build_rw_cdw13) - Read and Write Command Dword 13
# ---------------------------------------------------------------------------
#
# CDW13 bits 7:0 are the Dataset Management field of a Read or a Write (NVM
# Command Set 1.3 Figures 55 and 72): access frequency in 3:0, access latency
# in 5:4, Sequential Request in bit 6 and Incompressible in bit 7.  CDW12
# CETYPE is 0, so nothing else is set.
#
#   Connection 55070
#     F1       Fabrics Connect, QID 1
#     F2-F5    Read, CID 2-5, CDW13 00h, 40h, 80h, C0h
#     F6-F9    Write, CID 6-9, CDW13 00h, 40h, 80h, C0h

RW_CDW13_PORT = 55070
RW_CDW13_VALUES = (0x00, 0x40, 0x80, 0xC0)


def build_rw_cdw13():
    conn = Conn(0x8300, 1_701_420_000_000_000, RW_CDW13_PORT)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(connect_sqe(cid=1, qid=1)))
    cid = 2
    for opcode in (IOQ_READ, IOQ_WRITE):
        for cdw13 in RW_CDW13_VALUES:
            emit(True, capsule_cmd_pdu(sqe(opcode, cid=cid, nsid=1, cdw13=cdw13)))
            cid += 1
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F94-F97 (build_unknown_data) - the data of a PDU whose
# command is not known, with digests
# ---------------------------------------------------------------------------
#
# The data is shown raw at PDO (NVMe/TCP 1.3 Figures 32 and 33): here after the
# header, a 4-byte header digest and 4 bytes of padding. There is no ICReq or
# ICResp, which would negotiate the digests off.
#
#   Connection 55080
#     F1  Fabrics Connect, QID 1, CID 1
#     F2  CapsuleResp CID 1
#     F3  C2HData CID 31h, no such command: HDGST, DDGST, PDO 32, 64 bytes
#     F4  H2CData CID 32h, no such command: HDGST, DDGST, PDO 32, 64 bytes

UNKNOWN_DATA_PORT = 55080
UNKNOWN_DATA_PDO = 32
UNKNOWN_DATA_LEN = 64


def build_unknown_data():
    conn = Conn(0x8400, 1_701_430_000_000_000, UNKNOWN_DATA_PORT)
    emit = conn.emit
    payload = bytes(((i * 11 + 9) & 0xFF) for i in range(UNKNOWN_DATA_LEN))
    emit(True, capsule_cmd_pdu(connect_sqe(cid=1, qid=1)))
    emit(False, capsule_resp_pdu(cid=1))
    emit(False, c2h_data_pdu(cid=0x31, payload=payload, pdo=UNKNOWN_DATA_PDO,
                             hdgst=True, ddgst=True, last=True))
    emit(True, h2c_data_pdu(cid=0x32, payload=payload, pdo=UNKNOWN_DATA_PDO,
                            hdgst=True, ddgst=True, last=True))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F98-F106 (build_rw_cdw12_cdw13) - Read/Write CDW12 bits
# 25:16, the CDW13 layout CETYPE selects, and an unlisted I/O opcode
# ---------------------------------------------------------------------------
#
# NVM Command Set 1.3 Figures 54 and 71: CDW12 bit 25 is Reserved, 24 is STC,
# 23:20 is DTYPE on a Write and Reserved on a Read, and 19:16 is CETYPE.  A
# non-zero CETYPE makes CDW13 15:00 the Command Extension Value instead of the
# Dataset Management byte (Figures 56 and 73), and a Write's CDW13 31:16 is
# DSPEC in both layouts (Figures 72 and 73).  A Write's Access Frequency 6h is
# One time write and 7h-Fh are Reserved (Figure 72).  79h is not in NVMe Base
# 2.4 Figure 645, so it is I/O Command Set specific or reserved (note 1).
#
#   Connection 55100
#     F1  Fabrics Connect, QID 1
#     F2  Read,  CDW12 E5010007h (STC, CETYPE 1), CDW13 000700C5h
#     F3  Write, CDW12 00010000h (CETYPE 1),      CDW13 000700C5h
#     F4  Write, CDW12 00200000h (DTYPE 2),       CDW13 00050006h
#     F5  Write, CDW12 02000000h (bit 25),        CDW13 00000007h
#     F6  Write, CDW12 00000000h,                 CDW13 00000008h
#     F7  Read,  CDW12 02F00000h (25 and 23:20),  CDW13 00000008h
#     F8  Read,  CDW12 00000000h,                 CDW13 00050006h
#     F9  Opcode 79h, CID 9

RW_CDW12_PORT = 55100
IOQ_CS_SPECIFIC = 0x79
RW_CDW12_CASES = (
    # (opcode, cdw12, cdw13)
    (IOQ_READ,  0xE5010007, 0x000700C5),
    (IOQ_WRITE, 0x00010000, 0x000700C5),
    (IOQ_WRITE, 0x00200000, 0x00050006),
    (IOQ_WRITE, 0x02000000, 0x00000007),
    (IOQ_WRITE, 0x00000000, 0x00000008),
    (IOQ_READ,  0x02F00000, 0x00000008),
    (IOQ_READ,  0x00000000, 0x00050006),
)


def build_rw_cdw12_cdw13():
    conn = Conn(0x8900, 1_701_470_000_000_000, RW_CDW12_PORT)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(connect_sqe(cid=1, qid=1)))
    for cid, (opcode, cdw12, cdw13) in enumerate(RW_CDW12_CASES, 2):
        emit(True, capsule_cmd_pdu(sqe(opcode, cid=cid, nsid=1,
                                       cdw12=cdw12, cdw13=cdw13)))
    emit(True, capsule_cmd_pdu(sqe(IOQ_CS_SPECIFIC, cid=9, nsid=1)))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F107-F136 (build_ioq_status) - Command Specific Status on
# I/O completions
# ---------------------------------------------------------------------------
#
# A Read on an I/O queue completes with SCT 1h SC 9Ch, Successful Media
# Verification Read (NVM CS 1.3 section 5.12), which is not an error; on any
# other command, or on the Admin queue (02h is Get Log Page there), 9Ch keeps
# the error note.  Command Specific codes 00h-7Fh are for Admin commands (NVMe
# Base 2.4 section 4.2.3.2): Figure 104 gives an I/O command only 2Eh, on the
# four Reservation commands.  A defined code on another I/O command is flagged
# when the queue is known; Reserved (17h, 45h) and Directive Specific (70h)
# codes, the Admin queue and an unknown queue are not.
#
#   Connection 55090 (Admin queue)
#     F1/F2    Fabrics Connect, QID 0
#     F3/F4    Get Log Page, SC 9Ch    -> error note
#     F5/F6    Identify, SC 09h        -> error note only
#   Connection 55091 (QID 1)
#     F7/F8    Fabrics Connect, QID 1
#     F9/F10   Read, SC 9Ch            -> no expert
#     F11/F12  Verify, SC 9Ch          -> error note
#     F13/F14  Compare, SC 09h         -> error note, undefined for Compare
#     F15/F16  Reservation Report, 2Eh -> error note only
#     F17/F18  Write, SC 2Eh           -> error note, undefined for Write
#     F19/F20  Write, SC 70h           -> error note only
#     F21/F22  Read, SC 17h            -> error note only
#     F23/F24  Read, SC 45h            -> error note only
#     F25/F26  Write, SC 44h           -> error note, undefined for Write
#   Connection 55092 (no Connect: queue unknown)
#     F27/F28  Read, SC 9Ch            -> no expert
#     F29/F30  Compare, SC 09h         -> error note only

IOQ_STATUS_PORT = 55090
IOQ_COMPARE = 0x05
IOQ_RESV_REPORT = 0x0E


def build_ioq_status():
    conn = Conn(0x8800, 1_701_480_000_000_000)
    admin = (
        (connect_sqe(cid=1, qid=0), 0),
        (get_log_page_sqe(2, NVME_LID_SMART, 512), sct1(0x9C)),
        (sqe(AQ_IDENTIFY, cid=3, cdw10=IDENTIFY_CNS_CTRL), sct1(0x09)),
    )
    io = (
        (connect_sqe(cid=1, qid=1), 0),
        (sqe(IOQ_READ, cid=2, nsid=1), sct1(0x9C)),
        (sqe(IOQ_VERIFY, cid=3, nsid=1), sct1(0x9C)),
        (sqe(IOQ_COMPARE, cid=4, nsid=1), sct1(0x09)),
        (sqe(IOQ_RESV_REPORT, cid=5, nsid=1), sct1(0x2E)),
        (sqe(IOQ_WRITE, cid=6, nsid=1), sct1(0x2E)),
        (sqe(IOQ_WRITE, cid=7, nsid=1), sct1(0x70)),
        (sqe(IOQ_READ, cid=8, nsid=1), sct1(0x17)),
        (sqe(IOQ_READ, cid=9, nsid=1), sct1(0x45)),
        (sqe(IOQ_WRITE, cid=10, nsid=1), sct1(0x44)),
    )
    unknown = (
        (sqe(IOQ_READ, cid=1, nsid=1), sct1(0x9C)),
        (sqe(IOQ_COMPARE, cid=2, nsid=1), sct1(0x09)),
    )
    for port, cases in ((IOQ_STATUS_PORT, admin), (IOQ_STATUS_PORT + 1, io),
                        (IOQ_STATUS_PORT + 2, unknown)):
        for command, status in cases:
            cid = struct.unpack_from('<H', command, 2)[0]
            conn.emit(True, capsule_cmd_pdu(command), port)
            conn.emit(False, capsule_resp_pdu(cid=cid, status=status), port)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F508-F521 (build_fabrics_h2c_data) - Fabrics command
# data sent by R2T/H2CData
# ---------------------------------------------------------------------------
#
# A Fabrics command whose data is not in the capsule names a Command Data
# Buffer (Transport SGL Data Block, sub type Ah), and the data follows in
# H2CData PDUs, each placed in the command's data by DATAO (NVMe/TCP 1.3
# sections 3.3.1 and 3.3.2.2, Figure 32).  Connect and Authentication Send send
# data host to controller (FCTYPE bits 1:0 = 01b, NVMe Base 2.4 Figures 95 and
# 630).  The Connect data is Figure 636: HOSTID 15:00, CNTLID 17:16, SUBNQN
# 511:256, HOSTNQN 767:512; a window under 768 bytes is shown raw.
#
#   F1       Connect CID 1, QID 0, Transport SGL, 1024 bytes
#   F2/F3    R2T 0/1024; H2CData DATAO 0, 1024 bytes  -> the whole Connect data
#   F4       CapsuleResp CID 1
#   F5       Connect CID 2, QID 0, Transport SGL, 1024 bytes
#   F6/F7    R2T 0/256; H2CData DATAO 0, 256 bytes    -> raw (under 768 bytes)
#   F8/F9    R2T 256/768; H2CData DATAO 256, 768 bytes
#                                    -> SUBNQN at its start, then HOSTNQN
#   F10      CapsuleResp CID 2
#   F11      Authentication Send CID 3, SECP E9h, TL 64, Transport SGL
#   F12/F13  R2T 0/64; H2CData DATAO 0, 64 bytes       -> raw, in the Data item
#   F14      CapsuleResp CID 3

FABRICS_H2C_SUBNQN = b'nqn.2026-12.com.example:h2c-subsystem'
FABRICS_H2C_HOSTNQN = b'nqn.2014-08.org.nvmexpress:uuid:h2c-host'
FABRICS_H2C_CONNECT_LEN = 1024
FABRICS_H2C_SPLIT = 256
FABRICS_H2C_AUTH_LEN = 64


def fabrics_h2c_connect_data():
    """Connect data (NVMe Base 2.4 Figure 636): HOSTID 10h-1Fh, CNTLID FFFFh,
    SUBNQN at 256 and HOSTNQN at 512."""
    data = bytearray(FABRICS_H2C_CONNECT_LEN)
    data[0:16] = bytes(range(0x10, 0x20))
    data[16:18] = b'\xff\xff'
    data[256:256 + len(FABRICS_H2C_SUBNQN)] = FABRICS_H2C_SUBNQN
    data[512:512 + len(FABRICS_H2C_HOSTNQN)] = FABRICS_H2C_HOSTNQN
    return bytes(data)


def build_fabrics_h2c_data():
    conn = Conn(0x8D00, 1_701_510_000_000_000)
    emit = conn.emit
    connect = fabrics_h2c_connect_data()
    auth = bytes(((i * 7 + 3) & 0xFF) for i in range(FABRICS_H2C_AUTH_LEN))
    cases = (
        (connect_sqe(cid=1, qid=0), connect, ((0, len(connect)),)),
        (connect_sqe(cid=2, qid=0), connect,
         ((0, FABRICS_H2C_SPLIT), (FABRICS_H2C_SPLIT, len(connect)))),
        (sqe(FABRICS_OPC, cid=3, nsid=FCTYPE_AUTH_SEND, cdw10=0xE9 << 24,
             cdw11=len(auth)), auth, ((0, len(auth)),)),
    )
    ttag = 1
    for command, data, windows in cases:
        cid = struct.unpack_from('<H', command, 2)[0]
        emit(True, capsule_cmd_pdu(sqe_with_sgl(command, sgl_descriptor(
            0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0), len(data),
            bytes(3)))))
        for start, end in windows:
            emit(False, r2t_pdu(cid=cid, ttag=ttag, r2to=start, r2tl=end - start))
            emit(True, h2c_data_pdu(cid=cid, payload=data[start:end], datao=start,
                                    pdo=NVME_TCP_DATA_PDU_SIZE, ttag=ttag,
                                    last=True))
            ttag += 1
        emit(False, capsule_resp_pdu(cid=cid))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F522-F530 (build_value_names) - Read Recovery Level
# and Sanitize Config NODRM in a Set Features command and a Get Features
# completion
# ---------------------------------------------------------------------------
#
# Read Recovery Level 4 is the Default level and 15 the Fast Fail level (NVMe
# Base 2.4 Figure 755).  NODRM set to '1' is No-Deallocate Warning Response
# Mode, cleared to '0' No-Deallocate Error Response Mode (Figure 492).  The
# command is in-band because NVMe-MI prohibits Set Features Read Recovery
# Level Config on a Management Endpoint.
#
#   F1       Identify (06h) CID 1              -> pins the queue as admin
#   F2/F3    Set Features CID 2, FID 12h, NVMSETID 3, CDW12 RRL 4; CapsuleResp
#   F4/F5    Get Features CID 3, FID 12h, NVMSETID 3; CapsuleResp DW0 RRL Fh
#   F6/F7    Set Features CID 4, FID 17h, CDW11 NODRM 1; CapsuleResp
#   F8/F9    Get Features CID 5, FID 17h; CapsuleResp DW0 NODRM 0

RRL_FID = 0x12
SANITIZE_CONFIG_FID = 0x17


def build_value_names():
    conn = Conn(0x8E00, 1_701_530_000_000_000)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, opcode, fid, cdw11, cdw12, dw0 in (
            (2, AQ_SET_FEATURES, RRL_FID, 3, 4, 0),
            (3, AQ_GET_FEATURES, RRL_FID, 3, 0, 0xF),
            (4, AQ_SET_FEATURES, SANITIZE_CONFIG_FID, 1, 0, 0),
            (5, AQ_GET_FEATURES, SANITIZE_CONFIG_FID, 0, 0, 0)):
        emit(True, capsule_cmd_pdu(sqe(opcode, cid=cid, cdw10=fid, cdw11=cdw11,
                                       cdw12=cdw12)))
        emit(False, capsule_resp_pdu(cid=cid, dw0=dw0))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F531-F548 (build_aer_dw1) - the Event Specific
# Parameter in an Asynchronous Event Request completion's Dword 1
# ---------------------------------------------------------------------------
#
# Dword 1 is the Event Specific Parameter (NVMe Base 2.4 Figure 152), reserved
# unless the event defines it.  The One-Shot Controller Data Queue events carry
# the CDQID (Figure 161), Power Threshold Exceeded the power measurement
# (Figure 160) and Voltage Threshold Event the voltage measurement (Figure
# 159); Sanitize Operation Completed and Entered Media Verification State
# carry the sanitization target's NSID, 0h for the NVM subsystem (Figure 156).
# CDQ Full Error sets reserved bits 31:16, which are shown but not flagged.
#
#   F1/F2    One-Shot 00h CDQ Tail Pointer, DW1 00001234h: CDQID 1234h
#   F3/F4    One-Shot 01h CDQ Full Error, DW1 ABCD0007h: CDQID 7, Reserved ABCDh
#   F5/F6    One-Shot 02h Power Threshold Exceeded, DW1 00C205DCh: IPV 1500,
#            IPS 10b (0.01 W), PMT Ch (Vendor Specific)
#   F7/F8    One-Shot 03h Voltage Threshold Event, DW1 00014BB8h: IVM 3000,
#            VTHT 01b (Undervoltage), VSENT 01b (VSEN2)
#   F9/F10   AET 110b 01h Sanitize Operation Completed, DW1 3: NSID 3
#   F11/F12  AET 110b 03h Sanitize Entered Media Verification, DW1 0: the NVM
#            subsystem
#   F13/F14  AET 110b 02h Sanitize Completed With Unexpected Deallocation, DW1
#            9: no Event Specific Parameter, raw only
#   F15/F16  One-Shot 00h, DW1 00001234h, status SCT 1h SC 05h (Asynchronous
#            Event Request Limit Exceeded): failed, raw only
#   F17/F18  SMART / Health 01h Temperature Threshold, DW1 42h: raw only

AER_DW1_LIMIT_EXCEEDED = (0x05 << 1) | (0x1 << 9)
AET_SMART = 0x1
AET_IO_CMD_SPECIFIC = 0x6
AER_DW1_EVENTS = (
    (AET_ONE_SHOT, 0x00, 0x00001234, 0),
    (AET_ONE_SHOT, 0x01, 0xABCD0007, 0),
    (AET_ONE_SHOT, 0x02, 0x00C205DC, 0),
    (AET_ONE_SHOT, 0x03, 0x00014BB8, 0),
    (AET_IO_CMD_SPECIFIC, 0x01, 0x00000003, 0),
    (AET_IO_CMD_SPECIFIC, 0x03, 0x00000000, 0),
    (AET_IO_CMD_SPECIFIC, 0x02, 0x00000009, 0),
    (AET_ONE_SHOT, 0x00, 0x00001234, AER_DW1_LIMIT_EXCEEDED),
    (AET_SMART, 0x01, 0x00000042, 0),
)


def build_aer_dw1():
    conn = Conn(0x9600, 1_701_560_000_000_000)
    for cid, (aet, aei, dw1, status) in enumerate(AER_DW1_EVENTS, 1):
        conn.emit(True, capsule_cmd_pdu(sqe(AQ_ASYNC_EVE_REQ, cid=cid)))
        conn.emit(False, capsule_resp_pdu(cid=cid, dw0=aev_dw0(aet, aei), dw1=dw1,
                                          status=status))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F549-F567 (build_admin_cqe_dw0) - Completion Queue
# Entry Dword 0 of Abort, Migration Receive and Controller Data Queue
# ---------------------------------------------------------------------------
#
# Abort Dword 0 bit 0 is IANP (NVMe Base 2.4 Figure 148).  Get Controller State
# (Migration Receive SEL 0h, Figure 409) Dword 0 bit 0 is CSUP (Figure 416).
# Create Controller Data Queue (SEL 0h, Figure 167) Dword 0 bits 15:00 are the
# CDQID created (Figure 174).  Each is decoded on a successful completion only;
# other operations and failed completions keep Dword 0 raw.  The commands are
# in-band because NVMe-MI 2.2 Figure 137 prohibits all three.
#
#   F1       Identify (06h) CID 1                     -> pins the queue as admin
#   F2/F3    Abort CID 2 (SQID 1, CID 42h); DW0 1      -> IANP 1
#   F4/F5    Abort CID 3; DW0 0                        -> IANP 0
#   F6/F7    Abort CID 4; Abort Command Limit Exceeded, DW0 1    -> raw
#   F8/F9    Migration Receive CID 5, SEL 0h, CNTLID 5; DW0 1    -> CSUP 1
#   F10/F11  Migration Receive CID 6, SEL 1h; DW0 1              -> raw
#   F12/F13  Migration Receive CID 7, SEL 0h; Invalid Field in Command,
#            DW0 1                                                -> raw
#   F14/F15  Controller Data Queue CID 8, Create, PC 1, CNTLID 5,
#            CDQSIZE 400h; DW0 7                                  -> CDQID 7
#   F16/F17  Controller Data Queue CID 9, Delete CDQID 7; DW0 7   -> raw
#   F18/F19  Controller Data Queue CID 10, Create; Invalid Controller Data
#            Queue, DW0 7                                         -> raw

AQ_ABORT = 0x08
AQ_MIGRATION_RECV = 0x42
AQ_CTRL_DATA_QUEUE = 0x45


def build_admin_cqe_dw0():
    conn = Conn(0x8F00, 1_701_540_000_000_000)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    for cid, opcode, cdw10, cdw11, cdw12, dw0, status in (
            (2, AQ_ABORT, (0x42 << 16) | 1, 0, 0, 1, 0),
            (3, AQ_ABORT, (0x43 << 16) | 1, 0, 0, 0, 0),
            (4, AQ_ABORT, (0x44 << 16) | 1, 0, 0, 1, sct1(0x03)),
            (5, AQ_MIGRATION_RECV, 0x00, 5, 0, 1, 0),
            (6, AQ_MIGRATION_RECV, 0x01, 0, 0, 1, 0),
            (7, AQ_MIGRATION_RECV, 0x00, 5, 0, 1, 0x02 << 1),
            (8, AQ_CTRL_DATA_QUEUE, 0x00, (5 << 16) | 1, 0x400, 7, 0),
            (9, AQ_CTRL_DATA_QUEUE, 0x01, 7, 0, 7, 0),
            (10, AQ_CTRL_DATA_QUEUE, 0x00, (5 << 16) | 1, 0x400, 7, sct1(0x37))):
        emit(True, capsule_cmd_pdu(sqe(opcode, cid=cid, cdw10=cdw10, cdw11=cdw11,
                                       cdw12=cdw12)))
        emit(False, capsule_resp_pdu(cid=cid, dw0=dw0, status=status))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F568-F589 (build_status_names) - Command Specific
# Status names on a fabric's Admin queue
# ---------------------------------------------------------------------------
#
# Some commands name a Command Specific Status value themselves: Set Features
# 15h (NVMe Base 2.4 Figure 554) and Sanitize Namespace 12h (Figure 455).
# Memory Range Set Management keeps both readings of 91h (Figure 105).
#
#   Admin queue, host port A
#   F1/F2    Connect QID 0; success
#   F3/F4    Set Features FID 19h; SC 15h      -> Figure 554 name + note
#   F5/F6    Set Features FID 19h; SC 2Bh      -> Figure 104 name
#   F7/F8    Sanitize Namespace; SC 12h        -> Figure 455 name + note
#   F9/F10   Sanitize Namespace; SC 3Ch        -> Figure 104 name
#   F11/F12  Namespace Management Delete; SC 15h
#                                              -> Namespace Insufficient Capacity
#   F13/F14  Memory Range Set Management; SC 91h -> both readings
#   F15/F16  Identify; SC 91h                  -> Authentication Required
#   I/O queue, host port B
#   F17/F18  Connect QID 1; success
#   F19/F20  Dataset Management (09h); SC 15h  -> undefined for the I/O command
#   No Connect (queue unknown), host port C
#   F21/F22  opcode 8Ch; SC 12h                -> Figure 104 name

STATUS_NAMES_IOQ_PORT = HOST_PORT + 1
STATUS_NAMES_UNKNOWN_PORT = HOST_PORT + 2
AQ_NS_MGMT = 0x0D
AQ_MEM_RANGE_SET_MGMT = 0x89
AQ_SANITIZE_NS = 0x8C


def build_status_names():
    conn = Conn(0x9700, 1_701_570_000_000_000)
    admin = (
        (connect_sqe(cid=1, qid=0), 0),
        (sqe(AQ_SET_FEATURES, cid=2, cdw10=0x19), sct1(0x15)),
        (sqe(AQ_SET_FEATURES, cid=3, cdw10=0x19), sct1(0x2B)),
        (sqe(AQ_SANITIZE_NS, cid=4, nsid=1, cdw10=0x4), sct1(0x12)),
        (sqe(AQ_SANITIZE_NS, cid=5, nsid=1, cdw10=0x4), sct1(0x3C)),
        (sqe(AQ_NS_MGMT, cid=6, nsid=1, cdw10=0x1), sct1(0x15)),
        (sqe(AQ_MEM_RANGE_SET_MGMT, cid=7), sct1(0x91)),
        (sqe(AQ_IDENTIFY, cid=8, cdw10=IDENTIFY_CNS_CTRL), sct1(0x91)),
    )
    io = (
        (connect_sqe(cid=1, qid=1), 0),
        (sqe(IOQ_DATASET_MGMT, cid=2, nsid=1), sct1(0x15)),
    )
    unknown = ((sqe(AQ_SANITIZE_NS, cid=1, nsid=1, cdw10=0x4), sct1(0x12)),)
    for port, cases in ((HOST_PORT, admin), (STATUS_NAMES_IOQ_PORT, io),
                        (STATUS_NAMES_UNKNOWN_PORT, unknown)):
        for command, status in cases:
            cid = struct.unpack_from('<H', command, 2)[0]
            conn.emit(True, capsule_cmd_pdu(command), port)
            conn.emit(False, capsule_resp_pdu(cid=cid, status=status), port)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F590-F658 (build_cut_commands) - commands cut short in
# the capture, replies whole
# ---------------------------------------------------------------------------
#
# A snap length can cut the SQE before a field that selects how the reply is
# read, such as OFST, CNS, LID, SEL or FCTYPE. The reply then stays raw with
# one note, and Info does not name its structure. "cut N": the capture holds
# the first N bytes of the 64-byte SQE.
#
#   Admin queue, host port A
#   F1/F2    Connect QID 0; success
#   F3/F4    Property Get CC, cut 22        -> CID, FCTYPE; value raw + note
#   F5/F6    Property Set CC, cut 22        -> CQE Info names no property
#   F7/F8    Property Get CC, cut 42        -> ATTRIB; value raw + note
#   F9/F10   Property Get CC, cut 54        -> OFST captured: CC as before
#   F11-F13  Identify CNS 02h, cut 22       -> data raw + note
#   F14-F16  Get Log Page LID 02h, cut 22   -> data raw + note
#   F17-F19  Get Log Page LID 02h, LPOL 4, cut 54 (no CSI)  -> raw + note
#   F20-F22  Identify CNS 06h CSI 02h, cut 44 (no CSI)      -> raw + note
#   F23-F25  Identify CNS 01h, cut 54       -> Identify Controller as before
#   F26-F28  Security Receive SECP 01h, AL 512, cut 22      -> raw + note
#   F29-F32  Security Send SECP 01h, TL 64, cut 22; R2T; H2CData -> raw + note
#   F33/F34  Namespace Management SEL 1h, cut 22   -> Dword 0 raw + note
#   F35/F36  Controller Data Queue SEL 1h, cut 22  -> Dword 0 raw + note
#   F37/F38  Migration Receive SEL 1h, cut 22      -> Dword 0 raw + note
#   F39/F40  Namespace Management SEL 0h, cut 44   -> NSID 7 as before
#   F41/F42  Namespace Management SEL 1h, cut 22; SC 15h -> raw, no note
#   F43/F44  Asynchronous Event Request, cut 22    -> Dword 0 as before
#   Host port B
#   F45/F46  Connect QID 1, cut 46          -> CID, FCTYPE and QID
#   Host port A
#   F47/F48  Get Features FID 01h SEL 3h, cut 54   -> capabilities as before
#   F49/F50  Get Features FID 01h SEL 3h, cut 41   -> Dword 0 raw + note
#   F51/F52  Connect, cut 4 (no FCTYPE)     -> CQE names no command; raw + note
#   F53-F55  Get Features Host Identifier, EXHID 1, cut 46  -> data raw + note
#   F56-F58  Get Features Host Identifier, EXHID 1, cut 54  -> 128-bit HOSTID
#   F59-F62  Set Features LBA Range Type, NUM 3, cut 46; R2T; H2CData
#                                           -> data raw + note
#   F63-F65  Authentication Receive, cut 4  -> data and CQE name no command
#   F66-F69  Authentication Send, cut 4; R2T; H2CData -> the same

CUT_COMMANDS_PORT_B = HOST_PORT + 1
CUT_HEADERS = 14 + 20 + 20 + 8   # Ethernet, IPv4, TCP, NVMe/TCP common header


def build_cut_commands():
    conn = Conn(0x9800, 1_701_580_000_000_000)

    def cut(command, sqe_bytes, port=HOST_PORT):
        conn.emit(True, capsule_cmd_pdu(command), port,
                  caplen=CUT_HEADERS + sqe_bytes)

    def respond(cid, dw0=0, status=0, data=None):
        if data is not None:
            conn.emit(False, c2h_data_pdu(cid=cid, payload=data, pdo=24, last=True))
        conn.emit(False, capsule_resp_pdu(cid=cid, dw0=dw0, status=status))

    def buffered(command, length):
        return sqe_with_sgl(command, sgl_descriptor(0x5, SGL_SUB_CMD_DATA_BUFFER,
                                                    bytes(8), length, bytes(3)))

    def prop(cid, fctype, value=0):
        return sqe(FABRICS_OPC, cid=cid, nsid=fctype, cdw11=PROP_OFFSET_CC,
                   cdw12=value)

    def data(length):
        # NSIDs 1 and 2 to an NS list; Critical Warning 01h to a SMART page.
        return struct.pack('<II', 1, 2) + bytes(length - 8)

    conn.emit(True, capsule_cmd_pdu(connect_sqe(cid=1, qid=0)))
    conn.emit(False, capsule_resp_pdu(cid=1))                              # F1-F2
    cut(prop(2, FCTYPE_PROP_GET), 22)
    respond(2, dw0=0x00460001)                                             # F3-F4
    cut(prop(3, FCTYPE_PROP_SET, 0x00460001), 22)
    respond(3)                                                             # F5-F6
    cut(prop(4, FCTYPE_PROP_GET), 42)
    respond(4, dw0=0x00460001)                                             # F7-F8
    cut(prop(5, FCTYPE_PROP_GET), 54)
    respond(5, dw0=0x00460001)                                             # F9-F10
    cut(buffered(sqe(AQ_IDENTIFY, cid=6, cdw10=0x02), 4096), 22)
    respond(6, data=data(4096))                                            # F11-F13
    cut(buffered(sqe(AQ_GET_LOG_PAGE, cid=7, cdw10=(127 << 16) | 0x02), 512), 22)
    respond(7, data=data(512))                                             # F14-F16
    cut(buffered(sqe(AQ_GET_LOG_PAGE, cid=8, cdw10=(126 << 16) | 0x02,
                     cdw12=4), 508), 54)
    respond(8, data=data(508))                                             # F17-F19
    cut(buffered(sqe(AQ_IDENTIFY, cid=9, cdw10=0x06, cdw11=0x02 << 24), 4096), 44)
    respond(9, data=data(4096))                                            # F20-F22
    cut(buffered(sqe(AQ_IDENTIFY, cid=10, cdw10=IDENTIFY_CNS_CTRL), 4096), 54)
    respond(10, data=data(4096))                                           # F23-F25
    cut(buffered(sqe(AQ_SECURITY_RECV, cid=11, cdw10=0x01000100, cdw11=512), 512), 22)
    respond(11, data=data(512))                                            # F26-F28
    cut(buffered(sqe(AQ_SECURITY_SEND, cid=12, cdw10=0x01000100, cdw11=64), 64), 22)
    conn.emit(False, r2t_pdu(cid=12, ttag=12, r2to=0, r2tl=64))
    conn.emit(True, h2c_data_pdu(cid=12, payload=bytes([0x10]) * 64, pdo=24,
                                 ttag=12, last=True))
    respond(12)                                                            # F29-F32
    for cid, opcode in ((13, AQ_NS_MGMT), (14, AQ_CTRL_DATA_QUEUE),
                        (15, AQ_MIGRATION_RECV)):
        cut(sqe(opcode, cid=cid, cdw10=0x1), 22)
        respond(cid)                                                       # F33-F38
    cut(sqe(AQ_NS_MGMT, cid=16, cdw10=0x0), 44)
    respond(16, dw0=7)                                                     # F39-F40
    cut(sqe(AQ_NS_MGMT, cid=17, cdw10=0x1), 22)
    respond(17, dw0=7, status=sct1(0x15))                                  # F41-F42
    cut(sqe(AQ_ASYNC_EVE_REQ, cid=18), 22)
    respond(18, dw0=0x00020102)                                            # F43-F44
    cut(connect_sqe(cid=1, qid=1), 46, CUT_COMMANDS_PORT_B)
    conn.emit(False, capsule_resp_pdu(cid=1), CUT_COMMANDS_PORT_B)         # F45-F46
    for cid, sqe_bytes in ((19, 54), (20, 41)):
        cut(sqe(AQ_GET_FEATURES, cid=cid, cdw10=(3 << 8) | 0x01), sqe_bytes)
        respond(cid, dw0=0x7)                                              # F47-F50
    cut(sqe(FABRICS_OPC, cid=21, nsid=FCTYPE_CONNECT), 4)
    respond(21, dw0=0x00010002)                                            # F51-F52
    for cid, sqe_bytes in ((22, 46), (23, 54)):
        cut(buffered(sqe(AQ_GET_FEATURES, cid=cid, cdw10=0x81, cdw11=1), 16),
            sqe_bytes)
        respond(cid, data=bytes(range(16)))                                # F53-F58
    cut(buffered(sqe(AQ_SET_FEATURES, cid=24, cdw10=0x03, cdw11=3), 256), 46)
    conn.emit(False, r2t_pdu(cid=24, ttag=24, r2to=0, r2tl=256))
    conn.emit(True, h2c_data_pdu(cid=24, payload=bytes(256), pdo=24, ttag=24,
                                 last=True))
    respond(24)                                                            # F59-F62
    cut(sqe(FABRICS_OPC, cid=25, nsid=FCTYPE_AUTH_RECV, cdw11=64), 4)
    respond(25, data=bytes(64))                                            # F63-F65
    cut(sqe(FABRICS_OPC, cid=26, nsid=FCTYPE_AUTH_SEND, cdw11=64), 4)
    conn.emit(False, r2t_pdu(cid=26, ttag=26, r2to=0, r2tl=64))
    conn.emit(True, h2c_data_pdu(cid=26, payload=bytes(64), pdo=24, ttag=26,
                                 last=True))
    respond(26)                                                            # F66-F69
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F659-F676 (build_pdu_fields) - common header FLAGS,
# digests, ICReq/ICResp alignment and Termination Requests
# ---------------------------------------------------------------------------
#
# Each PDU type defines its own FLAGS bits, HPDA, CPDA and MAXR2T are 0's based
# (NVMe/TCP 1.3 Figures 26 to 37), and digests are little endian CRC32C values
# (sections 2 and 3.3.1.1).  A KDReq or KDResp has no padding and an Obsolete
# PDO, 0 here: its data follows the header and its digest.
#
#   Kickstart discovery connection, host port A
#   F1   ICReq, KDCONN, HPDA 3, DGST 3, MAXR2T 0
#   F2   ICResp, CPDA 0Fh, DGST 3
#   F3   KDReq, HDGST, DDGST
#   F4   KDReq, DDGST
#   F5   KDReq, HDGST, DDGST inverted       -> a bad data digest
#   F6   KDResp, HDGST, DDGST
#   Host port B
#   F7   ICReq, HPDA 32 (out of range), MAXR2T FFFFFFFFh
#   F8   ICResp, CPDA 32 (out of range)
#   F9   Identify CID 2
#   F10  C2HData CID 2, LAST_PDU, Reserved bytes 11:10 = 1234h
#   F11  CapsuleResp CID 2, HDGST, Reserved FLAGS bit 2 set
#   F12  R2T CID 3, TTAG 7
#   F13  H2CData CID 3 (no command), TTAG 7, LAST_PDU, Reserved FLAGS bit 3 set
#   F14  H2CTermReq, FES 03h, FEI = F11's HDGST
#   F15  C2HTermReq, FES 07h
#   F16  H2CTermReq, FES FFFFh
#   F17  H2CTermReq, HLEN and PLEN 8        -> no PDU specific header
#   F18  H2CTermReq, FES 01h, FEI 8, capture cut after FEI

NVME_TCP_KDREQ = 0x0A
NVME_TCP_KDRESP = 0x0B
NVME_TCP_F_KDCONN = 0x80
NVME_TCP_FES_HDR_DIGEST_ERR = 0x03
PDU_FIELDS_PORT_B = HOST_PORT + 1
KICKSTART_RECORD = (bytes([3, 1]) + b'8009'.ljust(32) + b'10.0.0.9'.ljust(256))
KDRESP_CDCNQN = b'nqn.2014-08.org.nvmexpress.discovery'.ljust(256, b'\0')


def ic_pdu_with(pdu, flags, pda, last_dword):
    """`pdu` (icreq_pdu() or icresp_pdu()) with FLAGS, HPDA or CPDA, both
    digests enabled, and MAXR2T or MAXH2CDATA."""
    return (pdu[:1] + bytes([flags]) + pdu[2:10]
            + struct.pack('<BBI', pda, 3, last_dword) + pdu[16:])


def kd_pdu(pdu_type, psh, data, hdgst=True, corrupt_ddgst=False):
    """KDReq (NVMe/TCP 1.3 Figure 35) or KDResp (Figure 37) with a DDGST."""
    hlen = 8 + len(psh)
    flags = NVME_TCP_F_DDGST | (NVME_TCP_F_HDGST if hdgst else 0)
    hdgst_len = NVME_TCP_DIGEST_LENGTH if hdgst else 0
    unit = struct.pack('<BBBBI', pdu_type, flags, hlen, 0,
                       hlen + hdgst_len + len(data) + NVME_TCP_DIGEST_LENGTH) + psh
    if hdgst:
        unit += struct.pack('<I', crc32c(unit))
    return unit + data + struct.pack('<I', crc32c(data) ^ (0xFFFFFFFF * corrupt_ddgst))


def build_pdu_fields():
    conn = Conn(0x9900, 1_701_590_000_000_000)
    emit = conn.emit
    emit(True, ic_pdu_with(icreq_pdu(), NVME_TCP_F_KDCONN, 3, 0))
    emit(False, ic_pdu_with(icresp_pdu(), 0, 0x0F, IC_MAXH2CDATA))
    psh = struct.pack('<HH', 1, 16)                 # NUMKR, NUMDIE
    emit(True, kd_pdu(NVME_TCP_KDREQ, psh, KICKSTART_RECORD))
    emit(True, kd_pdu(NVME_TCP_KDREQ, psh, KICKSTART_RECORD, hdgst=False))
    emit(True, kd_pdu(NVME_TCP_KDREQ, psh, KICKSTART_RECORD, corrupt_ddgst=True))
    emit(False, kd_pdu(NVME_TCP_KDRESP, bytes([1, 0]), KDRESP_CDCNQN))     # F1-F6

    port = PDU_FIELDS_PORT_B
    emit(True, ic_pdu_with(icreq_pdu(), 0, 32, 0xFFFFFFFF), port)
    emit(False, ic_pdu_with(icresp_pdu(), 0, 32, IC_MAXH2CDATA), port)
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=2, cdw10=IDENTIFY_CNS_CTRL)), port)
    data = c2h_data_pdu(cid=2, payload=bytes(range(64)), pdo=24, last=True)
    emit(False, data[:10] + b'\x34\x12' + data[12:], port)
    resp = capsule_resp_pdu(cid=2)
    resp = struct.pack('<BBBBI', NVME_TCP_RSP, NVME_TCP_F_HDGST | 0x04, 24, 0,
                       24 + NVME_TCP_DIGEST_LENGTH) + resp[8:]
    hdgst = crc32c(resp)
    emit(False, resp + struct.pack('<I', hdgst), port)
    emit(False, r2t_pdu(cid=3, ttag=7, r2to=0, r2tl=64), port)
    data = h2c_data_pdu(cid=3, payload=bytes(64), pdo=24, ttag=7, last=True)
    emit(True, data[:1] + bytes([data[1] | 0x08]) + data[2:], port)        # F7-F13
    emit(True, termreq_pdu(NVME_TCP_H2C_TERM, NVME_TCP_FES_HDR_DIGEST_ERR, hdgst), port)
    emit(False, termreq_pdu(NVME_TCP_C2H_TERM, 0x07), port)
    emit(True, termreq_pdu(NVME_TCP_H2C_TERM, 0xFFFF), port)
    emit(True, struct.pack('<BBBBI', NVME_TCP_H2C_TERM, 0, 8, 0, 8), port)
    emit(True, termreq_pdu(NVME_TCP_H2C_TERM, NVME_TCP_FES_INVALID_PDU_HDR, 8),
         port, caplen=14 + 20 + 20 + 14)                                   # F14-F18
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng (build_list_ends) - where a log page or list ends when
# the host reads past it, or a window does not hold its count
# ---------------------------------------------------------------------------
#
# A controller returns undefined bytes past the end of a log page (NVMe Base 2.4
# Figure 204).  The end is NUMREC (Figure 322), NLSLNE (NVM Command Set 1.3
# Figure 113), NRGD or NRAD (Base 2.4 Figures 286 and 289) or BPSZ (Figure 280),
# in the page's header and so perhaps in another C2HData PDU of the command, or
# in none.  "[a:b]" is a PDU holding page bytes a to b - 1.  The fill past the
# end is A5h where the count is known, else 0.
#
#   F1       Identify CNS 01h, CID 1               -> an Admin queue
#   Discovery (LID 70h)
#   F2/F3    NUMREC 0, [0:2048]
#   F4-F6    NUMREC 0, [0:1024] [1024:2048]
#   F7-F9    NUMREC 1, [0:16] [16:3072]            -> cut before RECFMT
#   F10/F11  LPO 16, TDLPL 1024, [16:2048]         -> NUMREC not read
#   F12-F14  OT, index 0, NUMREC 0, [0:1024] [1024:2048]
#   F15/F16  LPO 1024, two entries                 -> NUMREC not read
#   LBA Status Information (LID 0Eh); elements NSID 1 (one range) and NSID 2
#   F17-F19  NLSLNE 0, [0:16] [16:64]
#   F20-F22  NLSLNE 2, [0:8] [8:112]
#   F23/F24  LPO 16, the two elements and 48 zero bytes
#   F25/F26  LPO 16, 48 zero bytes
#   Predictable Latency Per NVM Set (LID 0Ah)
#   F27/F28  152 bytes                             -> ends before 511:152
#   F29/F30  156 bytes
#   Reachability Groups (LID 1Ah) and Associations (LID 1Bh); descriptors 1
#   (one NSID) and 2 (none)
#   F31/F32  1Ah, LPO 16, 64 zero bytes after them
#   F33-F35  1Ah, NRGD 2, [0:16] [16:148]
#   F36/F37  1Bh, OT, index 1, 64 zero bytes after them
#   F38-F40  1Ah, NRGD 0, [0:16] [16:80]
#   F41-F43  1Ah, OT, index 0, NRGD 2, [0:16] [16:148]
#   Host Discovery (LID 71h), OT, index 1: one entry of TEL 1052
#   F44/F45  512 zero bytes after it
#   F46-F49  [0:8] [8:256] [256:1052]              -> [8:256] is zero, inside
#                                                     the entry
#   Boot Partition (LID 15h)
#   F50/F51  BPSZ 0, 256 bytes
#   F52-F54  BPSZ 1, [0:64] [131056:131152]        -> 32 bytes of the partition
#                                                     (the PDUs between are not
#                                                     in the capture)
#   Identify CNS 03h: descriptors NIDT 1h, 2h and 4h (37 bytes)
#   F55-F57  [0:28] [28:4096]                      -> ends in descriptor 1
#   F58/F59  [0:14]                                -> ends 2 bytes into it
#   F60/F61  [0:4096]
#   Security Receive SECP 00h, a length above what AL returns
#   F62/F63  SPSP 0000h, AL 8, length 5            -> no list entry returned
#   F64/F65  SPSP 0002h, AL 12, length 100
#   Discovery again, NUMREC not read; one entry, then zero bytes
#   F66/F67  LPO 1024, 2048 zero bytes
#   F68/F69  LPO 2048                              -> zero bytes only
#   F70/F71  LPO 1024, EXTDLPE, TEL 1052, 1024 zero bytes
#   F72/F73  LPO 16, TDLPL 2048, 1024 zero bytes   -> TDLPL ends the list
#   F74/F75  OT, index 0, [1024:3072]              -> no entry length known
#   Get Features data, all of 512 bytes, at the edges of its last Reserved field
#   F76-F78  FID 13h, [0:56] [56:512]
#   F79-F81  FID 13h, [0:512] [512:768]            -> past the structure
#   F82-F84  FID 16h, [0:6] [6:512]
#   F85-F87  FID 16h, [0:512] [512:768]

NVME_LID_PRED_LAT = 0x0A
NVME_LID_LBA_STATUS = 0x0E
NVME_LID_BOOT_PARTITION = 0x15
NVME_LID_REACH_GROUPS = 0x1A
NVME_LID_REACH_ASSOC = 0x1B
NVME_LID_HOST_DISCOVERY = 0x71
GLP_OT = 1 << 23                                  # CDW14: LPO is an index
GLP_EXTDLPE = 1 << 8                              # CDW10, for LID 70h


def host_discovery_entry():
    """A Host Extended Discovery Log Page Entry (NVMe Base 2.4 Figure 325):
    TRTYPE TCP, ADRFAM IPv4, HOSTNQN, TEL 1052 and a Host Identifier."""
    r = bytearray(1052)
    r[0:2] = b'\x03\x01'
    nqn = b'nqn.2026-12.com.example:host'
    r[256:256 + len(nqn)] = nqn
    struct.pack_into('<IH', r, 1024, len(r), 1)         # TEL, NUMEXAT
    struct.pack_into('<HH', r, 1032, 1, 16)             # EXATTYPE, EXATLEN
    r[1036:] = bytes(range(1, 17))
    return bytes(r)


def build_list_ends():
    conn = Conn(0x9A00, 1_701_600_000_000_000)
    cids = itertools.count(1)

    def reply(command, page, windows, first=0):
        """`command`, then a C2HData for each page byte range; `first` is the
        page byte at the start of the transfer."""
        cid = struct.unpack_from('<H', command, 2)[0]
        conn.emit(True, capsule_cmd_pdu(command))
        for start, end in windows:
            conn.emit(False, c2h_data_pdu(cid=cid, payload=page[start:end],
                                          datao=start - first, pdo=NVME_TCP_DATA_PDU_SIZE))

    def log(lid, page, *cuts, lpo=0, index=None):
        """Get Log Page of page[lpo:], split at the page bytes `cuts`; with an
        `index`, page[lpo:] is what that index selects."""
        command = bytearray(get_log_page_sqe(next(cids), lid, len(page) - lpo,
                                             lpo if index is None else index))
        struct.pack_into('<I', command, 56, 0 if index is None else GLP_OT)
        ends = (lpo, *cuts, len(page))
        reply(bytes(command), page, itertools.pairwise(ends), lpo)

    fill = b'\xA5'
    conn.emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=next(cids),
                                        cdw10=IDENTIFY_CNS_CTRL)))              # F1

    empty = discovery_log_page(0, 0)
    log(NVME_LID_DISCOVERY, empty + fill * 1024)                                # F2-F3
    log(NVME_LID_DISCOVERY, empty + fill * 1024, 1024)                          # F4-F6
    log(NVME_LID_DISCOVERY, discovery_log_page(1, 1) + fill * 1024, 16)         # F7-F9
    header_only = bytearray(empty)
    struct.pack_into('<I', header_only, 20, DISCOVERY_HDR_LEN)                  # TDLPL
    log(NVME_LID_DISCOVERY, bytes(header_only) + fill * 1024, lpo=16)           # F10-F11
    log(NVME_LID_DISCOVERY, empty + fill * 1024, 1024, index=0)                 # F12-F14
    log(NVME_LID_DISCOVERY, discovery_log_page(2, 2), lpo=1024)                 # F15-F16

    elements = (struct.pack('<IIB7x', 1, 1, 0x11) + struct.pack('<QI4x', 0x1000, 7)
                + struct.pack('<IIB7x', 2, 0xFFFFFFFF, 0x11))
    log(NVME_LID_LBA_STATUS, struct.pack('<IIIxxH', 16, 0, 0, 1) + fill * 48, 16)  # F17-F19
    log(NVME_LID_LBA_STATUS, struct.pack('<IIIxxH', 64, 2, 8, 1) + elements
        + fill * 48, 8)                                                         # F20-F22
    log(NVME_LID_LBA_STATUS, bytes(16) + elements + bytes(48), lpo=16)          # F23-F24
    log(NVME_LID_LBA_STATUS, bytes(64), lpo=16)                                 # F25-F26

    for size in (152, 156):
        log(NVME_LID_PRED_LAT, b'\x01' + bytes(size - 1))                       # F27-F30

    groups = (struct.pack('<IIQ16xI', 1, 1, 1, 1) + struct.pack('<IIQ16x', 2, 0, 1))
    header = struct.pack('<QH6x', 1, 2)
    log(NVME_LID_REACH_GROUPS, header + groups + bytes(64), lpo=16)             # F31-F32
    log(NVME_LID_REACH_GROUPS, header + groups + fill * 64, 16)                 # F33-F35
    assocs = (struct.pack('<IIQB15xI', 1, 1, 1, 1, 1)
              + struct.pack('<IIQB15x', 2, 0, 1, 1))
    log(NVME_LID_REACH_ASSOC, assocs + bytes(64), index=1)                      # F36-F37
    log(NVME_LID_REACH_GROUPS, struct.pack('<QH6x', 1, 0) + fill * 64, 16)      # F38-F40
    log(NVME_LID_REACH_GROUPS, header + groups + fill * 64, 16, index=0)        # F41-F43

    host = host_discovery_entry()
    log(NVME_LID_HOST_DISCOVERY, host + bytes(512), index=1)                    # F44-F45
    log(NVME_LID_HOST_DISCOVERY, host, 8, 256, index=1)                         # F46-F49

    log(NVME_LID_BOOT_PARTITION, struct.pack('<B3xI8x', 0x15, 0) + fill * 240)  # F50-F51
    partition = (struct.pack('<B3xI8x', 0x15, 1) + bytes([0xB0]) * (128 << 10)
                 + fill * 64)
    reply(get_log_page_sqe(next(cids), NVME_LID_BOOT_PARTITION, len(partition)),
          partition, ((0, 64), (131056, len(partition))))                       # F52-F54

    descriptors = (b'\x01\x08\0\0' + bytes(range(0x80, 0x88))
                   + b'\x02\x10\0\0' + bytes(range(0x10, 0x20))
                   + b'\x04\x01\0\0\x02').ljust(4096, b'\0')
    for windows in (((0, 28), (28, 4096)), ((0, 14),), ((0, 4096),)):
        reply(sqe(AQ_IDENTIFY, cid=next(cids), nsid=1, cdw10=0x03),
              descriptors, windows)                                             # F55-F61

    for spsp, data in ((0x0000, struct.pack('>6xH', 5)),
                       (0x0002, struct.pack('>I', 100) + b'FIPS 140')):
        reply(sqe(AQ_SECURITY_RECV, cid=next(cids), cdw10=spsp << 8, cdw11=len(data)),
              data, ((0, len(data)),))                                          # F62-F65

    page = discovery_log_page(1, 1) + bytes(2048)
    log(NVME_LID_DISCOVERY, page, lpo=1024)                                     # F66-F67
    log(NVME_LID_DISCOVERY, page, lpo=2048)                                     # F68-F69
    extended = host + bytes(1024)       # Figure 321 has TEL and NUMEXAT there too
    reply(sqe(AQ_GET_LOG_PAGE, cid=next(cids), cdw12=1024,
              cdw10=(len(extended) // 4 - 1) << 16 | GLP_EXTDLPE | NVME_LID_DISCOVERY),
          extended, ((0, len(extended)),))                                      # F70-F71
    bounded = bytearray(page[:3072])
    struct.pack_into('<I', bounded, 20, 2048)                                   # TDLPL
    log(NVME_LID_DISCOVERY, bytes(bounded), lpo=16)                             # F72-F73
    command = bytearray(get_log_page_sqe(next(cids), NVME_LID_DISCOVERY, 3072))
    struct.pack_into('<I', command, 56, GLP_OT)
    reply(bytes(command), page, ((1024, 3072),))                                # F74-F75

    feature = bytes(range(1, 256)) * 4
    for fid, cuts in ((0x13, (56, 512)), (0x13, (512, 768)),
                      (0x16, (6, 512)), (0x16, (512, 768))):
        reply(sqe(AQ_GET_FEATURES, cid=next(cids), cdw10=fid), feature,
              ((0, cuts[0]), cuts))                                             # F76-F87
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng (build_special_values) - values that mean "none", "not
# reported" or "Reserved", or that only one kind of queue uses
# ---------------------------------------------------------------------------
#
# Figures are those of NVMe Base 2.4 unless named.  Each odd frame is a command,
# the next one its CapsuleResp or, for Get Log Page, its C2HData.
#
#   Host port 55000, the Admin Queue
#   F1       Connect, QID 0, KATO 5000 ms           -> Figure 635
#   F3       Property Set CC, PUS 2h, CSS 3h, SHN 0  -> Figures 643 and 41
#   F5/F6    Property Get CAP: TO 0Ah, CSS 41h       -> Figure 36
#   F7-F14   Asynchronous Event Requests: AET 4h AEI 04h, AET 2h AEI F6h, AET 5h
#            AEI 01h (all Reserved), AET 7h AEI 21h (vendor specific)
#   F15/F16  Get Features FID 85h, Dword 0 0h        -> Figure 542 note 1
#   F17      Set Features FID 85h, CDW11 0h
#   F19/F20  Error Information, TRTYPE and PEL 0h FFFFh, 3h 0328h, 4h 07FFh
#            (Figure 212)
#   F21/F22  Discovery, one entry, TRTYPE 0h         -> Figure 320
#   F23-F26  Endurance Group: EE, TEGCAP and UEGCAP 0h, then 3, 2^40 and 4096
#            (Figure 225)
#   F27-F30  LBA Status Information: ESTULB FFFFFFFFh with NLRD FFFFFFFFh and 1,
#            then ESTULB 0h and no element (NVM Command Set 1.3 Figures 113, 114)
#   F31-F36  Sanitize Status: MNSOIP 0h, FFFFFFFFh and 4 (Figure 312)
#   F37/F38  ANA: Change Count 0h in the header, 0h and 7 in the two
#            descriptors (Figures 230 and 231)
#   Host port 55001, an I/O Queue
#   F39      Connect, QID 16, PRIOCLASS 1h, KATO 5000 ms

SPECIAL_VALUES_IOQ_PORT = HOST_PORT + 1


def build_special_values():
    conn = Conn(0x9B00, 1_701_610_000_000_000)
    cids = itertools.count(1)

    def exchange(command, dw0=0, dw1=0, data=None, port=HOST_PORT):
        cid = next(cids)
        command = command[:2] + struct.pack('<H', cid) + command[4:]
        conn.emit(True, capsule_cmd_pdu(command), port)
        if data is None:
            conn.emit(False, capsule_resp_pdu(cid=cid, dw0=dw0, dw1=dw1), port)
        else:
            conn.emit(False, c2h_data_pdu(cid=cid, payload=data,
                                          pdo=NVME_TCP_DATA_PDU_SIZE), port)

    def connect(qid, prioclass, port):
        exchange(sqe(FABRICS_OPC, cid=0, nsid=FCTYPE_CONNECT, cdw10=qid << 16,
                     cdw11=(prioclass << 16) | 31, cdw12=5000), port=port)

    def log(lid, page):
        exchange(get_log_page_sqe(0, lid, len(page)), data=page)

    connect(0, 0, HOST_PORT)                                                # F1-F2
    exchange(sqe(FABRICS_OPC, cid=0, nsid=FCTYPE_PROP_SET, cdw10=2,
                 cdw11=PROP_OFFSET_CC, cdw12=3 << 4))                       # F3-F4
    exchange(sqe(FABRICS_OPC, cid=0, nsid=FCTYPE_PROP_GET, cdw10=1),
             dw0=0x0A << 24 | 0x7F, dw1=0x41 << 5)                          # F5-F6
    for dw0 in (aev_dw0(4, 0x04), aev_dw0(2, 0xF6, 0x70), aev_dw0(5, 0x01, 0x03),
                aev_dw0(7, 0x21, 0xC5)):
        exchange(sqe(AQ_ASYNC_EVE_REQ, cid=0), dw0=dw0)                     # F7-F14
    exchange(sqe(AQ_GET_FEATURES, cid=0, cdw10=BPWPC_FID))                  # F15-F16
    exchange(sqe(AQ_SET_FEATURES, cid=0, cdw10=BPWPC_FID))                  # F17-F18

    log(0x01, b''.join(struct.pack('<Q6xH13xB34x', 9 - i, pel, trtype)
                       for i, (trtype, pel) in enumerate((
                           (0, 0xFFFF), (3, 0x0328), (4, 0x07FF)))))        # F19-F20
    discovery = bytearray(discovery_log_page(1, 1))
    discovery[DISCOVERY_HDR_LEN] = 0                                        # TRTYPE
    log(NVME_LID_DISCOVERY, bytes(discovery))                               # F21-F22
    for ee, tegcap, uegcap in ((0, 0, 0), (3, 1 << 40, 4096)):
        log(0x09, struct.pack('<32xQ120xQ8xQ8x320x', ee, tegcap, uegcap))   # F23-F26
    log(0x0E, struct.pack('<IIIxxH', 64, 2, 0xFFFFFFFF, 1)
        + struct.pack('<IIB7x', 1, 0xFFFFFFFF, 0x11)
        + struct.pack('<IIB7x', 2, 1, 0x11) + struct.pack('<QI4x', 0x1000, 7))
    log(0x0E, struct.pack('<IIIxxH', 16, 0, 0, 1))                          # F27-F30
    for mnsoip in (0, 0xFFFFFFFF, 4):
        log(0x81, struct.pack('<40xI468x', mnsoip))                         # F31-F36
    log(NVME_LID_ANA, struct.pack('<QH6x', 0, 2) + struct.pack('<IIQB15x', 1, 0, 0, 1)
        + struct.pack('<IIQB15x', 2, 0, 7, 1))                              # F37-F38

    connect(16, 1, SPECIAL_VALUES_IOQ_PORT)                                 # F39-F40
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng (build_admin_dword_bits) - every bit of a partly
# decoded Admin command dword
# ---------------------------------------------------------------------------
#
# The Manage Exported commands define CDW10 bits 15:08 (MOS) and 31:16 (MOSE)
# per operation (NVMe Base 2.4 Figures 369, 375, 397 and 618).  Bits that an
# operation or a command does not define are reserved.
#
#   F1/F2  Connect QID 0; success
#   F3     Exported Receive, List Exported Controllers   -> ECNTLID 1234h
#   F4     Exported Receive, List Exported Ports         -> EPID 5678h
#   F5     Exported Receive, SEL C0h, vendor specific    -> MOS 12h, MOSE ABCDh
#   F6     Exported Send, SEL FFh, vendor specific       -> MOS 12h, MOSE ABCDh
#   F7     Exported Namespace, Associate                 -> ANDSF 1
#   F8/F9  Exported Port, Create                         -> GEPID 1, then 0
#   F10-F17 the exported commands, reserved bits set
#   F18    Exported Namespace, SEL C0h                   -> Reserved, not vendor
#   F19    Exported Receive, SEL BFh                     -> Reserved, not vendor
#   F20-F25 other commands, all reserved bits set; F21 (Namespace Management
#          Delete) has no field in CDW11, which stays raw

AQ_NS_ATTACH = 0x15
AQ_VIRT_MGMT = 0x1C
AQ_CAP_MGMT = 0x20
AQ_EXP_SUBSYS_RECV = 0x2A
AQ_EXP_SUBSYS_SEND = 0x2D
AQ_EXP_NS = 0x31
AQ_EXP_PORT = 0x35


def build_admin_dword_bits():
    conn = Conn(0xA500, 1_701_650_000_000_000)
    conn.emit(True, capsule_cmd_pdu(connect_sqe(cid=1, qid=0)))
    conn.emit(False, capsule_resp_pdu(cid=1))                              # F1-F2
    for cid, (opcode, cdw10, cdw11, cdw13) in enumerate((
            (AQ_EXP_SUBSYS_RECV, 0x12340003, 0, 0),
            (AQ_EXP_SUBSYS_RECV, 0x56780004, 0, 0),
            (AQ_EXP_SUBSYS_RECV, 0xABCD12C0, 0, 0),
            (AQ_EXP_SUBSYS_SEND, 0xABCD12FF, 0, 0),
            (AQ_EXP_NS, 0x00000101, 0, 0),
            (AQ_EXP_PORT, 0x00000101, 0, 0),
            (AQ_EXP_PORT, 0x00000001, 0, 0),                               # F3-F9
            (AQ_EXP_SUBSYS_RECV, 0xFFFFFE00, 0, 0),    # Create
            (AQ_EXP_SUBSYS_RECV, 0x1234FF03, 0, 0),    # List Exported Controllers
            (AQ_EXP_SUBSYS_RECV, 0xFFFFFF05, 0, 0),    # Get Configuration State
            (AQ_EXP_SUBSYS_SEND, 0xFFFFFF02, 0, 0),    # Change Access Mode
            (AQ_EXP_SUBSYS_SEND, 0xFFFFFF03, 0, 0),    # Grant Host Access
            (AQ_EXP_NS, 0xFFFF0101, 0, 0),             # Associate
            (AQ_EXP_NS, 0xFFFFFF02, 0, 0),             # Disassociate
            (AQ_EXP_PORT, 0xFFFFFF01, 0, 0),           # Create               F10-F17
            (AQ_EXP_NS, 0xABCD12C0, 0, 0),
            (AQ_EXP_SUBSYS_RECV, 0xABCD12BF, 0, 0),                        # F18-F19
            (AQ_NS_MGMT, 0xFFFFFFF0, 0x02FFFFFF, 0),   # Create, CSI 2h
            (AQ_NS_MGMT, 0xFFFFFFF1, 0x00FFFFFF, 0),   # Delete
            (AQ_NS_ATTACH, 0xFFFFFFF1, 0, 0),
            (AQ_VIRT_MGMT, 0x0005F9F8, 0xFFFF0003, 0),
            (AQ_CAP_MGMT, 0x0007FFF2, 0, 0),
            (AQ_GET_LBA_STATUS, 0, 0, 0x10FF0008)), 2):                    # F20-F25
        conn.emit(True, capsule_cmd_pdu(sqe(opcode, cid=cid, cdw10=cdw10,
                                            cdw11=cdw11, cdw13=cdw13)))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng (build_identify_values) - Identify fields whose 0h is
# not a quantity, or that another bit makes reserved, and their units
# ---------------------------------------------------------------------------
#
# Each command is followed by one C2HData PDU per window of its structure.
# "Base" is NVMe Base 2.4, "CS" is NVM Command Set 1.3.
#
#   F1-F3    Controller (CNS 01h, Base Figures 338 and 340), 0h: [0:600] and
#            [1792:2080]
#   F4-F6    the same windows with the fields under test non-zero
#   F7/F8    Namespace (CNS 00h, CS Figures 123 and 124) [0:136], 0h
#   F9/F10   OPTPERF 00b, NSABP 0 and KPIOSNS 0, with every other bit of
#            NSFEAT and KPIOENS set, and non-zero fields; LBAF1 has LBADS 0
#   F11/F12  the same fields with OPTPERF 01b, NSABP 1, KPIOSNS 1
#   F13/F14  OPTPERF 10b, F15/F16 OPTPERF 11b and NLBAF 15
#   F17/F18  F10's structure from byte 32 on: NSFEAT is not in the window
#   F19-F21  CSI 00h Namespace (CNS 05h, CS Figures 127 and 128): [0:28] with
#            ELBAF0 to ELBAF3, PIF 01b, 11b, 00b, 10b, then [268:296] 0h
#   F22/F23  [268:296], non-zero
#   F24-F27  CSI 00h Controller (CNS 06h, CS Figure 129), 0h but for HLS, then
#            non-zero
#   F28/F29  its bytes 27:26 only: SLS is not in the window
#   F30/F31  NVM Set List (CNS 04h, Base Figure 345): OWS 0h and 4096
#   F32-F35  Namespace Granularity List (CNS 16h, CS Figures 132 and 133): ND 0
#            with an all-zero descriptor, then ND 2 with three
#   F36/F37  Domain List (CNS 18h, Base Figure 351): MEGDC 0h and 1 TiB

def structure(size, *fields):
    """`size` bytes, 0h but for the (offset, struct format, value) `fields`."""
    data = bytearray(size)
    for offset, fmt, value in fields:
        struct.pack_into('<' + fmt, data, offset, value)
    return bytes(data)


def build_identify_values():
    conn = Conn(0xA700, 1_701_670_000_000_000)
    cids = itertools.count(1)

    def identify(cns, data, *windows):
        cid = next(cids)
        conn.emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid, nsid=1, cdw10=cns)))
        for start, end in windows or ((0, len(data)),):
            conn.emit(False, c2h_data_pdu(cid=cid, payload=data[start:end], datao=start,
                                          pdo=NVME_TCP_DATA_PDU_SIZE))

    ctrl_windows = (0, 600), (1792, 2080)
    identify(0x01, bytes(2080), *ctrl_windows)                              # F1-F3
    identify(0x01, structure(
        2080, (76, 'B', 0x04), (134, 'B', 0x02), (266, 'H', 343), (268, 'H', 358),
        (312, 'I', 5 << 3 | 1), (332, 'I', 4), (336, 'H', 8), (358, 'B', 0x03),
        (368, 'Q', 1 << 40), (406, 'I', 0x040240F0), (410, 'I', 1), (414, 'I', 1),
        (418, 'I', 1), (536, 'I', 16 << 8 | 1), (544, 'Q', 1024), (560, 'I', 128),
        (1792, 'I', 2000), (1796, 'I', 11), (1800, 'H', 0xFFFF), (1803, 'B', 16),
        (2078, 'H', 3)), *ctrl_windows)                                     # F4-F6

    def namespace(nsfeat, kpios, nlbaf=1):
        return structure(
            136, (24, 'B', nsfeat), (25, 'B', nlbaf), (34, 'H', 3), (36, 'H', 4), (38, 'H', 5),
            (46, 'H', 256), (64, 'H', 7), (66, 'H', 8), (68, 'H', 9), (70, 'H', 10),
            (72, 'H', 11), (81, 'B', kpios), (84, 'I', 12), (128, 'I', 9 << 16))
    identify(0x00, bytes(136))                                              # F7-F8
    identify(0x00, namespace(0xCD, 0x01))                                   # F9-F10
    identify(0x00, namespace(0x12, 0x02))                                   # F11-F12
    identify(0x00, namespace(0x22, 0x02))                                   # F13-F14
    identify(0x00, namespace(0x32, 0x02, nlbaf=15))                         # F15-F16
    identify(0x00, namespace(0xCD, 0x01), (32, 136))                        # F17-F18

    elbaf = structure(296, *((12 + 4 * i, 'I', qpif << 9 | pif << 7)
                             for i, (pif, qpif) in enumerate(((1, 0), (3, 2), (0, 1), (2, 0)))))
    identify(0x05, elbaf, (0, 28), (268, 296))                              # F19-F21
    identify(0x05, structure(296, (268, 'I', 8), (288, 'I', 16), (292, 'I', 32)),
             (268, 296))                                                    # F22-F23
    identify(0x06, structure(28, (25, 'B', 0x01)))                          # F24-F25
    limits = structure(28, (0, 'B', 5), (1, 'B', 1), (2, 'B', 64), (3, 'B', 1), (4, 'I', 2),
                       (8, 'Q', 3), (17, 'B', 11), (25, 'B', 0x03), (26, 'H', 3))
    identify(0x06, limits)                                                  # F26-F27
    identify(0x06, limits, (26, 28))                                        # F28-F29

    identify(0x04, structure(384, (0, 'B', 2), (128, 'H', 1), (256, 'H', 2),
                             (268, 'I', 4096)))                             # F30-F31
    identify(0x16, bytes(48))                                               # F32-F33
    identify(0x16, structure(80, (4, 'B', 2), *((32 + 8 * i, 'Q', (i + 1) << 20)
                                                for i in range(6))))        # F34-F35
    identify(0x18, structure(384, (0, 'B', 2), (128, 'H', 1), (256, 'H', 2),
                             (304, 'Q', 1 << 40)))                          # F36-F37
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng (build_spec_names) - values, opcodes and bits whose
# names are those of the specification
# ---------------------------------------------------------------------------
#
# Figures are those of NVMe Base 2.4.  Up to F36 each odd frame is a command and
# the next one its CapsuleResp; from F37 on each command is followed by one
# C2HData PDU per window of its data.
#
#   F1       Connect, QID 0, CATTR 0Ch                -> Figure 635
#   F3-F9    opcodes 00h, 01h, 04h and 05h            -> Figure 143
#   F11-F21  FCTYPE 02h, 06h, 07h, 09h, BFh and C0h   -> Figure 630
#   F23/F24  Property Get CAP: TO 0Ah, AMS 01b        -> Figure 36
#   F25/F26  Asynchronous Event Request: AET 110b, AEI 00h, LID 80h
#                                                     -> Figures 151 and 156
#   F27-F33  Get Log Page: LID C0h LSP 3h, LID 82h LSP 1h, LID 81h LSP 1h,
#            LID 02h LSP 3h                           -> Figures 204 and 209
#   F35      Get Log Page: LID 14h, LSP 3h            -> Figure 274
#   F37/F38  LID 00h, LIDS0 to LIDS13; only LID 0Dh is supported
#                                                     -> Figures 210, 211, 235
#   F39/F40  LID 05h: ACS0 with CSE 010b, ACS1 with CSER 01b -> Figure 217
#   F41/F42  LID 06h: 25% of a short test done, a result with DSTR Fh and one
#            with ASTCI 2h                            -> Figures 218 and 219
#   F43-F45  LID 0Ch, ANA Groups 5 and 9, cut in Group 5's descriptor
#                                                     -> Figures 230 and 231
#   F46-F48  Get Features FID 0Ch, cut in entry 2     -> Figure 476
#   F49/F50  Identify Controller [0:600]              -> Figure 338

FID_APST = 0x0C


def build_spec_names():
    conn = Conn(0xA900, 1_701_690_000_000_000)
    cids = itertools.count(1)

    def command(command_sqe):
        cid = next(cids)
        conn.emit(True, capsule_cmd_pdu(
            command_sqe[:2] + struct.pack('<H', cid) + command_sqe[4:]))
        return cid

    def exchange(command_sqe, dw0=0, dw1=0, status=0):
        conn.emit(False, capsule_resp_pdu(cid=command(command_sqe), dw0=dw0, dw1=dw1,
                                          status=status))

    def read(command_sqe, data, *cuts):
        cid = command(command_sqe)
        for start, end in zip((0, *cuts), (*cuts, len(data))):
            conn.emit(False, c2h_data_pdu(cid=cid, payload=data[start:end], datao=start,
                                          pdo=NVME_TCP_DATA_PDU_SIZE))

    exchange(connect_attrs_sqe(0, 0, 0x0C, 0))                              # F1-F2
    for opcode in (0x00, 0x01, 0x04, 0x05):
        exchange(sqe(opcode, cid=0))                                        # F3-F10
    for fctype in (0x02, FCTYPE_AUTH_RECV, 0x07, 0x09, 0xBF, 0xC0):
        exchange(sqe(FABRICS_OPC, cid=0, nsid=fctype), status=0x01 << 1)    # F11-F22
    exchange(sqe(FABRICS_OPC, cid=0, nsid=FCTYPE_PROP_GET, cdw10=1),
             dw0=0x0A << 24 | 1 << 17 | 0x7F, dw1=1 << 5)                   # F23-F24
    exchange(sqe(AQ_ASYNC_EVE_REQ, cid=0), dw0=aev_dw0(6, 0x00, 0x80))      # F25-F26
    for lid, lsp in ((0xC0, 3), (0x82, 1), (0x81, 1), (0x02, 3), (0x14, 3)):
        exchange(sqe(AQ_GET_LOG_PAGE, cid=0, cdw10=0x7F << 16 | lsp << 8 | lid))
                                                                            # F27-F36
    read(get_log_page_sqe(0, 0x00, 56), bytes(52) + struct.pack('<I', 0x00010001))
                                                                            # F37-F38
    read(get_log_page_sqe(0, 0x05, 8),
         struct.pack('<II', 2 << 16 | 1, 1 << 16 | 1 << 14 | 1))            # F39-F40
    read(get_log_page_sqe(0, 0x06, 60), struct.pack('<BBxx', 1, 25)
         + struct.pack('<B27x', 0x0F)
         + struct.pack('<BBBxQIQBB2x', 0x17, 1, 0x0C, 100, 0, 0, 2, 0x81))  # F41-F42
    read(get_log_page_sqe(0, NVME_LID_ANA, 88), struct.pack('<QH6x', 1, 2)
         + struct.pack('<IIQB15xI', 5, 1, 1, 1, 7)
         + struct.pack('<IIQB15xI', 9, 1, 1, 1, 8), 32)                     # F43-F45
    read(sqe(AQ_GET_FEATURES, cid=0, cdw10=FID_APST), bytes(256), 20)       # F46-F48
    ctrl = bytearray(600)
    ctrl[73:76] = bytes.fromhex('efcdab')                       # IEEE
    struct.pack_into('<I', ctrl, 92, 0x2300)                    # OAES
    ctrl[120:123] = bytes.fromhex('abcdef')                     # FGUID's OUI
    ctrl[343] = 0xC0                                            # ANACAP
    struct.pack_into('<H', ctrl, 520, 0x0010)                   # ONCS
    struct.pack_into('<I', ctrl, 536, 1 << 18 | 1)              # SGLS
    read(sqe(AQ_IDENTIFY, cid=0, cdw10=IDENTIFY_CNS_CTRL), bytes(ctrl))     # F49-F50
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F137-F142 (build_ioq_nsid_evidence) - the NSID as evidence
# of an Admin queue when no Connect is captured
# ---------------------------------------------------------------------------
#
# Every I/O command uses the NSID, 0h is not a valid one, and FFFFFFFFh is
# supported only by Flush and Cancel (NVM CS 1.3 Figure 22 notes 2 and 4).
#
#   F1  port 55110  Get Log Page (02h, Read), NSID FFFFFFFFh   -> Admin
#   F2  port 55111  Get Log Page, NSID 0h                      -> Admin
#   F3  port 55112  Abort (08h, Write Zeroes), NSID 0h         -> Admin
#   F4  port 55113  Set Features (09h, Dataset Management), NSID 0h -> Admin
#   F5  port 55114  Cancel (18h, Keep Alive), NSID FFFFFFFFh   -> shows nothing
#   F6  port 55114  Read, NSID 1

def build_ioq_nsid_evidence():
    conn = Conn(0x8A80, 1_701_620_000_000_000)
    for i, (opcode, nsid, cdw10) in enumerate((
            (AQ_GET_LOG_PAGE, 0xFFFFFFFF, 0x7F << 16 | NVME_LID_SMART),
            (AQ_GET_LOG_PAGE, 0, 0x7F << 16 | NVME_LID_SMART),
            (AQ_ABORT, 0, 0), (AQ_SET_FEATURES, 0, 0x07),
            (IOQ_CANCEL, 0xFFFFFFFF, 0))):
        conn.emit(True, capsule_cmd_pdu(sqe(opcode, cid=1, nsid=nsid, cdw10=cdw10)),
                  55110 + i)
    conn.emit(True, capsule_cmd_pdu(sqe(IOQ_READ, cid=2, nsid=1)), 55114)
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-admin.pcapng F916-F928 (build_connect_small_windows)
# ---------------------------------------------------------------------------
#
#   F1       Identify CID 1, PSDT 01b            the value Fabrics requires
#   F2       CapsuleResp CID 1 with DDGST set    a Reserved bit there (Figure 31)
#   F3       Connect CID 2, 1024 bytes of data in four R2T/H2CData pairs that
#            cut HOSTID, SUBNQN and HOSTNQN (NVMe Base 2.4 Figure 636)
#   F4-F11   R2T and H2CData for [0:10], [10:300], [300:600], [600:1024]
#   F12      CapsuleResp CID 2
#   F13      H2CTermReq with HDGST and DDGST set  Reserved there (Figure 28)

def build_connect_small_windows():
    conn = Conn(0x8B80, 1_701_630_000_000_000)
    emit = conn.emit
    emit(True, capsule_cmd_pdu(with_byte1(
        sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL), 0x40)))
    emit(False, with_byte1(capsule_resp_pdu(cid=1), NVME_TCP_F_DDGST))
    data = fabrics_h2c_connect_data()
    emit(True, capsule_cmd_pdu(sqe_with_sgl(connect_sqe(cid=2, qid=0), sgl_descriptor(
        0x5, SGL_SUB_CMD_DATA_BUFFER, struct.pack('<Q', 0), len(data), bytes(3)))))
    for ttag, (start, end) in enumerate(((0, 10), (10, 300), (300, 600), (600, 1024)), 1):
        emit(False, r2t_pdu(cid=2, ttag=ttag, r2to=start, r2tl=end - start))
        emit(True, h2c_data_pdu(cid=2, payload=data[start:end], datao=start,
                                pdo=NVME_TCP_DATA_PDU_SIZE, ttag=ttag, last=True))
    emit(False, capsule_resp_pdu(cid=2))
    emit(True, with_byte1(termreq_pdu(NVME_TCP_H2C_TERM, NVME_TCP_FES_R2T_LIMIT),
                          NVME_TCP_F_HDGST | NVME_TCP_F_DDGST))
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F186-F209 (build_data_cut) - PDUs whose data the capture cut
# ---------------------------------------------------------------------------
#
# The PDU header places the data: PDO in the PDU (NVMe/TCP 1.3 Figures 30, 32
# and 33) and DATAO in the command's data (Figures 32 and 33), also when the
# snap length cut the data.  "kept" below is how many bytes of the data are
# stored.  The padding is EEh.
#
#   Admin queue, port 55600
#     F1/F2    Identify Controller CID 1; C2HData PDO 64, 68 bytes kept
#     F3-F5    Identify Controller CID 2; C2HData DATAO 0, 64 bytes, whole;
#              C2HData DATAO 64, DDGST, 24 bytes kept (FR to VER)
#     F6       Connect CID 3, in-capsule data at PDO 128, 300 bytes kept
#     F7       Set Features Timestamp CID 4, in-capsule at PDO 128, 2 kept
#     F8/F9    Set Features Timestamp CID 5; H2CData PDO 64, 2 kept
#     F10-F12  Security Receive CID 6; C2HData DATAO 0, whole; C2HData DATAO
#              128, 100 kept, whose bytes read as a ComPacket
#     F13-F15  Security Receive CID 7; the same with the first part cut
#     F16/F17  Connect CID 8, Transport SGL; H2CData DATAO 256, PDO 64, 300
#              kept (SUBNQN)
#     F18      H2CData CID 31h, no such command, PDO 64, 10 kept
#   I/O queue, port 55601
#     F19      Connect QID 1, CID 1
#     F20/F21  Read CID 2; C2HData DATAO 512, PDO 64, 10 kept
#     F22/F23  Write CID 3; H2CData DATAO 512, PDO 64, cut in the padding
#     F24      Write CID 4, in-capsule data at PDO 128, cut in the padding

DATA_CUT_ADMIN_PORT = 55600
DATA_CUT_IO_PORT = 55601


def build_data_cut():
    conn = Conn(0xB300, 1_701_790_000_000_000, DATA_CUT_ADMIN_PORT)
    emit = conn.emit

    def cut(to_ctrl, pdu, kept, port=None):
        """Store pdu's frame with `kept` bytes from PDO on."""
        emit(to_ctrl, pdu, port, 14 + 20 + 20 + pdu[3] + kept)

    in_capsule = sgl_descriptor(0x0, SGL_SUB_IN_CAPSULE, bytes(8), 8, bytes(3))
    connect = fabrics_h2c_connect_data()
    timestamp = struct.pack('<Q', 0x0000018C0000ABCD)

    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=1, cdw10=IDENTIFY_CNS_CTRL)))
    cut(False, c2h_data_pdu(cid=1, payload=IDCTRL, pdo=64, last=True), 68)
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=2, cdw10=IDENTIFY_CNS_CTRL)))
    emit(False, c2h_data_pdu(cid=2, payload=IDCTRL[:64], pdo=24))       # F4
    cut(False, c2h_data_pdu(cid=2, payload=IDCTRL[64:], datao=64, pdo=24, ddgst=True,
                            last=True), 24)

    cut(True, capsule_cmd_pdu(sqe_with_sgl(connect_sqe(cid=3, qid=0), in_capsule),
                              data=connect, pdo=128), 300)              # F6
    cut(True, capsule_cmd_pdu(sqe_with_sgl(sqe(AQ_SET_FEATURES, cid=4, cdw10=0x0E),
                                           in_capsule), data=timestamp, pdo=128), 2)
    emit(True, capsule_cmd_pdu(sqe(AQ_SET_FEATURES, cid=5, cdw10=0x0E)))
    cut(True, h2c_data_pdu(cid=5, payload=timestamp, pdo=64, last=True), 2)

    first = tcg_compacket(bytes(236), 0x1000)[:128]
    second = tcg_compacket(b'', 0x1000).ljust(128, b'\0')
    for cid, kept in ((6, (None, 100)), (7, (100, None))):              # F10-F15
        emit(True, capsule_cmd_pdu(sqe(AQ_SECURITY_RECV, cid=cid,
                                       cdw10=security_cdw10(1, 0x1000), cdw11=256)))
        for i, payload in enumerate((first, second)):
            pdu = c2h_data_pdu(cid=cid, payload=payload, datao=i * 128, pdo=24, last=i == 1)
            cut(False, pdu, len(payload) if kept[i] is None else kept[i])

    emit(True, capsule_cmd_pdu(sqe_with_sgl(connect_sqe(cid=8, qid=0), sgl_descriptor(
        0x5, SGL_SUB_CMD_DATA_BUFFER, bytes(8), len(connect), bytes(3)))))
    cut(True, h2c_data_pdu(cid=8, payload=connect[256:], datao=256, pdo=64, last=True), 300)
    cut(True, h2c_data_pdu(cid=0x31, payload=bytes(64), pdo=64, last=True), 10)

    port = DATA_CUT_IO_PORT
    block = bytes(range(256)) * 2
    emit(True, capsule_cmd_pdu(connect_sqe(cid=1, qid=1)), port)        # F19
    emit(True, capsule_cmd_pdu(sqe(IOQ_READ, cid=2, nsid=1, cdw12=1)), port)
    cut(False, c2h_data_pdu(cid=2, payload=block, datao=512, pdo=64, last=True), 10, port)
    emit(True, capsule_cmd_pdu(sqe(IOQ_WRITE, cid=3, nsid=1, cdw12=1)), port)
    cut(True, h2c_data_pdu(cid=3, payload=block, datao=512, pdo=64, last=True), -20, port)
    cut(True, capsule_cmd_pdu(sqe_with_sgl(sqe(IOQ_WRITE, cid=4, nsid=1), in_capsule),
                              data=block, pdo=128), -20, port)          # F24
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-io.pcapng F210-F223 (build_hdgst_cut) - PDUs cut before the end of their
# header digest
# ---------------------------------------------------------------------------
#
# The header digest follows the PDU header (NVMe/TCP 1.3 Figures 30 to 34), so
# the header is there also when the snap length cut the digest.  "kept" is how
# many bytes of the PDU are stored.  All PDUs but F11 have a header digest.
#
#   F1-F3    Identify Controller CID 1, 74 of 76 bytes kept; its C2HData and
#            CapsuleResp, whole
#   F4-F6    Identify Controller CID 2, 62 kept (SQE bytes 0 to 53); C2HData,
#            whole; CapsuleResp, 26 of 28 kept
#   F7-F10   Set Features Timestamp CID 3; R2T, 24 kept; H2CData, 27 kept;
#            CapsuleResp, whole
#   F11-F13  Identify Controller CID 4; C2HData, 24 kept; CapsuleResp, 24 kept
#   F14      Keep Alive CID 5, whole, whose PLEN leaves no room for the digest

HDGST_CUT_PORT = 55700


def with_hdgst(pdu):
    """pdu, which is a header only, with a header digest."""
    unit = (struct.pack('<BBBBI', pdu[0], pdu[1] | NVME_TCP_F_HDGST, pdu[2], pdu[3],
                        len(pdu) + NVME_TCP_DIGEST_LENGTH) + pdu[8:])
    return unit + struct.pack('<I', crc32c(unit))


def build_hdgst_cut():
    conn = Conn(0xB400, 1_701_800_000_000_000, HDGST_CUT_PORT)

    def emit(to_ctrl, pdu, kept=None):
        conn.emit(to_ctrl, pdu, caplen=None if kept is None else 14 + 20 + 20 + kept)

    def identify(cid):
        return with_hdgst(capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=cid, cdw10=IDENTIFY_CNS_CTRL)))

    def data(cid):
        return c2h_data_pdu(cid=cid, payload=IDCTRL, pdo=28, hdgst=True, last=True)

    def response(cid):
        return with_hdgst(capsule_resp_pdu(cid=cid))

    emit(True, identify(1), 74)                                         # F1
    emit(False, data(1))
    emit(False, response(1))
    emit(True, identify(2), 62)                                         # F4
    emit(False, data(2))
    emit(False, response(2), 26)
    emit(True, with_hdgst(capsule_cmd_pdu(sqe(AQ_SET_FEATURES, cid=3, cdw10=0x0E))))
    emit(False, with_hdgst(r2t_pdu(cid=3, ttag=1, r2to=0, r2tl=8)), 24)  # F8
    emit(True, h2c_data_pdu(cid=3, payload=bytes(range(8)), pdo=28, hdgst=True, last=True), 27)
    emit(False, response(3))
    emit(True, capsule_cmd_pdu(sqe(AQ_IDENTIFY, cid=4, cdw10=IDENTIFY_CNS_CTRL)))   # F11
    emit(False, data(4), 24)
    emit(False, response(4), 24)
    pdu = bytearray(capsule_cmd_pdu(sqe(AQ_KEEP_ALIVE, cid=5)))
    pdu[1] |= NVME_TCP_F_HDGST
    emit(True, bytes(pdu))                                              # F14
    return bytes(conn.out)


# ---------------------------------------------------------------------------
# nvme-tcp-data-ends.pcapng F1-F49 (build_data_ends) - data that goes on past what the
# controller has to return, and newer status codes
# ---------------------------------------------------------------------------
#
# Dwords past the end of a log page are undefined (NVMe Base 2.4 Figure 204);
# this controller clears them.  A Get Features LBA Range Type returns 4,096
# bytes, of which NUM in the completion says how many entries are valid (NVM
# Command Set 1.3 Figure 95).
#
#   F1/F2    ICReq, ICResp
#   Asymmetric Namespace Access (LID 0Ch), 128 bytes from a descriptor on: AGID 3
#   with NSID 9, AGID 4 without a namespace, then 60 bytes 0h
#     F3/F4    CID 1, OT 1 and index 2, one PDU
#     F5-F8    CID 2, LPO 16, DATAO 0 (64 bytes, ends inside AGID 4), 64 (32)
#              and 96 (32)
#     F9/F10   CID 3, LPO 0: NAGD 2 counts AGID 1 and one with AGID 0h
#   Device Personalities (LID 1Dh), 512 bytes: NUMP 1, two personalities
#     F11/F12  CID 4, one PDU
#     F13-F15  CID 5, DATAO 0 and 256
#     F16/F17  CID 6, LPO 8, so without the header
#     F18/F19  CID 7, the second personality is 0h (PPS 0, inside NUMP)
#   Get Features LBA Range Type (FID 03h), 4,096 bytes
#     F20-F22  CID 8, NUM 0: one entry, the rest 0h
#     F23-F25  CID 9, NUM 1: two entries, the rest A5h
#     F26-F28  CID Ah, as F20-F22, but with an error completion
#     F29-F31  CID Bh, DATAO 0 and 1000, LAST_PDU and SUCCESS: no completion, so
#              Dword 0 is 0h (NVMe/TCP 1.3 section 3.3.2.1)
#     F32-F35  CID Ch, NUM 1, DATAO 0 and 96 (inside entry 1)
#   Set Features (FID 02h) completions, SCT 0h
#     F36/F37  CID Dh, SC 2Eh Failed to Apply Configuration (TP4219)
#     F38/F39  CID Eh, SC 2Fh Reserved
#   I/O queue, port 55711, completions with SCT 1h
#     F40/F41  Connect QID 1, CID 1
#     F42/F43  Zone Append (7Dh) CID 2, SC B6h Invalid Zone Operation Request
#     F44/F45  Zone Management Send (79h) CID 3, SC B7h ZRWA Resources
#              Unavailable (Zoned Namespace Command Set 1.4 Figure 11)
#     F46/F47  the same with CID 4, SC B5h Reserved
#     F48/F49  the same with CID 5, SC B8h Zoned Boundary Error
#
# A capture of its own: the entries of CID 8, 9 and Ch decode only once the
# completion has been seen, so the capture-wide pass-parity test cannot hold
# for it.

DATA_ENDS_ADMIN_PORT = 55710
DATA_ENDS_IO_PORT = 55711
NVME_LID_DEVICE_PERSONALITIES = 0x1D


def build_data_ends():
    conn = Conn(0xB500, 1_701_810_000_000_000, DATA_ENDS_ADMIN_PORT)
    emit = conn.emit

    def command(cid, entry, data, cuts=(), status=0, dw0=None, success=False):
        """The command, its data in PDUs that start at 0 and at each of `cuts`
        and, unless `success` or without a `dw0`, the completion."""
        emit(True, capsule_cmd_pdu(entry))
        for start, end in itertools.pairwise((0, *cuts, len(data))):
            last = end == len(data)
            emit(False, c2h_data_pdu(cid, data[start:end], datao=start,
                                     pdo=NVME_TCP_DATA_PDU_SIZE, last=last,
                                     success=last and success))
        if dw0 is not None:
            emit(False, capsule_resp_pdu(cid=cid, dw0=dw0, status=status))

    def ana_group(agid, *nsids):
        return (struct.pack('<IIQB15x', agid, len(nsids), 0, 1)
                + struct.pack(f'<{len(nsids)}I', *nsids))

    emit(True, icreq_pdu())
    emit(False, icresp_pdu())

    tail = (ana_group(3, 9) + ana_group(4)).ljust(128, b'\0')
    command(1, sqe(AQ_GET_LOG_PAGE, cid=1, cdw10=NVME_LID_ANA | (31 << 16),
                   cdw12=2, cdw14=0x800000), tail)                      # F3
    command(2, get_log_page_sqe(2, NVME_LID_ANA, len(tail), 16), tail, (64, 96))
    whole = struct.pack('<QH6x', 5, 2) + ana_group(1, 5) + ana_group(0)
    command(3, get_log_page_sqe(3, NVME_LID_ANA, len(whole)), whole)

    header = struct.pack('<HBBH', 1, 0, 6, 16)
    first, second = bytes((5, 0, 0, 0, 0)), bytes((5, 1, 3, 0, 0))
    page = (header + first + second).ljust(512, b'\0')
    for cid, lpo, data, cuts in (                                       # F11-F19
            (4, 0, page, ()), (5, 0, page, (256,)), (6, 8, page[8:] + bytes(8), ()),
            (7, 0, (header + first).ljust(512, b'\0'), ())):
        command(cid, get_log_page_sqe(cid, NVME_LID_DEVICE_PERSONALITIES, 512, lpo), data, cuts)

    one = lbart_entry(0).ljust(LBART_LEN, b'\0')
    two = (lbart_entry(0) + lbart_entry(1)).ljust(LBART_LEN, b'\xa5')
    for cid, data, options in (                                         # F20-F35
            (0x8, one, {'dw0': 0}), (0x9, two, {'dw0': 1}),
            (0xA, one, {'dw0': 0, 'status': 0x02 << 1}),
            (0xB, one, {'cuts': (LBART_SPLIT,), 'success': True}),
            (0xC, two, {'dw0': 1, 'cuts': (96,)})):
        command(cid, sqe(AQ_GET_FEATURES, cid=cid, nsid=1, cdw10=LBART_FID), data, **options)

    for cid, sc in ((0xD, 0x2E), (0xE, 0x2F)):                          # F36-F39
        emit(True, capsule_cmd_pdu(sqe(AQ_SET_FEATURES, cid=cid, cdw10=0x02)))
        emit(False, capsule_resp_pdu(cid=cid, status=sc << 1))

    port = DATA_ENDS_IO_PORT
    for entry, cid, status in (                                         # F40-F49
            (connect_sqe(cid=1, qid=1), 1, 0),
            (sqe(0x7D, cid=2, nsid=1), 2, sct1(0xB6)),
            (sqe(0x79, cid=3, nsid=1), 3, sct1(0xB7)),
            (sqe(0x79, cid=4, nsid=1), 4, sct1(0xB5)),
            (sqe(0x79, cid=5, nsid=1), 5, sct1(0xB8))):
        emit(True, capsule_cmd_pdu(entry), port)
        emit(False, capsule_resp_pdu(cid=cid, status=status), port)
    return bytes(conn.out)


def frame_count(data):
    """The number of Enhanced Packet Blocks in pcapng `data`."""
    pos = count = 0
    while pos < len(data):
        block_type, block_len = struct.unpack_from('<II', data, pos)
        count += block_type == 6
        pos += block_len
    return count


def build_io_capture():
    """nvme-tcp-io.pcapng: I/O-queue captures, each a section of its own
    (frame maps in their builders):

      F1-F7    build_ioq_cqe               host ports 55000/55001
      F8-F11   build_ioq_noconnect         host ports 55010/55011
      F12-F16  build_sgl_transport         host port 55200
      F17-F25  build_data_offset           host port 55020
      F26-F34  build_c2h_cid_zero          host ports 55030/55031
      F35-F41  build_h2c_keyed_sgl         host ports 55040/55041
      F42-F44  build_nlb_bounds            host port 55050
      F45-F84  build_ioq_guess             host ports 55060-55068
      F85-F93  build_rw_cdw13              host port 55070
      F94-F97  build_unknown_data          host port 55080
      F98-F106 build_rw_cdw12_cdw13        host port 55100
      F107-F136 build_ioq_status           host ports 55090-55092
      F137-F142 build_ioq_nsid_evidence    host ports 55110-55114
      F143-F146 build_truncated            host port 55120
      F147-F156 build_h2c_digest           host port 55400
      F157-F173 build_security             host port 55130
      F174-F178 build_pdu_queue_parity     host port 55150
      F179-F185 build_plen_zero            host port 55160
      F186-F209 build_data_cut             host ports 55600/55601
      F210-F223 build_hdgst_cut            host port 55700
    """
    head = b''.join((
        build_ioq_cqe(),
        with_host_ports(build_ioq_noconnect(),
                        {NOCONN_IOQ_PORT: 55010, NOCONN_AQ_PORT: 55011}),
        build_sgl_transport(),
        with_host_ports(build_data_offset(), {HOST_PORT: 55020}),
    ))
    head += build_c2h_cid_zero(frame_count(head) + 1)
    head += build_h2c_keyed_sgl(frame_count(head) + 1)
    return (head + build_nlb_bounds() + build_ioq_guess() + build_rw_cdw13()
            + build_unknown_data() + build_rw_cdw12_cdw13()
            + build_ioq_status() + build_ioq_nsid_evidence()
            + with_host_ports(build_truncated(), {HOST_PORT: 55120})
            + build_h2c_digest()
            + with_host_ports(build_security(), {HOST_PORT: 55130})
            + with_host_ports(build_pdu_queue_parity(), {HOST_PORT: 55150})
            + with_host_ports(build_plen_zero(), {HOST_PORT: 55160})
            + build_data_cut() + build_hdgst_cut())


def build_data_ends_capture():
    """nvme-tcp-data-ends.pcapng: builders whose frames differ between
    passes (NVMe decodes with later evidence, or TCP names the reassembly
    frame), a section each:

      F1-F49   build_data_ends             host ports 55710/55711
      F50-F62  build_ddgst_truncated       host ports 55500-55502
      F63-F67  build_split_header          host port 55000
    """
    return build_data_ends() + build_ddgst_truncated() + build_split_header()


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    captures = os.path.normpath(os.path.join(here, '..', 'test', 'captures'))
    for name, builder in (
            ('nvme-tcp-admin.pcapng', build_admin_capture),
            ('nvme-tcp-io.pcapng', build_io_capture),
            ('nvme-tcp-fdp-events.pcapng', build_fdp_events),
            ('nvme-tcp-data-ends.pcapng', build_data_ends_capture)):
        path = os.path.join(captures, name)
        data = builder()
        with open(path, 'wb') as f:
            f.write(data)
        print(f'wrote {path} ({len(data)} bytes)')


if __name__ == '__main__':
    sys.exit(main())
