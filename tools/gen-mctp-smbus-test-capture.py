#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Generate pcapng test capture for the MCTP over SMBus/I2C dissector.

Two captures are produced: mctp-smbus.pcapng, mapped below, and
i2c-transport-edge.pcapng, mapped in its section near the end of this file.

mctp-smbus.pcapng  (86 frames, ten pcapng sections)
  F1-F19   the transport frames mapped below
  F20-F27  the SMBus Info prefix and a throwing body: F1-F8 of the
           mctp-smbus-body-exception section near the end of this file
  F28-F33  the DSP0237 binding-specific MCTP control fields, which are only
           decodable on an SMBus/I2C ingress; see the block comment above
           their frame bodies
  F34-F36  header-only packets and header version 2, in their section near
           the end of this file
  F37      a 7-byte record, below DSP0237 6.3's 8-byte minimum
  F38-F64  smbus_ingress_sections(), F(37 + n), four pcapng sections
  F65-F86  smbus_reassembly_section(), F(64 + n)

smbus_ingress_sections() F20-F27 (three pcapng sections, built in main())
  Verifies that MCTP message assemblies cannot cross physical I2C buses,
  PCAPNG sections that reuse the same interface ID, or capture interfaces
  that report the same bus number.

smbus_reassembly_section() (22 frames)
  F1-F10 bad-PEC retry sequences; F11-F15 inter-packet timeout behavior;
  F16-F17 reassembly without a captured PEC; F18-F19 the 100 ms boundary;
  F20-F22 254-byte packets whose bus time hides part of the gap.  The
  timeout check estimates bus time at 250 us per byte (DSP0237 Table 8
  PT1a/PT1b): 18.25 ms for a 68-byte MCTP packet, 64.75 ms for 254 bytes.

  --- Heuristic detection & transport-field coverage ---

  Frame 1: Valid MCTP-SMBus frame, no PEC: an MCTP Control Get EID request
  dest_slave=0x40 (7-bit 0x20), cmd=0x0F, byte_count=8, src_slave=0x81,
  dst_EID=0x20, src_EID=0x40, 11 bytes (byte_count+3)

  Frame 2: Valid MCTP-SMBus frame, with a correct PEC
  Identical to Frame 1 + one PEC byte.

  Frame 3: Invalid — command code 0x0E (not the required 0x0F)
    Rejected by mctp_smbus_heuristic_check().

  Frame 4: Invalid — source address LSB=0 (IPMB marker, not MCTP)
    Rejected by mctp_smbus_heuristic_check().

  Frame 5: Invalid — MCTP header version lower nibble != 1
    Rejected by mctp_smbus_heuristic_check().

  --- NVMe-MI Health Status Poll over fragmented MCTP ---

  Frame 6: MCTP fragment 1 of 2 (SOM only, not EOM), tag=1, seq=0
  Only the 4-byte NVMe-MI header, so not decoded yet.
  byte_count=9, len=12, no PEC.

  Frame 7: MCTP fragment 2 of 2 (EOM only, not SOM), tag=1, seq=1, with PEC
  The 12-byte NVM Subsystem Health Status Poll (opcode 0x01).
  byte_count=17, len=21, correct PEC.

  Frame 8: NVMe-MI Health Status Poll response (SOM+EOM, single packet)
    Drive (src_EID=0x20, slave=0x41) replies to BMC (dst_EID=0x40,
    slave=0x80).  ROR=1, type=MI, status=0x00 (success).
    byte_count=13, len=16, no PEC.

  --- Malformed frame ---

  Frame 9: Extra bytes beyond the byte-count-indicated length (malformed)
  byte_count=8, len=14: the correct PEC at byte_count+3=11, then two pad
  bytes (0xDE 0xAD).  The PEC follows the last data byte (DSP0237 section
  6.3 Figure 1).  Raises ei_mctp_smbus_length_mismatch; the packet is not
  reassembled.

  Frame 10: Frame 1 with only 2 of its 11 bytes captured
  Not decoded as mctp.smbus, and no exception.

  --- Two concurrent MCTP messages sharing a tag but differing in TO ---

  Frames 11-14: drive (EID 0x20) -> BMC (EID 0x40), both messages tag=2.

    Frame 11  message R fragment 1  SOM, seq 0, TO=0, tag 2
    Frame 12  message A fragment 1  SOM, seq 0, TO=1, tag 2
    Frame 13  message R fragment 2  EOM, seq 1, TO=0, tag 2
    Frame 14  message A fragment 2  EOM, seq 1, TO=1, tag 2

    DSP0236 1.3.3 Table 1 identifies a message by (Source EID, Tag Owner, Msg
    tag), so these are two messages: R of 8 bytes and A of 12.

  --- MCTP control command beyond 0x05 ---

  Frame 15: MCTP Control Get Routing Table Entries request (command 0x0A)
  Frame 1 with another command byte and the Table 26 Entry Handle.

  --- Corrupted PEC ---

  Frame 16: Frame 2 with the PEC byte inverted
  The PEC status must read Bad here and Good on Frame 2.

  Frames 17/18: Byte Count below five / exceeding the reported payload.
  Five is the source address plus the transport header.  The heuristic
  rejects both; a forced Decode As reports the error.

  Frame 19: a Block Write that the I2C capture metadata marks as a Read.  The
  address octet's R/W# bit counts, so it is decoded as MCTP.

Wire format (DSP0237 §6.3) as seen by the i2c.message subdissector:
  tvb[0]           Destination Slave Address  [7:1]=addr, [0]=R/W#=0
  tvb[1]           Command Code               0x0F
  tvb[2]           Byte Count                 src_addr + MCTP hdr + payload
  tvb[3]           Source Slave Address       [7:1]=addr, [0]=MCTP flag=1
  tvb[4]           MCTP Header Version        [3:0]=0x01
  tvb[5]           Destination EID
  tvb[6]           Source EID
  tvb[7]           MCTP Message Flags         SOM/EOM/Seq/TO/Tag
  tvb[8]           IC | MCTP Message Type
  tvb[9+]          MCTP message payload
  tvb[byte_count+3]  PEC (when total len == byte_count + 4)

MCTP flags byte encoding (tvb[7]):
  bit 7 = SOM, bit 6 = EOM, bits[5:4] = seq, bit 3 = TO, bits[2:0] = tag

NVMe-MI header (4 bytes, little-endian uint32):
  byte 0: bits[6:0]=MCTP type (4), bit[7]=IC
  byte 1: bit[7]=ROR, bits[6:3]=type (0=ctrl,1=MI,2=admin), bit[0]=CSI
  bytes 2-3: reserved/MEB

Encapsulation: DLT_LINUX_I2C (209), with a 5-byte pcap pseudo-header
prepended to each packet (from wiretap/pcap-common.c struct i2c_linux_file_hdr):
  byte  0:  bus (bits 6:0) | is_event (bit 7)
  bytes 1-4: flags, big-endian 32-bit
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapng_testgen import DLT_LINUX_I2C, crc32c, epb, i2c_phdr, idb, shb, smbus_pec

# ---------------------------------------------------------------------------
# I2C Linux pseudo-header  (DLT 209 / WTAP_ENCAP_I2C_LINUX)
# ---------------------------------------------------------------------------

I2C_PHDR_LEN  = 5  # bus byte + 4-byte flags


def i2c_packet(i2c_data, bus=0, flags=0, ts_us=0, interface_id=0):
    return epb(i2c_phdr(bus=bus, flags=flags) + bytes(i2c_data), ts_us,
               interface_id)


def i2c_packet_trunc(i2c_data, caplen_data, bus=0, flags=0, ts_us=0):
    """I2C packet EPB with only caplen_data bytes of I2C data in the capture file."""
    full = i2c_phdr(bus=bus, flags=flags) + bytes(i2c_data)
    return epb(full, ts_us, caplen=I2C_PHDR_LEN + caplen_data)


# ---------------------------------------------------------------------------
# Frame payloads
# ---------------------------------------------------------------------------

# Frames 1-5: MCTP Control Get Endpoint ID request
#   tvb[0] = 0x40  dest slave addr  7-bit addr=0x20, R/W#=0
#   tvb[1] = 0x0F  command code     MCTP-assigned Block Write code
#   tvb[2] = 0x08  byte_count       1(src) + 4(MCTP hdr) + 3(ctrl payload)
#   tvb[3] = 0x81  src slave addr   7-bit addr=0x40, MCTP indicator=1
#   tvb[4] = 0x01  MCTP hdr ver     lower nibble = 1
#   tvb[5] = 0x20  destination EID
#   tvb[6] = 0x40  source EID
#   tvb[7] = 0xC8  MCTP flags: SOM=1, EOM=1, seq=0, TO=1, tag=0
#   tvb[8] = 0x00  IC=0, type=0x00  MCTP Control message type
#   tvb[9] = 0x80  MCTP ctrl hdr    RQ=1, D=0, Instance=0
#   tvb[10]= 0x02  ctrl command     Get Endpoint ID
# byte_count=8, len=11, byte_count+3=11 → no PEC
_VALID = [
    0x40,   # dest slave addr: 7-bit addr 0x20, R/W#=0
    0x0F,   # command code
    0x08,   # byte_count = 8
    0x81,   # src slave addr: 7-bit addr 0x40, MCTP indicator=1
    0x01,   # MCTP header version (lower nibble must be 1)
    0x20,   # destination EID
    0x40,   # source EID
    0xC8,   # MCTP flags: SOM=1, EOM=1, seq=0, TO=1, tag=0
    0x00,   # IC=0, message type=0x00 (MCTP Control)
    0x80,   # MCTP Control header: RQ=1, D=0, Instance=0
    0x02,   # MCTP Control command: Get Endpoint ID
]

# DSP0237 §6.3 Figure 1: the PEC covers the whole transaction, from the
# destination slave address byte through the last data byte at byte_count+2.
_PEC = smbus_pec(_VALID)


def _mutate(idx, val):
    data = _VALID[:]
    data[idx] = val
    return data


# ---------------------------------------------------------------------------
# Frames 6-7: NVMe-MI Health Status Poll request, split across two MCTP
# fragments.  BMC (slave 0x40/EID 0x40) → drive (slave 0x20/EID 0x20).
#
# The 16-byte NVMe-MI message is:
#   [0x04, 0x08, 0x00, 0x00]        ← NVMe-MI header  (frag 1)
#   [0x01, 0x00, 0x00, 0x00,        ← opcode + 3 reserved
#    0x00, 0x00, 0x00, 0x00,        ← CDW0
#    0x00, 0x00, 0x00, 0x00]        ← CDW1            (frag 2)
#
# MCTP tag=1, TO=1 (request-side tag owner).
# Frame 6 MCTP flags: SOM=1 EOM=0 seq=0 TO=1 tag=1 → 0x89
# Frame 7 MCTP flags: SOM=0 EOM=1 seq=1 TO=1 tag=1 → 0x59
# ---------------------------------------------------------------------------

# Frame 6 — fragment 1 (SOM only)
# byte_count = 1(src) + 4(MCTP hdr) + 4(NVMe-MI hdr bytes) = 9
# len = 9 + 3 = 12, byte_count+3=12 → no PEC
_NVME_MI_REQ_SOM = [
    0x40,        # dst slave addr: 7-bit 0x20, R/W#=0
    0x0F,        # command code
    0x09,        # byte_count = 9
    0x81,        # src slave addr: 7-bit 0x40, MCTP indicator=1
    0x01,        # MCTP header version
    0x20,        # destination EID (drive)
    0x40,        # source EID (BMC)
    0x89,        # MCTP flags: SOM=1, EOM=0, seq=0, TO=1, tag=1
    0x04,        # NVMe-MI byte 0: MCTP type=4 (NVMe-MI), IC=0
    0x08,        # NVMe-MI byte 1: ROR=0 (request), type=MI (1<<3), CSI=0
    0x00,        # NVMe-MI byte 2: reserved
    0x00,        # NVMe-MI byte 3: reserved
]

# Frame 7 — fragment 2 (EOM only), with a correct PEC
# byte_count = 1(src) + 4(MCTP hdr) + 12(MI cmd payload) = 17
# len = 17 + 4 = 21, byte_count+4=21 → PEC present
_NVME_MI_REQ_EOM_BODY = [
    0x40,        # dst slave addr: 7-bit 0x20, R/W#=0
    0x0F,        # command code
    0x11,        # byte_count = 17 = 0x11
    0x81,        # src slave addr: 7-bit 0x40, MCTP indicator=1
    0x01,        # MCTP header version
    0x20,        # destination EID (drive)
    0x40,        # source EID (BMC)
    0x59,        # MCTP flags: SOM=0, EOM=1, seq=1, TO=1, tag=1
    0x01,        # NVM Subsystem Health Status Poll opcode
    0x00, 0x00, 0x00,              # reserved
    0x00, 0x00, 0x00, 0x00,        # CDW0
    0x00, 0x00, 0x00, 0x00,        # CDW1
]
_NVME_MI_REQ_EOM = _NVME_MI_REQ_EOM_BODY + [smbus_pec(_NVME_MI_REQ_EOM_BODY)]

# ---------------------------------------------------------------------------
# Frame 8: NVMe-MI Health Status Poll response (SOM+EOM, single packet)
# Drive (slave 0x41/EID 0x20) → BMC (slave 0x80/EID 0x40).
# MCTP flags: SOM=1 EOM=1 seq=0 TO=0 (receiver's side) tag=1 → 0xC1
# byte_count = 1(src) + 4(MCTP hdr) + 8(NVMe-MI hdr + MI resp payload) = 13
# len = 13 + 3 = 16, byte_count+3=16 → no PEC
# ---------------------------------------------------------------------------
_NVME_MI_RESP = [
    0x80,        # dst slave addr: 7-bit 0x40 (BMC), R/W#=0
    0x0F,        # command code
    0x0D,        # byte_count = 13 = 0x0D
    0x41,        # src slave addr: 7-bit 0x20 (drive), MCTP indicator=1
    0x01,        # MCTP header version
    0x40,        # destination EID (BMC)
    0x20,        # source EID (drive)
    0xC1,        # MCTP flags: SOM=1, EOM=1, seq=0, TO=0 (receiver), tag=1
    0x04,        # NVMe-MI byte 0: MCTP type=4 (NVMe-MI), IC=0
    0x88,        # NVMe-MI byte 1: ROR=1 (response), type=MI (1<<3), CSI=0
    0x00,        # NVMe-MI byte 2: reserved
    0x00,        # NVMe-MI byte 3: reserved
    0x00,        # MI response status = 0x00 (success)
    0x00, 0x00, 0x00,              # NMResp (management response, all zero)
]

# ---------------------------------------------------------------------------
#   Frame 9: extra bytes beyond the byte count (malformed)
#   byte_count=8, len=14: the correct PEC at byte_count+3=11 (DSP0237 section
#   6.3 Figure 1), then two pad bytes.
# ---------------------------------------------------------------------------
_EXTRA_TRAILING = _VALID + [_PEC, 0xDE, 0xAD]

# ---------------------------------------------------------------------------
#   Frame 16: Frame 2 with a corrupted PEC — the CRC-8 must be checked, not
#   merely displayed (DSP0237 §6.3 Figure 1: "checked by the destination").
# ---------------------------------------------------------------------------
_BAD_PEC = _VALID + [_PEC ^ 0xFF]

# ---------------------------------------------------------------------------
# Frames 11-14: two concurrent drive->BMC messages that share message tag 2 but
# differ in the Tag Owner bit, fragmented and interleaved on the wire.
#
#   message R (TO=0)  a response, whose tag was owned by the BMC
#     8 bytes:  04 88 00 00 | 00 a1 a2 a3
#   message A (TO=1)  device-originated, so the drive owns the tag
#     12 bytes: 04 88 00 00 | 00 b1 b2 b3 b4 b5 b6 b7
#
# Transmit order R1, A1, R2, A2: a reassembly key without the Tag Owner bit
# would mix the two messages.
#
# byte_count = 1(src) + 4(MCTP hdr) + payload; total len = byte_count + 3 (no PEC).
# ---------------------------------------------------------------------------

def _drive_to_bmc(flags, payload):
    """MCTP-SMBus frame from the drive (slave 0x20, EID 0x20) to the BMC."""
    return [
        0x80,                     # dst slave addr: 7-bit 0x40 (BMC), R/W#=0
        0x0F,                     # command code
        1 + 4 + len(payload),     # byte_count
        0x41,                     # src slave addr: 7-bit 0x20 (drive), MCTP flag=1
        0x01,                     # MCTP header version
        0x40,                     # destination EID (BMC)
        0x20,                     # source EID (drive)
        flags,                    # MCTP flags byte
    ] + list(payload)


def _scope_fragment(flags, payload):
    """MCTP-SMBus fragment with one stable terminus for scope-isolation tests."""
    return _drive_to_bmc(flags, [0x0A] + list(payload) if flags & 0x80 else payload)


# NVMe-MI header: MCTP type 4, IC=0 / ROR=1 (response), type=MI (1<<3), CSI=0
_MI_HDR = [0x04, 0x88, 0x00, 0x00]

# Frame 11 - R fragment 1: SOM=1 EOM=0 seq=0 TO=0 tag=2 -> 0x82
_TAG_R_SOM = _drive_to_bmc(0x82, _MI_HDR)
# Frame 12 - A fragment 1: SOM=1 EOM=0 seq=0 TO=1 tag=2 -> 0x8A
_TAG_A_SOM = _drive_to_bmc(0x8A, _MI_HDR)
# Frame 13 - R fragment 2: SOM=0 EOM=1 seq=1 TO=0 tag=2 -> 0x52
_TAG_R_EOM = _drive_to_bmc(0x52, [0x00, 0xA1, 0xA2, 0xA3])
# Frame 14 - A fragment 2: SOM=0 EOM=1 seq=1 TO=1 tag=2 -> 0x5A
_TAG_A_EOM = _drive_to_bmc(0x5A, [0x00, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7])

# ---------------------------------------------------------------------------
# Frame 15: MCTP Control Get Routing Table Entries request (command 0x0A).
# DSP0236 Table 12 defines command codes through 0x14; Table 26 makes the
# Entry Handle a request field, so it is present and byte_count grows by one.
# ---------------------------------------------------------------------------
_CTRL_GET_ROUTING_TABLE = _mutate(10, 0x0A) + [0x00]  # Entry Handle 0x00
_CTRL_GET_ROUTING_TABLE[2] = 0x09                     # byte_count


# ---------------------------------------------------------------------------
# mctp-smbus.pcapng F28-F33: the DSP0237 binding-specific MCTP control fields.
#
# Three fields of DSP0236 1.3.3 are defined by the transport binding: Table 15
# byte 4, Table 22 bytes 3:N and Table 25 byte 4:N. DSP0237 1.2.0 section 6.9
# Table 4 (fairness arbitration, [0]) and section 6.8 Table 3 (slave address,
# [7:1]) define them, so they decode only over SMBus/I2C.
#
#   F1  Get Endpoint ID response, medium-specific 0x01: fairness arbitration
#       supported, Table 4's reserved run zero.  Correct PEC.
#   F2  Same with 0x03: Table 4's reserved [7:1] run is non-zero.  No PEC.
#   F3  Resolve Endpoint ID response with a Table 3 address: 0x62, i.e. slave
#       address 0x31 with the [0] bit 0b.  Correct PEC.
#   F4  Same with 0x63, whose [0] bit is 1b, which Table 3 does not permit.
#   F5  Routing Information Update request, count 2, both records complete:
#       type 11b/size 4/EID 0x51/address 0x62 and type 00b/size 2/EID 0x30/
#       address 0x40.  Correct PEC.
#   F6  Same records with the count claiming 3: the payload-truncated expert,
#       and records 1 and 2 still decode.
#
# byte_count = 1(src) + 4(MCTP hdr) + len(control body); total length is
# byte_count + 3 without a PEC and byte_count + 4 with one (DSP0237 6.3
# Figure 1 puts the PEC immediately after the last data byte).
# ---------------------------------------------------------------------------

def _bmc_to_drive(flags, payload):
    """MCTP-SMBus frame from the BMC (slave 0x40, EID 0x40) to the drive."""
    return [
        0x40,                     # dst slave addr: 7-bit 0x20 (drive), R/W#=0
        0x0F,                     # command code
        1 + 4 + len(payload),     # byte_count
        0x81,                     # src slave addr: 7-bit 0x40 (BMC), MCTP flag=1
        0x01,                     # MCTP header version
        0x20,                     # destination EID (drive)
        0x40,                     # source EID (BMC)
        flags,                    # MCTP flags byte
    ] + list(payload)


def _with_pec(frame):
    return frame + [smbus_pec(frame)]


# Response bodies: byte 0 = MCTP type 0x00, byte 1 = instance ID (Rq clear),
# byte 2 = command, byte 3 = completion code.  MCTP flags 0xC0: SOM|EOM, seq 0,
# TO=0 (the BMC owned the tag), tag 0.
_GET_EID_FAIR = _with_pec(_drive_to_bmc(
    0xC0, [0x00, 0x01, 0x02, 0x00, 0x42, 0x12, 0x01]))
_GET_EID_MEDIUM_RSVD = _drive_to_bmc(
    0xC0, [0x00, 0x02, 0x02, 0x00, 0x42, 0x12, 0x03])
_RESOLVE_EID_ADDR = _with_pec(_drive_to_bmc(
    0xC0, [0x00, 0x03, 0x07, 0x00, 0x50, 0x62]))
_RESOLVE_EID_ADDR_LSB = _drive_to_bmc(
    0xC0, [0x00, 0x04, 0x07, 0x00, 0x50, 0x63])

# Request bodies: byte 1 has Rq set (0x80).  MCTP flags 0xC8: SOM|EOM, seq 0,
# TO=1, tag 0, as the BMC-originated frames above use.
_ROUTING_UPDATE_RECORDS = [0x03, 0x04, 0x51, 0x62, 0x00, 0x02, 0x30, 0x40]
_ROUTING_UPDATE = _with_pec(_bmc_to_drive(
    0xC8, [0x00, 0x85, 0x09, 0x02] + _ROUTING_UPDATE_RECORDS))
_ROUTING_UPDATE_SHORT = _bmc_to_drive(
    0xC8, [0x00, 0x86, 0x09, 0x03] + _ROUTING_UPDATE_RECORDS)


# ---------------------------------------------------------------------------
# NVMe-MI helpers for the captures below
# ---------------------------------------------------------------------------

NVME_MI_TYPE_MI      = 0x1


def nvme_mi_header(msg_type, csi, is_response, ic=True, meb=False, ciap=False):
    b0 = 0x04 | (0x80 if ic else 0x00)  # bit 7 = IC (Integrity Check enabled)
    b1 = (msg_type << 3) | (csi & 0x01)
    if is_response:
        b1 |= 0x80
    # Byte 2 bit 0 = MEB, bit 1 = CIAP (bits 16 and 17 of the 32-bit LE header)
    b2 = (0x01 if meb else 0x00) | (0x02 if ciap else 0x00)
    return bytes([b0, b1, b2, 0x00])

def nvme_mi_message(msg_type, csi, is_response, payload, ic=True, meb=False,
                    ciap=False, mic=None):
    """One complete NVMe-MI message: header + payload + MIC when IC = 1.

    The MIC is CRC-32C over the header and payload, serialised
    least-significant octet first.  `mic`, when given, overrides it.
    """
    hdr = nvme_mi_header(msg_type, csi, is_response, ic=ic, meb=meb, ciap=ciap)
    if not ic:
        assert mic is None, "an IC = 0 message carries no MIC to override"
        return hdr + payload
    if mic is None:
        mic = crc32c(hdr + payload)
    return hdr + payload + struct.pack('<I', mic)


def mi_request_payload(opcode, cdw0=0, cdw1=0):
    """MI command request: opcode(1) + rsvd(3) + CDW0(4) + CDW1(4) = 12 bytes."""
    return bytes([opcode, 0, 0, 0]) + struct.pack('<II', cdw0, cdw1)

def mi_response_payload(status, nmresp=0):
    """MI command response: status(1) + nmresp(3) = 4 bytes."""
    return bytes([status]) + struct.pack('<I', nmresp)[:3]

def mi_response_payload_with_data(status, data, nmresp=0):
    """MI command response with trailing data bytes (exercises nvme-mi.mi.data)."""
    return bytes([status]) + struct.pack('<I', nmresp)[:3] + data


# NVME-MI status codes
STATUS_SUCCESS = 0x00


SMBUS_MCTP_CMD_CODE = 0x0F

BRIDGE_BMC_ADDR = 0x10
BRIDGE_DEV_ADDR = 0x3A      # one 2-Wire port; two Management Endpoints behind it
BRIDGE_BMC_EID  = 0x08
BRIDGE_ME_A_EID = 0x1E


def smbus_mctp_frame(dst_addr, src_addr, dst_eid, src_eid, tag, is_request,
                     mctp_msg, pec=None, som=True, eom=True, seq=0):
    """MCTP-over-SMBus block write (DSP0237) carrying an MCTP message.

    Without `pec` the frame has no PEC; True appends the correct one and an
    integer 0-255 a wrong one. som/eom/seq build a multi-packet message
    (DSP0236 section 8.2).
    """
    to = 0x08 if is_request else 0x00          # Tag Owner
    fst = ((0x80 if som else 0x00) | (0x40 if eom else 0x00)
           | ((seq & 0x03) << 4) | to | (tag & 0x07))
    mctp_hdr = bytes([
        0x01,                                   # MCTP header version
        dst_eid,
        src_eid,
        fst,
    ])
    mctp_data = mctp_hdr + mctp_msg
    byte_count = 1 + len(mctp_data)             # src addr + MCTP data
    frame = bytes([
        (dst_addr << 1) & 0xFE,                 # destination slave address, W
        SMBUS_MCTP_CMD_CODE,
        byte_count,
        ((src_addr << 1) & 0xFE) | 0x01,        # source slave address, MCTP bit
    ]) + mctp_data
    if pec is None:
        return frame
    return frame + bytes([smbus_pec(frame) if pec is True else pec & 0xFF])


def _sliced(pkt, caplen):
    """(bytes, reported length) for a frame the capture cut at `caplen`."""
    return (pkt[:caplen], len(pkt))


# ---------------------------------------------------------------------------
# mctp-smbus.pcapng F38-F64 - bad PEC handling and declared-packet truncation
# ---------------------------------------------------------------------------
#
# With the default drop_bad_pec preference, a packet with a bad PEC shows its
# MCTP header but does not take part in reassembly.
#
#   F1/F2 good-PEC single-packet exchange, tag 1             positive twin
#   F3    bad-PEC first packet of a two-packet request, tag 0
#   F4    good-PEC second packet, EOM (orphan with the default preference)
#   F5    good-PEC response, tag 0
#
# F6-F11: records cut by the snap length. A complete packet is byte_count+3
# octets, and the PEC, if any, follows (DSP0237 section 6.3 Table 1).
#
#   F6    byte_count 20, reported 23, captured 12: declined by the heuristic; a
#         forced decode says why and does not hand it to MCTP
#   F7/F8 a complete exchange without a PEC (reported == byte_count+3)
#   F9    only the PEC is cut: MCTP decodes, the PEC is not read
#   F10   its response, complete
#   F11   trailing octets reported and the capture cut: both are reported
#
# Every record in F1-F5 has a PEC.

_SMBUS_MSG_REQ  = nvme_mi_message(NVME_MI_TYPE_MI, 0, False,
                                  mi_request_payload(0x01))
_SMBUS_MSG_RESP = nvme_mi_message(NVME_MI_TYPE_MI, 0, True,
                                  mi_response_payload(STATUS_SUCCESS))
# 15 octets, chosen so that smbus_mctp_frame() reports byte_count 20 and a
# 23-octet record.  IC = 0 keeps it at
# 15 without a MIC.
_SMBUS_MSG_TRUNC = nvme_mi_message(
    NVME_MI_TYPE_MI, 0, True,
    mi_response_payload_with_data(STATUS_SUCCESS, bytes(7)), ic=False)

def _smbus_ingress(mctp_msg, tag, is_request, pec=True, som=True, eom=True,
                   seq=0, bus=0):
    if is_request:
        dst_addr, src_addr = BRIDGE_DEV_ADDR, BRIDGE_BMC_ADDR
        dst_eid,  src_eid  = BRIDGE_ME_A_EID, BRIDGE_BMC_EID
    else:
        dst_addr, src_addr = BRIDGE_BMC_ADDR, BRIDGE_DEV_ADDR
        dst_eid,  src_eid  = BRIDGE_BMC_EID, BRIDGE_ME_A_EID
    return i2c_phdr(bus=bus) + smbus_mctp_frame(
        dst_addr, src_addr, dst_eid, src_eid, tag, is_request, mctp_msg,
        pec=pec, som=som, eom=eom, seq=seq)

def _smbus_read(frame):
    """The same record, flagged as an I2C Read in the DLT209 pseudo-header.

    Bit 0 of the pseudo-header's flags is the Read flag. The SMBus bytes, with
    their Write R/W# bit and PEC, do not change.
    """
    return i2c_phdr(bus=0, flags=1) + frame[I2C_PHDR_LEN:]


def _smbus_odd_addr(frame):
    """The same record with bit 0 of the destination address octet set.

    That bit is R/W#, so the Block Write becomes a Read, which is not MCTP. The
    PEC is recomputed.
    """
    body = bytearray(frame[I2C_PHDR_LEN:])
    body[0] |= 0x01
    body[-1] = smbus_pec(bytes(body[:-1]))
    return frame[:I2C_PHDR_LEN] + bytes(body)


def _smbus_bad_pec(frame):
    """Same record, with the low bit of its PEC byte inverted."""
    return frame[:-1] + bytes([frame[-1] ^ 0x01])

packets_smbus_ingress = [
    _smbus_ingress(_SMBUS_MSG_REQ,  tag=1, is_request=True),
    _smbus_ingress(_SMBUS_MSG_RESP, tag=1, is_request=False),

    # One bit of the correct PEC inverted: the record is structurally perfect
    # and only the check byte is wrong.
    _smbus_bad_pec(_smbus_ingress(_SMBUS_MSG_REQ[:10], tag=0, is_request=True,
                                  som=True, eom=False, seq=0)),
    _smbus_ingress(_SMBUS_MSG_REQ[10:], tag=0, is_request=True,
                   som=False, eom=True, seq=1),
    _smbus_ingress(_SMBUS_MSG_RESP, tag=0, is_request=False),

    # F6  byte_count 20 -> a declared packet of 23 octets, all 23
    # reported, only 12 captured.  The 15-byte MCTP message that produces
    # byte_count 20 is an MI response body with seven bytes of Response Data;
    # nothing decodes it.
    _sliced(_smbus_ingress(_SMBUS_MSG_TRUNC, tag=2, is_request=False,
                           pec=None),
            I2C_PHDR_LEN + 12),

    # F7/F8  A complete exchange, every octet
    # captured, and no PEC in either record: reported == captured ==
    # byte_count+3.  Absence must be stated as a status and judged as nothing.
    _smbus_ingress(_SMBUS_MSG_REQ,  tag=3, is_request=True,  pec=None),
    _smbus_ingress(_SMBUS_MSG_RESP, tag=3, is_request=False, pec=None),

    # F9/F10  F9 reports a PEC at offset 28 and the capture stops
    # at exactly 28, so the declared packet is whole and only the check byte
    # is missing: MCTP still runs, and nothing reads the absent octet.  F10 is
    # the same exchange's response, complete, so the pair still links.
    _sliced(_smbus_ingress(_SMBUS_MSG_REQ, tag=4, is_request=True),
            I2C_PHDR_LEN + 28),
    _smbus_ingress(_SMBUS_MSG_RESP, tag=4, is_request=False),

    # F11  Two octets past the PEC *and* a capture that stops
    # inside the declared packet.  The trailing-octet statement is about what
    # the record reports and stays true; the truncation statement is about
    # what was kept.  Both are made, neither replaces the other.
    _sliced(_smbus_ingress(_SMBUS_MSG_REQ, tag=5, is_request=True)
            + b'\xAA\xBB',
            I2C_PHDR_LEN + 20),

    # F12/F13: byte-identical raw SMBus frames; only F12's capture header says
    # Read. The binding takes R/W# from the raw destination address octet, so
    # both are Block Writes and must be claimed.
    _smbus_read(_smbus_ingress(_SMBUS_MSG_REQ, tag=6, is_request=True)),
    _smbus_ingress(_SMBUS_MSG_REQ, tag=6, is_request=True),

    # F14: the capture header says Write, but the raw SMBus address octet is a
    # Read. The I2C layer still reports its capture-level direction as Write;
    # the SMBus binding rejects it using the raw R/W# bit.
    _smbus_odd_addr(_smbus_ingress(_SMBUS_MSG_REQ, tag=7, is_request=True)),

    # F15/F16  Seven-bit address 0 in both directions, which are
    # two different reserved things: octet 00h on a Write is the General Call,
    # octet 01h on a Read is the START byte and addresses nothing.  Short
    # records, so no heuristic claims them and the address label is the only
    # thing under test.
    i2c_phdr(bus=0, flags=0) + bytes([0x00, 0x0F, 0x02, 0x21]),
    i2c_phdr(bus=0, flags=1) + bytes([0x01, 0x0F, 0x02, 0x21]),

    # F17-F19  A response with a bad PEC, on tag 1, which F1/F2 no longer use.
    #
    #   F17 good request
    #   F18 response with a corrupted PEC
    #   F19 the good response
    #
    # With PEC dropping off, F18 takes the link and frees the slot, and F19 has no
    # request.
    _smbus_ingress(_SMBUS_MSG_REQ,  tag=1, is_request=True),
    _smbus_bad_pec(_smbus_ingress(_SMBUS_MSG_RESP, tag=1, is_request=False)),
    _smbus_ingress(_SMBUS_MSG_RESP, tag=1, is_request=False),
]


BASE_TS_SMBUS_INGRESS_US = 1712361600 * 1_000_000

def smbus_ingress_sections(scope_sections):
    """F1-F19 as mapped above, then F20-F27: the three ingress-scope
    sections main() builds (see its comments)."""
    data = shb() + idb(link_type=DLT_LINUX_I2C)
    for i, pkt in enumerate(packets_smbus_ingress):
        ts = BASE_TS_SMBUS_INGRESS_US + i * 1_000_000
        if isinstance(pkt, tuple):
            data += epb(pkt[0], ts, origlen=pkt[1])
        else:
            data += epb(pkt, ts)
    return data + scope_sections


# ---------------------------------------------------------------------------
# i2c-transport-edge.pcapng - direction and the reserved address 00h
# ---------------------------------------------------------------------------
#
# LINKTYPE_IPMB_KONTRON (DLT 199) puts two octets, data length and port, in front
# of an IPMB frame.  The frame's first octet is the responder address, with R/W#
# in bit 0.
#
#   F1  valid IPMB write, length octet 0x0A (even)
#   F2  valid IPMB write, length octet 0x0B (odd)
#   F3  responder-address octet 00h: the General Call address
#   F4  responder-address octet 01h: the START byte, not a General Call

DLT_IPMB_KONTRON = 199


def _ipmb_frame(rs_sa, netfn_lun, rq_sa, rq_seq_lun, cmd, data=b''):
    """One IPMB frame with both checksums correct.

    Without both checksums the frame does not decode as IPMB.
    """
    head = bytes([rs_sa, netfn_lun])
    cks1 = (-sum(head)) & 0xFF
    body = bytes([rq_sa, rq_seq_lun, cmd]) + data
    cks2 = (-sum(body)) & 0xFF
    return head + bytes([cks1]) + body + bytes([cks2])


def _kontron_record(ipmb, port=0):
    """Kontron capture header (length, port) followed by the IPMB frame."""
    return bytes([len(ipmb) & 0xFF, port]) + ipmb


# NetFn 2Eh (OEM/Group, request) takes a vendor-defined data field of any
# length, so the two frames differ only in how many data bytes they carry.
# Three data bytes give a 10-octet frame (length octet 0x0A, even) and four
# give an 11-octet one (0x0B, odd): both length parities.
_FXN_WRITE_EVEN = _ipmb_frame(0x20, 0x2E << 2, 0x10, 0x00, 0x01,
                              bytes([0xA1, 0xA2, 0xA3]))
_FXN_WRITE_ODD  = _ipmb_frame(0x20, 0x2E << 2, 0x10, 0x00, 0x01,
                              bytes([0xB1, 0xB2, 0xB3, 0xB4]))
_FXN_GENERAL_CALL = _ipmb_frame(0x00, 0x2E << 2, 0x10, 0x00, 0x01,
                                bytes([0xC1, 0xC2]))
_FXN_START_BYTE   = _ipmb_frame(0x01, 0x2E << 2, 0x10, 0x00, 0x01,
                                bytes([0xC1, 0xC2]))

# The runt and event records, on a second interface.
#
#   F5  DLT199, three octets: the capture header and the address octet.  Too
#       short for IPMB, whose shortest frame is seven octets
#   F6  DLT199, two octets: the capture header alone
#   F7  DLT209, the pseudo-header without a payload
#   F8  DLT209 event I2C_EVENT_ONLINE_OFF (bit 3) with the upper error bit for a
#       clock low timeout, which belongs to this event
#   F9  the same upper bits under I2C_EVENT_ATTACHED_OFF (bit 5): not decoded
#   F10 an ordinary DLT209 write record: an address octet and two data bytes
#
# F5 to F7 are short on the wire.  These are cut by the snap length instead, so
# they are not malformed:
#
#   F11 DLT199, twelve octets reported, two captured
#   F12 DLT199, twelve octets reported, three captured: the address is decoded,
#       the IPMB body is not
#   F13 DLT209, one data octet reported, none captured

DLT199_RUNT_ADDR_ONLY = bytes([0x01, 0x00, 0x20])
DLT199_RUNT_HEADER_ONLY = bytes([0x01, 0x00])

# The reported length the two capture-cut DLT199 records claim: the same
# twelve-octet record F1 carries whole, so what they report is a frame that
# would decode as IPMB in full.
DLT199_CUT_REPORTED_LEN = 12

I2C_EVENT_ONLINE_OFF    = 1 << 3
I2C_EVENT_ATTACHED_OFF  = 1 << 5
I2C_EVENT_ERR_CLOCK_TO  = 1 << 20


def _i2c_linux_record(payload, bus=0, flags=0, is_event=False):
    """A LINKTYPE_I2C_LINUX record: the five-octet pseudo-header wiretap
    strips (bus + event flag, then four big-endian flag octets), followed by
    the record body.  For an event record the body is empty and the flags
    carry the event bitmap."""
    return (bytes([(bus & 0x7F) | (0x80 if is_event else 0x00)])
            + struct.pack('>I', flags) + payload)


packets_i2c_transport_edge = [
    # (interface index, record bytes)
    (0, _kontron_record(_FXN_WRITE_EVEN)),
    (0, _kontron_record(_FXN_WRITE_ODD)),
    (0, _kontron_record(_FXN_GENERAL_CALL)),
    (0, _kontron_record(_FXN_START_BYTE)),
    (0, DLT199_RUNT_ADDR_ONLY),
    (0, DLT199_RUNT_HEADER_ONLY),
    (1, _i2c_linux_record(b'')),
    (1, _i2c_linux_record(b'', is_event=True,
                          flags=I2C_EVENT_ONLINE_OFF | I2C_EVENT_ERR_CLOCK_TO)),
    (1, _i2c_linux_record(b'', is_event=True,
                          flags=I2C_EVENT_ATTACHED_OFF | I2C_EVENT_ERR_CLOCK_TO)),
    (1, _i2c_linux_record(bytes([0x20, 0xD1, 0xD2]))),
    # (interface, record bytes, reported length) for the snaplen-cut records
    (0, DLT199_RUNT_HEADER_ONLY, DLT199_CUT_REPORTED_LEN),
    (0, DLT199_RUNT_ADDR_ONLY, DLT199_CUT_REPORTED_LEN),
    # Five octets of pseudo-header kept, six reported: wiretap subtracts the
    # pseudo-header from both, so the dissector sees a record reporting one
    # data octet and holding none.
    (1, _i2c_linux_record(b''), 6),
]

BASE_TS_I2C_TRANSPORT_EDGE_US = 1713052800 * 1_000_000


def build_i2c_transport_edge_pcapng(output_path):
    # Two interfaces: the Kontron IPMB link type the file started with, and
    # the Linux I2C one the runt and event records need.  Every frame names
    # its own by zero-based IDB position, so the four original frames stay on
    # interface 0 and are byte-for-byte what they were.
    data = shb() + idb(link_type=DLT_IPMB_KONTRON) + idb(link_type=DLT_LINUX_I2C)
    for i, entry in enumerate(packets_i2c_transport_edge):
        # A third element is the reported length of a snaplen-cut record;
        # without one the record is whole and emits exactly what it always
        # did.
        iface, pkt = entry[0], entry[1]
        origlen = entry[2] if len(entry) > 2 else None
        data += epb(pkt, BASE_TS_I2C_TRANSPORT_EDGE_US + i * 1_000_000,
                    origlen=origlen, interface_id=iface)
    with open(output_path, 'wb') as f:
        f.write(data)
    print(f"Written {len(packets_i2c_transport_edge)} packets to {output_path}")


# ---------------------------------------------------------------------------
# mctp-smbus.pcapng F20-F27 - the SMBus Info prefix and a throwing body
# ---------------------------------------------------------------------------
#
# The addresses "[0xNN->0xNN] " must stay in the Info column when the body
# throws. F1-F8 below are mctp-smbus.pcapng F20-F27.
#
#   F1/F2 complete request and response, good PEC        positive twin
#   F3    the same request cut six bytes into its command dwords: truncation
#         expert
#   F4    the same request without its last four bytes, the MIC
#   F5/F6 a complete request and a response captured to the end of the
#         NVMe-MI header, so the body's status read throws
#
# F3, F4 and F5/F6 have Management Endpoint EIDs of their own.

SMBUS_EXC_ME_THROW_EID = 0x30
SMBUS_EXC_ME_NOMIC_EID = 0x31

_SMBUS_EXC_REQ  = nvme_mi_message(NVME_MI_TYPE_MI, 0, False,
                                  mi_request_payload(0x01))
_SMBUS_EXC_RESP = nvme_mi_message(NVME_MI_TYPE_MI, 0, True,
                                  mi_response_payload(STATUS_SUCCESS))

def _smbus_exc(mctp_msg, tag, is_request, me_eid=BRIDGE_ME_A_EID, bus=0):
    if is_request:
        dst_addr, src_addr = BRIDGE_DEV_ADDR, BRIDGE_BMC_ADDR
        dst_eid,  src_eid  = me_eid, BRIDGE_BMC_EID
    else:
        dst_addr, src_addr = BRIDGE_BMC_ADDR, BRIDGE_DEV_ADDR
        dst_eid,  src_eid  = BRIDGE_BMC_EID, me_eid
    return i2c_phdr(bus=bus) + smbus_mctp_frame(
        dst_addr, src_addr, dst_eid, src_eid, tag, is_request, mctp_msg,
        pec=True)

packets_smbus_body_exception = [
    _smbus_exc(_SMBUS_EXC_REQ,  tag=1, is_request=True),
    _smbus_exc(_SMBUS_EXC_RESP, tag=1, is_request=False),
]

# 5 I2C pseudo-header + 4 SMBus + 4 MCTP + 20 NVMe-MI + 1 PEC = 34 bytes.
_SMBUS_EXC_THROW = _smbus_exc(_SMBUS_EXC_REQ, tag=2, is_request=True,
                              me_eid=SMBUS_EXC_ME_THROW_EID)
_SMBUS_EXC_NOMIC = _smbus_exc(_SMBUS_EXC_REQ, tag=3, is_request=True,
                              me_eid=SMBUS_EXC_ME_NOMIC_EID)
packets_smbus_body_exception += [
    # Cut seven: the PEC and six NVMe-MI bytes, so the body's last CDW1 byte
    # is missing and packet-nvme-mi-mi.c throws reading it.
    (_SMBUS_EXC_THROW[:-7], len(_SMBUS_EXC_THROW)),
    # Cut five: the PEC and the four MIC bytes.  The body is complete.
    (_SMBUS_EXC_NOMIC[:-5], len(_SMBUS_EXC_NOMIC)),
]

# F5/F6  the body that throws.
#
#   F5  a complete request on its own tag
#   F6  its response, captured to the end of the NVMe-MI header: the read of the
#       status byte throws
SMBUS_EXC_ME_RESP_EID = 0x32

_SMBUS_EXC_RESP_THROW = _smbus_exc(_SMBUS_EXC_RESP, tag=4, is_request=False,
                                   me_eid=SMBUS_EXC_ME_RESP_EID)
packets_smbus_body_exception += [
    _smbus_exc(_SMBUS_EXC_REQ, tag=4, is_request=True,
               me_eid=SMBUS_EXC_ME_RESP_EID),
    # i2c(5) + SMBus(4) + MCTP(4) + the four-byte NVMe-MI header = 17.
    (_SMBUS_EXC_RESP_THROW[:17], len(_SMBUS_EXC_RESP_THROW)),
]

# F7/F8 a complete record whose body is short: a Read NVMe-MI Data Structure
# request for DTYP 00h, a 32-byte structure, and a Success response with RDL 2
# and two bytes (the bytes of nvme-mi-transactions.pcapng F199/F200). The body
# raises nvme-mi.mi.truncated; the prefix and the MIC are still shown.
SMBUS_EXC_ME_RDL_EID = 0x33

_SMBUS_EXC_RDL_REQ = nvme_mi_message(NVME_MI_TYPE_MI, 0, False,
                                     mi_request_payload(0x00, cdw0=0))
_SMBUS_EXC_RDL_RESP = nvme_mi_message(
    NVME_MI_TYPE_MI, 0, True,
    mi_response_payload_with_data(STATUS_SUCCESS, b'\x01\x02', nmresp=2))

packets_smbus_body_exception += [
    _smbus_exc(_SMBUS_EXC_RDL_REQ, tag=5, is_request=True,
               me_eid=SMBUS_EXC_ME_RDL_EID),
    _smbus_exc(_SMBUS_EXC_RDL_RESP, tag=5, is_request=False,
               me_eid=SMBUS_EXC_ME_RDL_EID),
]

BASE_TS_SMBUS_BODY_EXCEPTION_US = 1712966400 * 1_000_000


def smbus_body_exception_section():
    data = shb() + idb(link_type=DLT_LINUX_I2C, name='smbus-body-exception')
    for i, pkt in enumerate(packets_smbus_body_exception):
        ts = BASE_TS_SMBUS_BODY_EXCEPTION_US + i * 1_000_000
        if isinstance(pkt, tuple):
            data += epb(pkt[0], ts, origlen=pkt[1])
        else:
            data += epb(pkt, ts)
    return data


# ---------------------------------------------------------------------------
# mctp-smbus.pcapng F34-F36 - header-only packets and header version 2
# ---------------------------------------------------------------------------
#
# A continuation packet may be the four-byte transport header alone, as only
# the first packet has the message type byte (DSP0236 Table 1). Header versions
# other than 1 are Reserved (DSP0237 Table 1), and such a packet is dropped
# (DSP0236 section 8.7).
#   F34  start packet over SMBus, byte count 69, tag 3
#   F35  end packet over SMBus, byte count 5 (header only)
#   F36  header version 2 over SMBus, otherwise a valid single packet

EMPTY_FINAL_HOST_EID = 0x0A
EMPTY_FINAL_DEV_EID = 0x30
EMPTY_FINAL_TYPE = 0x0A          # Reserved in DSP0239: no dissector claims it


def smbus_empty_final_section():
    host, dev, mtype = EMPTY_FINAL_HOST_EID, EMPTY_FINAL_DEV_EID, EMPTY_FINAL_TYPE
    payload = bytes([mtype]) + bytes(range(1, 64))
    frames = [
        smbus_mctp_frame(0x1D, 0x10, dev, host, 3, True, payload,
                         pec=True, som=True, eom=False, seq=0),
        smbus_mctp_frame(0x1D, 0x10, dev, host, 3, True, b'',
                         pec=True, som=False, eom=True, seq=1),
    ]
    bad = bytearray(smbus_mctp_frame(0x1D, 0x10, dev, host, 4, True,
                                     bytes([mtype, 1, 2])))
    bad[4] = 0x02                              # MCTP header version 2
    frames.append(bytes(bad) + bytes([smbus_pec(bytes(bad))]))
    data = shb() + idb(DLT_LINUX_I2C, name='mctp-smbus-empty-final.pcapng')
    for n, frame in enumerate(frames, 1):
        data += epb(i2c_phdr() + frame, 1750000000000000 + n * 1000)
    return data


def smbus_reassembly_section():
    """Cover bad-PEC retries, the SMBus inter-packet timeout, and message tags."""
    data = shb() + idb(DLT_LINUX_I2C, name='mctp-smbus-reassembly')
    start = bytes([0x7D]) + bytes([0xA1]) * 63
    middle = bytes([0xB1]) * 64
    tail = bytes([0xC1]) * 4
    frames = []

    def add(tag, payload, *, som, eom, seq, timestamp_us, pec=True,
            bad_pec=False):
        frame = smbus_mctp_frame(0x20, 0x40, 0x20, 0x40, tag, True, payload,
                                 pec=pec, som=som, eom=eom, seq=seq)
        if bad_pec:
            frame = frame[:-1] + bytes([frame[-1] ^ 0x01])
        frames.append((timestamp_us, i2c_phdr() + frame))

    base = 1_750_000_000_000_000
    add(1, start,  som=True,  eom=False, seq=0, timestamp_us=base)
    add(1, middle, som=False, eom=False, seq=1, timestamp_us=base + 10_000,
        bad_pec=True)
    add(1, middle, som=False, eom=False, seq=1, timestamp_us=base + 20_000)
    add(1, tail,   som=False, eom=True,  seq=2, timestamp_us=base + 30_000)

    add(2, start,  som=True, eom=False, seq=0, timestamp_us=base + 40_000,
        bad_pec=True)
    add(2, start,  som=True, eom=False, seq=0, timestamp_us=base + 50_000)
    add(2, tail,   som=False, eom=True,  seq=1, timestamp_us=base + 60_000)

    add(3, start,  som=True,  eom=False, seq=0, timestamp_us=base + 70_000)
    add(3, middle, som=True,  eom=False, seq=1, timestamp_us=base + 80_000,
        bad_pec=True)
    add(3, tail,   som=False, eom=True,  seq=1, timestamp_us=base + 90_000)

    # The timeout check subtracts the larger packet's worst-case bus time,
    # 250 us per byte (DSP0237 Table 8 PT1a/PT1b), (68 + 5) * 250 us =
    # 18.25 ms here, from the timestamp gap: 119 ms leaves about 100.75 ms of
    # idle, just over MT3a.
    add(4, start,  som=True,  eom=False, seq=0, timestamp_us=base + 100_000)
    add(4, tail,   som=False, eom=True,  seq=1, timestamp_us=base + 219_000)

    add(5, start,  som=True,  eom=False, seq=0, timestamp_us=base + 400_000)
    add(5, start,  som=True,  eom=False, seq=0, timestamp_us=base + 600_000)
    add(5, tail,   som=False, eom=True,  seq=1, timestamp_us=base + 610_000)

    add(6, start,  som=True,  eom=False, seq=0, timestamp_us=base + 700_000,
        pec=None)
    add(6, tail,   som=False, eom=True,  seq=1, timestamp_us=base + 710_000,
        pec=None)

    # 118.25 ms less 18.25 ms of bus time is exactly MT3a, not over it.
    add(7, start,  som=True,  eom=False, seq=0, timestamp_us=base + 800_000)
    add(7, tail,   som=False, eom=True,  seq=1, timestamp_us=base + 918_250)

    # F20-F22: 254-byte packets take (254 + 5) * 250 us = 64.75 ms on the
    # bus, so a 160 ms gap is about 95.25 ms idle (within MT3a) and a 170 ms
    # gap about 105.25 ms (over it).
    big = bytes([0x7D]) + bytes([0xA1]) * 249
    add(0, big,    som=True,  eom=False, seq=0, timestamp_us=base + 1_000_000)
    add(0, big,    som=False, eom=False, seq=1, timestamp_us=base + 1_160_000)
    add(0, tail,   som=False, eom=True,  seq=2, timestamp_us=base + 1_330_000)

    for timestamp_us, frame in frames:
        data += epb(frame, timestamp_us)
    return data


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    repo_root  = os.path.dirname(script_dir)
    out_path   = os.path.join(repo_root, 'test', 'captures', 'mctp-smbus.pcapng')

    if len(sys.argv) > 1:
        out_path = sys.argv[1]

    frames = [
        _VALID,                # F1: valid, no PEC
        _VALID + [_PEC],       # F2: valid, with PEC
        _mutate(1, 0x0E),      # F3: wrong command code (0x0E) → heuristic reject
        _mutate(3, 0x80),      # F4: MCTP flag not set (LSB=0) → heuristic reject
        _mutate(4, 0x02),      # F5: wrong MCTP header version → heuristic reject
        _NVME_MI_REQ_SOM,      # F6: NVMe-MI request, MCTP fragment 1 (SOM)
        _NVME_MI_REQ_EOM,      # F7: NVMe-MI request, MCTP fragment 2 (EOM) + PEC
        _NVME_MI_RESP,         # F8: NVMe-MI Health Status Poll response
        _EXTRA_TRAILING,       # F9: malformed — extra bytes before PEC
    ]

    data = shb() + idb(DLT_LINUX_I2C)
    for i, payload in enumerate(frames):
        data += i2c_packet(payload, ts_us=(i + 1) * 1_000_000)

    # Frame 10: snaplen-truncated — origlen=11 >= MCTP_SMBUS_MIN_LENGTH=9 but
    # Frame 1 with caplen=2 < 9: the heuristic must return false without
    # throwing a BoundsError.
    data += i2c_packet_trunc(_VALID, caplen_data=2, ts_us=10 * 1_000_000)

    # Frames 11-15: same-tag/different-TO interleave, then a control command
    # above 0x05.  Appended after the truncated frame so the frame numbers the
    # existing tests assert on do not move.
    tail = [
        _TAG_R_SOM,               # F11: message R fragment 1 (SOM, TO=0, tag 2)
        _TAG_A_SOM,               # F12: message A fragment 1 (SOM, TO=1, tag 2)
        _TAG_R_EOM,               # F13: message R fragment 2 (EOM, TO=0, tag 2)
        _TAG_A_EOM,               # F14: message A fragment 2 (EOM, TO=1, tag 2)
        _CTRL_GET_ROUTING_TABLE,  # F15: MCTP Control command 0x0A
        _BAD_PEC,                 # F16: valid frame, corrupted PEC
        _mutate(2, 4),            # F17: Byte Count below the minimum five
        _mutate(2, 9),            # F18: reports 11 bytes, count requires 12
        _VALID,                    # F19: pseudo-header Read; raw address is Write
    ]
    for i, payload in enumerate(tail):
        flags = 1 if i == len(tail) - 1 else 0
        data += i2c_packet(payload, flags=flags, ts_us=(11 + i) * 1_000_000)

    # The ingress-scope sections, F20-F27 of smbus_ingress_sections(). F20
    # starts a message on bus 0; F21 matches it but is on bus 1 (addresses may
    # repeat between buses, DSP0236 section 8.3 Table 2), and F22 is in the
    # next section, so neither finishes it. F23/F24 are the control.
    scope_data = shb() + idb(DLT_LINUX_I2C)
    scope_data += i2c_packet(_scope_fragment(0x8B, [0xAA]), bus=0,
                             ts_us=1_000_000)
    scope_data += i2c_packet(_scope_fragment(0x5B, [0xBB]), bus=1,
                             ts_us=2_000_000)
    scope_data += shb() + idb(DLT_LINUX_I2C)
    scope_data += i2c_packet(_scope_fragment(0x5B, [0xCC]), bus=0,
                             ts_us=3_000_000)
    scope_data += i2c_packet(_scope_fragment(0x8B, [0xDD]), bus=0,
                             ts_us=4_000_000)
    scope_data += i2c_packet(_scope_fragment(0x5B, [0xEE]), bus=0,
                             ts_us=5_000_000)
    # Section 3: two capture interfaces that both report I2C bus 0 -- two
    # hosts' captures merged into one file.  The bus byte is each host's own
    # adapter index, so it identifies a bus only within its interface.  F25
    # starts a message on interface 0; F26 has matching address, EID, tag and
    # sequence fields on interface 1 and must not finish it; F27 on
    # interface 0 does.  (Interface numbers here are the section's own.)
    scope_data += shb() + idb(DLT_LINUX_I2C) + idb(DLT_LINUX_I2C)
    scope_data += i2c_packet(_scope_fragment(0x8B, [0xA6]), bus=0,
                             ts_us=6_000_000, interface_id=0)
    scope_data += i2c_packet(_scope_fragment(0x5B, [0xB7]), bus=0,
                             ts_us=7_000_000, interface_id=1)
    scope_data += i2c_packet(_scope_fragment(0x5B, [0xC8]), bus=0,
                             ts_us=8_000_000, interface_id=0)

    # The DSP0237 binding-specific control fields; see the block comment above.
    control_frames = [
        _GET_EID_FAIR,           # F28: medium-specific 0x01, fairness supported
        _GET_EID_MEDIUM_RSVD,    # F29: 0x03, Table 4's reserved run non-zero
        _RESOLVE_EID_ADDR,       # F30: Table 3 address 0x62
        _RESOLVE_EID_ADDR_LSB,   # F31: 0x63, Table 3's [0] bit set
        _ROUTING_UPDATE,         # F32: count 2, both records complete
        _ROUTING_UPDATE_SHORT,   # F33: count 3, only two records present
    ]
    control_data = shb() + idb(DLT_LINUX_I2C)
    for i, payload in enumerate(control_frames):
        control_data += i2c_packet(payload, ts_us=(i + 1) * 1_000_000)

    # F20-F37 follow F1-F19 as sections of their own (see the docstring), so
    # nothing they start can be finished by a frame from another section.
    data += smbus_body_exception_section() + control_data + smbus_empty_final_section()
    # F37: a whole 7-byte record, below the 8-byte minimum (DSP0237 6.3,
    # byte count 4).  The heuristic declines it; Decode As reports it
    # malformed, unlike F10, which is only cut short by the snaplen.
    data += shb() + idb(DLT_LINUX_I2C) + i2c_packet(
        [0x40, 0x0F, 0x04, 0x81, 0x01, 0x20, 0x40], ts_us=1_000_000)
    data += smbus_ingress_sections(scope_data) + smbus_reassembly_section()
    with open(out_path, 'wb') as f:
        f.write(data)
    print(f'Wrote 86 frames to {out_path}')

    captures_dir = os.path.join(repo_root, 'test', 'captures')
    build_i2c_transport_edge_pcapng(os.path.join(captures_dir, 'i2c-transport-edge.pcapng'))


if __name__ == '__main__':
    main()
