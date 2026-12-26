# Copyright 2026 Mohammad Aarif
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic IEEE 802.11bn UHR management frames."""
import random
import struct
import subprocess
import xml.etree.ElementTree as ET

import pytest

# Element ID extensions used by the synthetic frames.
MULTI_LINK = 107
UHR_OPERATION = 151
UHR_CAPABILITIES = 152
SMD_INFO = 154
SMD_TRANSITION = 155
UHR_MODE_CHANGE = 157
UHR_PARAMETER_UPDATE = 158

PROTECTED_UHR = 43


def ie(extension, body):
    return bytes((255, len(body) + 1, extension)) + body


def management(ies, subtype=0x80):
    ap = bytes.fromhex('020000000001')
    sta = bytes.fromhex('020000000002')
    header = struct.pack('<HH', subtype, 0) + sta + ap + ap + b'\0\0'
    if subtype == 0xd0:  # Action frames have no SSID or Supported Rates prefix.
        return header + ies
    if subtype in (0x80, 0x50):
        fixed = struct.pack('<QHH', 0, 100, 1)
    elif subtype in (0x10, 0x30):
        fixed = struct.pack('<HHH', 1, 0, 0xc001)
    elif subtype == 0:
        fixed = struct.pack('<HH', 1, 10)
    else:
        fixed = b''
    return header + fixed + b'\x00\x07UHRTest\x01\x01\x82' + ies


def protected_action(body):
    return management(bytes((PROTECTED_UHR,)) + body, subtype=0xd0)


def number(value):
    # A missing field is distinct from a zero or a false bit.
    if not value:
        return None
    value = value.lower()
    if value in ('true', 'false'):
        return int(value == 'true')
    return int(value, 16 if value.startswith('0x') else 10)


def numbers(row):
    return [number(value) for value in row]


def occurrences(cell):
    # Retain the order and multiplicity of repeated fields.
    return numbers(cell.split(',')) if cell else []


def octets(value):
    return bytes.fromhex(value.replace(':', '').replace('-', ''))


@pytest.fixture(params=(False, True), ids=("one-pass", "two-pass"))
def decode(cmd_tshark, tmp_path, test_env, request):
    def run(ies, fields, subtype=0x80, frames=None, pdml=False, display_filter=None):
        packets = frames if frames is not None else [management(ies, subtype)]
        path = tmp_path / 'uhr.pcap'
        with path.open('wb') as out:
            out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
            for i, packet in enumerate(packets):
                out.write(struct.pack('<IIII', i + 1, 0, len(packet), len(packet)))
                out.write(packet)
        args = [cmd_tshark, '-n', '-r', str(path)]
        if request.param:
            args.append('-2')
        if display_filter:
            args.extend(('-Y', display_filter))
        if pdml:
            args.append('-Tpdml')
        else:
            args.extend(('-Tfields', '-E', 'separator=|'))
            for field in fields:
                args.extend(('-e', field))
        result = subprocess.run(args, capture_output=True, text=True, env=test_env,
                                check=True, timeout=30)
        if pdml:
            return ET.fromstring(result.stdout)
        return [line.split('|') for line in result.stdout.splitlines()]
    return run


@pytest.mark.parametrize('control,enabled', [(0, 0), (2, 1), (0x80, 0)])
def test_control_only_operation(decode, control, enabled):
    row = decode(ie(UHR_OPERATION, struct.pack('<H', control)), [
        'wlan.uhr.operation.npca_ena', 'wlan.uhr.truncated', 'wlan.tag.data.undecoded'])[0]
    assert number(row[0]) == enabled
    assert not any(row[1:])


def test_control_only_preserves_extra_bytes(decode):
    body = bytes.fromhex('020011223344')
    row = decode(ie(UHR_OPERATION, body), ['wlan.uhr.operation.npca_ena',
        'wlan.uhr.undecoded', 'wlan.uhr.truncated'])[0]
    assert number(row[0]) == 1
    assert octets(row[1]) == body[2:]
    assert not row[2]


def test_npca_parameters_and_bitmap(decode):
    params = 44 | (5 << 8) | (7 << 12) | (9 << 18) | (2 << 24) | (1 << 27)
    row = decode(ie(UHR_OPERATION, struct.pack('<HIH', 0x0402, params, 0xa5)), [
        'wlan.uhr.npca.primary_chan', 'wlan.uhr.npca.min_dur_thresh',
        'wlan.uhr.npca.switch_delay', 'wlan.uhr.npca.switch_back_delay',
        'wlan.uhr.npca.init_qsrc', 'wlan.uhr.npca.disabled_subchannel_bitmap',
        'wlan.uhr.truncated'])[0]
    assert numbers(row[:6]) == [44, 5, 7, 9, 2, 0xa5]
    assert not row[6]


def test_presence_independent_of_enable(decode):
    row = decode(ie(UHR_OPERATION, struct.pack('<HI', 0x0400, 53)), [
        'wlan.uhr.operation.npca_ena', 'wlan.uhr.operation.npca_pres',
        'wlan.uhr.npca.primary_chan'])[0]
    assert numbers(row) == [0, 1, 53]


def test_pedca_parameters(decode):
    body = struct.pack('<HH', 0x0804, 2 | (4 << 3) | (3 << 6) | (1 << 9) | (2 << 11) | (1 << 14))
    row = decode(ie(UHR_OPERATION, body), ['wlan.uhr.pedca.' + s for s in
        ['ecwmin', 'ecwmax', 'aifsn', 'cw_ds', 'psrc_threshold', 'qsrc_threshold']] +
        ['wlan.uhr.truncated'])[0]
    assert numbers(row[:6]) == [2, 4, 3, 1, 2, 1]
    assert not row[6]


def test_combined_optional_alignment(decode):
    body = struct.pack('<H', 0x1f0f) + b'\xa0' + struct.pack('<I', 3 | (4 << 8))
    body += struct.pack('<IH', 53 | (1 << 27), 4) + struct.pack('<H', 2 | (3 << 3))
    body += struct.pack('<BH', 0x0a, 0x20)
    row = decode(ie(UHR_OPERATION, body), ['wlan.uhr.dps.padding_delay', 'wlan.uhr.dps.transition_delay',
        'wlan.uhr.npca.primary_chan', 'wlan.uhr.pedca.ecwmin', 'wlan.uhr.dbe.bandwidth',
        'wlan.uhr.dbe.disabled_subchannel_bitmap', 'wlan.uhr.truncated'])[0]
    assert numbers(row[:6]) == [3, 4, 53, 2, 2, 0x20]
    assert not row[6]


@pytest.mark.parametrize('length', [0, 1, 2, 3, 4])
def test_duo_then_short_npca(decode, length):
    body = struct.pack('<HB', 0x0502, 0xa0) + b'\x35' * length
    row = decode(ie(UHR_OPERATION, body) + ie(UHR_OPERATION, b'\0\0'), [
        'wlan.uhr.operation.duo', 'wlan.uhr.npca.primary_chan', 'wlan.uhr.undecoded',
        'wlan.uhr.truncated', 'wlan.uhr.operation.npca_ena'])[0]
    assert octets(row[0]) == b'\xa0'
    assert occurrences(row[4]) == [1, 0]
    assert number(row[1]) == (53 if length == 4 else None)
    assert octets(row[2]) == (body[3:] if length < 4 else b'')
    assert bool(row[3]) == (length < 4)


@pytest.mark.parametrize('subtype', [0x80, 0x50, 0x10, 0x30, 0x00, 0x40])
def test_capabilities_management_subtypes(decode, subtype):
    row = decode(ie(UHR_CAPABILITIES, bytes.fromhex('110000000000') + struct.pack('<IB', 0x18c0, 0)), [
        'wlan.uhr.capabilities.mac.npca_supp', 'wlan.uhr.capabilities.mac.dps_supp',
        'wlan.uhr.capabilities.phy.elr_rx', 'wlan.uhr.truncated'], subtype=subtype)[0]
    assert numbers(row[:3]) == [1, 1, 1]
    assert not row[3]


def test_dbe_capability_maps(decode):
    body = bytes.fromhex('000400000000') + b'\0' * 5
    body += bytes.fromhex('1b0709112233e544556610')
    row = decode(ie(UHR_CAPABILITIES, body), ['wlan.uhr.capabilities.dbe.eht_mcs_nss_160',
        'wlan.uhr.capabilities.dbe.eht_mcs_nss_320', 'wlan.uhr.truncated'])[0]
    assert octets(row[0]) == b'\x11\x22\x33'
    assert octets(row[1]) == b'\x44\x55\x66'
    assert not row[2]


def test_non_ap_dbe_support_has_no_ap_tail(decode):
    row = decode(ie(UHR_CAPABILITIES, bytes.fromhex('000400000000') + b'\0' * 5), [
        'wlan.uhr.capabilities.mac.dbe_supp', 'wlan.uhr.truncated',
        'wlan.uhr.capabilities.dbe.control'], subtype=0)[0]
    assert number(row[0]) == 1
    assert not any(row[1:])


@pytest.mark.parametrize('byte4,expected', [(0x10, 1), (4, 0)])
def test_bounded_ess_mask(decode, byte4, expected):
    row = decode(ie(UHR_CAPABILITIES, bytes((0, 0, 0, 0, byte4, 0)) + b'\0' * 5), [
        'wlan.uhr.capabilities.mac.bounded_ess'])[0]
    assert numbers(row) == [expected]


@pytest.mark.parametrize('extension,body', [
    (UHR_OPERATION, b''), (UHR_OPERATION, b'\x02'),
    (UHR_OPERATION, struct.pack('<H', 0x0200) + b'\0' * 3),
    (UHR_OPERATION, struct.pack('<HI', 0x0400, 1 << 27) + b'\0'),
    (UHR_OPERATION, struct.pack('<H', 0x0800) + b'\0'),
    (UHR_OPERATION, struct.pack('<HB', 0x1000, 8) + b'\0'),
    (UHR_CAPABILITIES, b'\0' * 10),
    (UHR_CAPABILITIES, bytes.fromhex('000400000000') + b'\0' * 7),
    (SMD_INFO, b'\0' * 7)])
def test_short_elements(decode, extension, body):
    assert decode(ie(extension, body), ['wlan.uhr.truncated'])[0][0]


def test_element_boundary_and_repeated_elements(decode):
    body = ie(UHR_OPERATION, struct.pack('<H', 0x0402)) + ie(UHR_CAPABILITIES, b'\x10' + b'\0' * 10)
    row = decode(body, ['wlan.uhr.truncated', 'wlan.uhr.capabilities.mac.npca_supp'])[0]
    assert row[0] and number(row[1]) == 1
    body = ie(UHR_OPERATION, b'\0\0') + ie(UHR_OPERATION, b'\2\0')
    row = decode(body, ['wlan.uhr.operation.npca_ena'])[0]
    assert occurrences(row[0]) == [0, 1]


@pytest.mark.parametrize('neighbor', [0, 1])
def test_smd_information(decode, neighbor):
    identifier = bytes.fromhex('020000000003')
    body = identifier + bytes((0x37 | (neighbor << 6), 0xa5))
    row = decode(ie(SMD_INFO, body), [
        'wlan.smd_info.identifier', 'wlan.smd_info.capa.dl_data_forwarding',
        'wlan.smd_info.capa.max_prepared_target_ap_mld', 'wlan.smd_info.capa.smd_type',
        'wlan.smd_info.capa.ptk_mode', 'wlan.smd_info.capa.neighboring_ap_probing_support',
        'wlan.smd_info.preparation_timeout', 'wlan.uhr.truncated', '_ws.malformed'])[0]
    assert octets(row[0]) == identifier
    assert numbers(row[1:7]) == [1, 3, 1, 1, neighbor, 0xa5]
    assert not any(row[7:])


def test_mode_change_tuples(decode):
    # The disabled DBE tuple has no length octet. The next byte starts DUO.
    npca = 7 | (9 << 6) | (1 << 12)
    body = struct.pack('<BBH', 0x41, 0xa2, npca) + b'\x8b\x42\x00'
    row = decode(ie(UHR_MODE_CHANGE, body), ['wlan.uhr_mode_change.mode_tuple.' + name for name in
        ('id', 'enable', 'update', 'length', 'specific_control', 'npca.switch_delay',
         'npca.switch_back_delay', 'npca.primary_channel_feedback')] +
        ['wlan.uhr_mode_change.malformed', '_ws.malformed'])[0]
    assert occurrences(row[0]) == [1, 11, 2]
    assert occurrences(row[1]) == [1, 0, 1]
    assert occurrences(row[2]) == [0, 1, 0]
    assert occurrences(row[3]) == [2, 0]
    assert occurrences(row[4]) == [10, 0]
    assert numbers(row[5:8]) == [7, 9, 1]
    assert not any(row[8:])


@pytest.mark.parametrize('body', [
    b'\x01\x01',      # Duplicate disabled NPCA tuples
    b'\x42\x01\x00',  # DUO has no mode-specific parameters
])
def test_invalid_mode_change(decode, body):
    row = decode(ie(UHR_MODE_CHANGE, body) + ie(UHR_OPERATION, b'\x02\0'), [
        'wlan.uhr_mode_change.malformed', 'wlan.uhr.operation.npca_ena'])[0]
    assert row[0] and number(row[1]) == 1


def test_parameter_update_tuples(decode):
    # Disabled NPCA and enabled AP PUO both omit the length. DPS carries four bytes.
    body = b'\x07\x01\x45\xc0\x04' + struct.pack('<I', 3 | (4 << 8))
    row = decode(ie(UHR_PARAMETER_UPDATE, body), [
        'wlan.uhr_param_update.countdown_timer', 'wlan.uhr_param_update.mode_tuple.id',
        'wlan.uhr_param_update.mode_tuple.enable', 'wlan.uhr_param_update.mode_tuple.update',
        'wlan.uhr_param_update.mode_tuple.length', 'wlan.uhr.dps.padding_delay',
        'wlan.uhr.dps.transition_delay', '_ws.malformed'])[0]
    assert number(row[0]) == 7
    assert occurrences(row[1]) == [1, 5, 0]
    assert occurrences(row[2]) == [0, 1, 1]
    assert occurrences(row[3]) == [0, 0, 1]
    assert numbers(row[4:7]) == [4, 3, 4]
    assert not row[7]


# Multi-Link control followed by the Common Info length, with no optional fields.
RECONFIG_ML = struct.pack('<HB', 2, 1)
PROBE_ML = struct.pack('<HB', 1, 1)


@pytest.mark.parametrize('action,body,msg_type,status,ml_type', [
    (0, b'\0' + ie(MULTI_LINK, RECONFIG_ML), 0, None, 2),
    (1, b'\x01' + struct.pack('<H', 17), 1, 17, None),
    (2, b'\x03' + ie(MULTI_LINK, RECONFIG_ML), 3, None, 2),
    (3, ie(MULTI_LINK, PROBE_ML), None, None, 1),
    (4, struct.pack('<H', 0), None, 0, None),
])
def test_action_headers(decode, action, body, msg_type, status, ml_type):
    frame = protected_action(bytes((action, 7)) + body)
    row = decode(b'', [
        'wlan.fixed.category_code', 'wlan.uhr.protected_action', 'wlan.fixed.dialog_token',
        'wlan.uhr.reconfig_type', 'wlan.fixed.status_code', 'wlan.eht.multi_link.control.type',
        'wlan.uhr.invalid_action', '_ws.malformed'], frames=[frame])[0]
    assert numbers(row[:6]) == [PROTECTED_UHR, action, 7, msg_type, status, ml_type]
    assert not any(row[6:])


@pytest.mark.parametrize('body,missing', [
    (b'', 'wlan.uhr.protected_action'),
    (b'\x00', 'wlan.fixed.dialog_token'),
    (b'\x00\x07', 'wlan.uhr.reconfig_type'),
    (b'\x01\x07\x01\x11', 'wlan.fixed.status_code'),
    (b'\x02\x07\x02\x03', 'wlan.uhr.per_tid_dl_bitmap'),
    (b'\x04\x07\x11', 'wlan.fixed.status_code'),
])
def test_short_action_headers(decode, body, missing):
    row = decode(b'', ['wlan.fixed.category_code', missing, '_ws.malformed'],
                 frames=[protected_action(body)])[0]
    assert numbers(row[:2]) == [PROTECTED_UHR, None]
    assert row[2]


@pytest.mark.parametrize('body', [
    b'\x00\x07\x00',  # Missing Reconfiguration Multi-Link element
    b'\x03\x07',      # Missing Probe Request Multi-Link element
    b'\xff',          # Reserved action
])
def test_invalid_action(decode, body):
    row = decode(b'', ['wlan.uhr.protected_action', 'wlan.uhr.invalid_action'],
                 frames=[protected_action(body)])[0]
    assert number(row[0]) == body[0] and row[1]


@pytest.mark.parametrize('action,msg_type,params,field,expected', [
    (0, 0, struct.pack('<BH', 0, 321), 'prep_req.listen_interval', 321),
    (0, 1, b'\x01\xa5', 'exec_req.dl_tid_bitmap', 0xa5),
    (1, 0, b'\x01\x00', 'prep_resp.dl_ba_info.tid_bitmap', 0),
    (1, 1, struct.pack('<BH', 1, 513), 'exec_resp.nom_max_draining_duration', 513),
])
def test_transition_parameters(decode, action, msg_type, params, field, expected):
    # The same message type selects a different layout in a request and a response.
    fixed = ie(MULTI_LINK, RECONFIG_ML) if action == 0 else struct.pack('<H', 0)
    frame = protected_action(bytes((action, 7, msg_type)) + fixed + ie(SMD_TRANSITION, params))
    row = decode(b'', ['wlan.smd_bss_trans.' + field, 'wlan.uhr.invalid_action',
                       '_ws.malformed'], frames=[frame])[0]
    assert number(row[0]) == expected
    assert not any(row[1:])


@pytest.mark.parametrize('info,bitmap', [(b'\x01', None), (b'\x03\xa5', 0xa5)])
def test_downlink_drain_notification(decode, info, bitmap):
    frame = protected_action(b'\x02\x07\x02' + info)
    row = decode(b'', ['wlan.uhr.dl_draining_completed', 'wlan.uhr.per_tid_dl_bitmap_present',
                       'wlan.uhr.per_tid_dl_bitmap', '_ws.malformed'], frames=[frame])[0]
    assert numbers(row[:3]) == [1, int(bitmap is not None), bitmap]
    assert not row[3]


@pytest.mark.parametrize('action,msg_type,subband,confirmation', [
    (0, 3, None, None),  # OMP request
    (2, 3, 1, None),     # OMP response
    (2, 4, None, 1),     # OMP confirm
])
def test_omp_message_context(decode, action, msg_type, subband, confirmation):
    # Reconfiguration operation 5. The request carries a Mode Change element,
    # while the two notifications interpret the same DSO Info byte differently.
    if action == 0:
        profile = struct.pack('<HB', 5 << 7, 1) + ie(UHR_MODE_CHANGE, b'\x01')
    else:
        profile = struct.pack('<HBB', (5 << 7) | 0x4000, 2, 1)
    ml = RECONFIG_ML + bytes((0, len(profile))) + profile
    frame = protected_action(bytes((action, 7, msg_type)) + ie(MULTI_LINK, ml))
    row = decode(b'', [
        'wlan.uhr_mode_change.mode_tuple.id',
        'wlan.eht.multi_link.sta_profile.sta_info.offered_80m_dso_subband.index',
        'wlan.eht.multi_link.sta_profile.sta_info.dso_confirm.status',
        'wlan.uhr.omp_invalid', 'wlan.uhr.invalid_action', '_ws.malformed'], frames=[frame])[0]
    assert numbers(row[:3]) == [1 if action == 0 else None, subband, confirmation]
    assert not any(row[3:])


def test_reserved_notification_type(decode):
    frame = protected_action(b'\x02\x07\xff' + ie(UHR_OPERATION, b'\x02\0'))
    row = decode(b'', ['wlan.uhr.reconfig_type', 'wlan.uhr.dl_draining_completed',
                       'wlan.uhr.operation.npca_ena', '_ws.malformed'], frames=[frame])[0]
    assert numbers(row[:3]) == [255, None, 1]
    assert not row[3]


@pytest.mark.parametrize('extension,body,raw', [
    (UHR_OPERATION, b'\x00\x02\xaa\xbb', b'\xaa\xbb'),
    (UHR_OPERATION, struct.pack('<HI', 0x0400, 1 << 27) + b'\xcc', b'\xcc'),
    (UHR_CAPABILITIES, b'\x00\x04' + b'\0' * 9 + b'\xdd\xee', b'\xdd\xee'),
    (UHR_CAPABILITIES, b'\x00\x04' + b'\0' * 9 + b'\x08\0\0\xaa\xbb', b'\xaa\xbb')])
def test_incomplete_parameter_preserves_tail(decode, extension, body, raw):
    row = decode(ie(extension, body) + ie(UHR_OPERATION, b'\x02\0'), [
        'wlan.uhr.undecoded', 'wlan.uhr.truncated', 'wlan.uhr.operation.npca_ena'])[0]
    assert octets(row[0]) == raw
    assert row[1] and occurrences(row[2])[-1] == 1


def test_reserved_control_preserves_tail(decode):
    row = decode(ie(UHR_OPERATION, struct.pack('<H', 0x2402) + b'\xaa' * 6), [
        'wlan.uhr.undecoded', 'wlan.uhr.npca.primary_chan', 'wlan.uhr.undecoded_data'])[0]
    assert row[0] and not row[1] and row[2]


def test_deterministic_mutations(decode):
    rng = random.Random(80211)
    extensions = [UHR_OPERATION, UHR_CAPABILITIES, SMD_INFO, UHR_MODE_CHANGE]
    frames = [management(ie(ext, bytes(rng.randrange(256) for _ in range(rng.randrange(40)))))
              for ext in extensions for _ in range(64)]
    rows = decode(b'', ['frame.number', '_ws.dissector_bug'], frames=frames)
    assert len(rows) == len(frames)
    assert not any(row[1] for row in rows)


def test_native_npca_bitfield_display(decode):
    body = struct.pack('<HI', 0x0402, 7 << 12)
    tree = decode(ie(UHR_OPERATION, body), [], pdml=True)
    field = tree.find(".//field[@name='wlan.uhr.npca.switch_delay']")
    assert field is not None
    assert int(field.get('value'), 16) == 7
    assert int(field.get('size')) == 4
    assert bytes.fromhex(field.get('unmaskedvalue')) == body[2:]


@pytest.mark.parametrize('control,expected', [(0x0100, [1]), (0x0080, []), (0, [])])
def test_duo_presence_filter(decode, control, expected):
    body = struct.pack('<H', control) + (b'\0' if control == 0x0100 else b'')
    rows = decode(ie(UHR_OPERATION, body), ['frame.number'],
                  display_filter='wlan.uhr.operation.duo_pres == 1')
    assert [number(row[0]) for row in rows] == expected


@pytest.mark.parametrize('length', range(8))
def test_dbe_bandwidth_boundaries(decode, length):
    body = bytes.fromhex('000400000000') + b'\0' * 5 + bytes.fromhex('180709')
    tail = bytes.fromhex('112233e544556610')[:length]
    row = decode(ie(UHR_CAPABILITIES, body + tail) + ie(UHR_OPERATION, b'\x02\0'), [
        'wlan.uhr.capabilities.dbe.eht_mcs_nss_160', 'wlan.uhr.capabilities.dbe.eht_mcs_nss_320',
        'wlan.uhr.undecoded', 'wlan.uhr.truncated', 'wlan.uhr.operation.npca_ena'])[0]
    assert octets(row[0]) == (tail[:3] if length >= 4 else b'')
    assert not row[1] and row[3] and number(row[4]) == 1
    assert octets(row[2]) == tail[length - length % 4:]
