#
# Wireshark tests
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
"""Kerberos dissector tests."""

import subprocess

import pytest
from change_select import TSHARK

pytestmark = pytest.mark.affected_by(
    'epan/dissectors/packet-kerberos*',
    'test/captures/kerberos*',
    TSHARK,
)


def test_kdc_issued_login_alias(cmd_tshark, capture_file, test_env):
    # Synthetic ticket data contains a type-80 alias inside AD-KDC-ISSUED.
    # The second packet has an overstated alias length.
    for two_pass in (False, True):
        output = subprocess.check_output((
            cmd_tshark,
            *(("-2",) if two_pass else ()),
            '-r', capture_file('kerberos-login-alias.pcap'),
            '-T', 'fields',
            '-e', 'kerberos.ad_type',
            '-e', 'kerberos.ad_checksum_element',
            '-e', 'kerberos.cksumtype',
            '-e', 'kerberos.checksum',
            '-e', 'kerberos.login_aliases',
            '-e', 'kerberos.KerberosString',
            '-e', '_ws.malformed',
        ), encoding='utf-8', env=test_env)

        rows = [line.split('\t') for line in output.splitlines()]
        assert len(rows) == 2
        assert all(row[:6] == ['4,80', '1', '15', '00' * 12, '1', 'alias'] for row in rows)
        assert rows[0][6] == ''
        assert rows[1][6]


def test_kdc_issued_login_alias_mit_realm(cmd_tshark, capture_file, features, test_env):
    # Genuine AS and TGS exchange from an isolated MIT EXAMPLE.TEST realm.
    # The keytab contains only the disposable host/service.example.test key.
    if not features.have_kerberos:
        pytest.skip('Requires Kerberos.')

    output = subprocess.check_output((
        cmd_tshark,
        '-r', capture_file('kerberos-login-alias-mit.pcap'),
        '-d', 'udp.port==10088,kerberos',
        '-o', 'kerberos.decrypt:TRUE',
        '-o', 'kerberos.file:' + capture_file('kerberos-login-alias-mit.keytab'),
        '-T', 'fields',
        '-e', 'kerberos.msg_type',
        '-e', 'kerberos.ad_type',
        '-e', 'kerberos.ad_checksum_element',
        '-e', 'kerberos.cksumtype',
        '-e', 'kerberos.checksum',
        '-e', 'kerberos.login_aliases',
        '-e', 'kerberos.KerberosString',
        '-e', '_ws.malformed',
    ), encoding='utf-8', env=test_env)

    rows = [line.split('\t') for line in output.splitlines()]
    assert len(rows) == 4
    assert [row[0] for row in rows] == ['10', '11', '12,14', '13']
    assert rows[3][1] == '1,128,1,4,80'
    assert rows[3][2] == '1'
    assert rows[3][3] == '16'
    assert len(rows[3][4]) == 24 and rows[3][4] != '00' * 12
    assert rows[3][5:8] == ['1', 'alias', '']


def test_gssapi_iakerb_finished(cmd_tshark, capture_file, test_env):
    # Synthetic KRB-SAFE messages carry 0x8003 checksums to exercise the
    # checksum parser without any ticket, key, or authenticator material.
    output = subprocess.check_output((
        cmd_tshark,
        '-r', capture_file('kerberos-gssapi-extensions.pcap'),
        '-T', 'fields',
        '-e', 'kerberos.gssapi.extension.type',
        '-e', 'kerberos.gssapi.extension.length',
        '-e', 'kerberos.gssapi.extension.data',
        '-e', 'kerberos.gss_mic_element',
        '-e', 'kerberos.cksumtype',
        '-e', 'kerberos.checksum',
        '-e', 'kerberos.gssapi.dlglen',
        '-e', 'kerberos.gssapi.extension.length.error',
        '-e', '_ws.malformed',
    ), encoding='utf-8', env=test_env)

    rows = [line.split('\t') for line in output.splitlines()]
    assert [row[0] for row in rows] == ['2', '1', '2', '', '99']
    assert rows[0][1] == rows[1][1] == '31'
    assert rows[0][2] == rows[1][2] == '301da11b3019a003020110a1120410' + '11' * 16
    assert rows[0][3] and rows[1][3]
    assert rows[0][4] == rows[1][4] == '32771,16'
    assert rows[0][5].endswith(',' + '11' * 16)
    assert rows[1][5].endswith(',' + '11' * 16)
    assert all(row[6] == '' for row in rows)
    assert rows[0][7:] == ['', '']
    assert rows[1][7:] == ['', '']
    assert rows[2][7] and rows[2][8]
    assert rows[3][7] and rows[3][8]
    assert rows[4][2] == '78797a'
    assert rows[4][7:] == ['', '']
