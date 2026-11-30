/* packet-urbackup.c
 * Routines for UrBackup client protocol dissection
 * Copyright 2026, Steve Loeb <research@admiraltylabs.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * UrBackup is an open source client/server backup system. The backup server
 * finds clients with a UDP discovery exchange, then connects to the client's
 * command port, where both sides exchange length-prefixed text messages until
 * the connection is switched to an encrypted and compressed transport.
 *
 * Protocol reference: the UrBackup source code,
 * https://github.com/uroni/urbackup_backend
 *   fileservplugin/CUDPThread.cpp, fileservplugin/packet_ids.h  (discovery)
 *   urbackupcommon/fileclient/tcpstack.cpp                       (framing)
 *   urbackupclient/ClientService.cpp, ClientServiceCMD.cpp       (commands)
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/conversation.h>
#include <epan/expert.h>
#include <epan/strutil.h>
#include <wsutil/strtoi.h>
#include "packet-tcp.h"

void proto_register_urbackup(void);
void proto_reg_handoff_urbackup(void);

#define URBACKUP_TCP_PORT           35623
#define URBACKUP_UDP_CLIENT_PORT    35622
#define URBACKUP_UDP_SERVER_PORT    35623

#define URBACKUP_LEN_SIZE           4
/* The largest text message seen is a SIGNATURE command of about 1.5 kB. A
 * length field far beyond that means the bytes are not a text message. */
#define URBACKUP_MAX_TEXT_LEN       (1024 * 1024)
#define URBACKUP_CHALLENGE_RANDOM_LEN 30

#define URBACKUP_ID_PONG            0
#define URBACKUP_ID_PING            3

static dissector_handle_t urbackup_tcp_handle;
static dissector_handle_t urbackup_udp_handle;

static int proto_urbackup;

static int hf_urbackup_length;
static int hf_urbackup_identity;
static int hf_urbackup_command;
static int hf_urbackup_parameters;
static int hf_urbackup_reply;
static int hf_urbackup_challenge;
static int hf_urbackup_challenge_random;
static int hf_urbackup_challenge_time;
static int hf_urbackup_challenge_uptime;
static int hf_urbackup_encrypted;
static int hf_urbackup_discovery_id;
static int hf_urbackup_discovery_version;
static int hf_urbackup_discovery_name;

static int ett_urbackup;
static int ett_urbackup_challenge;

static expert_field ei_urbackup_length_too_large;

static const value_string urbackup_discovery_id_vals[] = {
    { URBACKUP_ID_PONG, "Pong (client reply)" },
    { URBACKUP_ID_PING, "Ping (server looking for clients)" },
    { 0, NULL }
};

static int
dissect_urbackup_encrypted(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    proto_item *ti = proto_tree_add_item(tree, proto_urbackup, tvb, 0, -1, ENC_NA);
    proto_tree *urbackup_tree = proto_item_add_subtree(ti, ett_urbackup);

    proto_tree_add_item(urbackup_tree, hf_urbackup_encrypted, tvb, 0, -1, ENC_NA);
    col_add_fstr(pinfo->cinfo, COL_INFO, "Encrypted data (%u bytes)", tvb_reported_length(tvb));
    return tvb_captured_length(tvb);
}

/* A challenge is "<30 random characters>-<unix time>-<milliseconds>" and may
 * be followed by "?" and parameters. Returns the length of the challenge, or
 * 0 if the text is not one. */
static unsigned
urbackup_challenge_length(const char *text, uint64_t *seconds, uint64_t *uptime)
{
    const char *end;

    if (strlen(text) < URBACKUP_CHALLENGE_RANDOM_LEN + 4 || text[URBACKUP_CHALLENGE_RANDOM_LEN] != '-')
        return 0;
    for (size_t i = 0; i < URBACKUP_CHALLENGE_RANDOM_LEN; i++) {
        if (!g_ascii_isalnum(text[i]))
            return 0;
    }
    if (!ws_strtou64(text + URBACKUP_CHALLENGE_RANDOM_LEN + 1, &end, seconds) || *end != '-')
        return 0;
    if (!ws_strtou64(end + 1, &end, uptime) || (*end != '?' && *end != '\0'))
        return 0;
    return (unsigned)(end - text);
}

static int
dissect_urbackup_pdu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_item *ti;
    proto_tree *urbackup_tree;
    uint32_t length;
    unsigned offset = URBACKUP_LEN_SIZE;
    unsigned body_len;
    const char *body;
    bool from_server = pinfo->destport == URBACKUP_TCP_PORT;

    ti = proto_tree_add_item(tree, proto_urbackup, tvb, 0, -1, ENC_NA);
    urbackup_tree = proto_item_add_subtree(ti, ett_urbackup);

    ti = proto_tree_add_item_ret_uint(urbackup_tree, hf_urbackup_length, tvb, 0, URBACKUP_LEN_SIZE, ENC_LITTLE_ENDIAN, &length);
    if (length > URBACKUP_MAX_TEXT_LEN) {
        expert_add_info(pinfo, ti, &ei_urbackup_length_too_large);
        proto_tree_add_item(urbackup_tree, hf_urbackup_encrypted, tvb, offset, -1, ENC_NA);
        col_set_str(pinfo->cinfo, COL_INFO, "Not a text message");
        return tvb_captured_length(tvb);
    }

    body_len = tvb_reported_length_remaining(tvb, offset);
    body = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, body_len, ENC_ASCII);

    if (from_server && body_len > 3 && body[0] == '#' && body[1] == 'I') {
        /* Server command: #I<identity>#<command>[?|#|space<parameters>] */
        const char *ident_end = strchr(body + 1, '#');

        if (ident_end != NULL) {
            unsigned ident_len = (unsigned)(ident_end - (body + 1));
            const char *command = ident_end + 1;
            unsigned command_len = (unsigned)strcspn(command, "?#");
            unsigned command_off = offset + 1 + ident_len + 1;

            /* The identity itself starts after the marker letter I. */
            proto_tree_add_item(urbackup_tree, hf_urbackup_identity, tvb, offset + 2, ident_len - 1, ENC_ASCII);
            proto_tree_add_item(urbackup_tree, hf_urbackup_command, tvb, command_off, command_len, ENC_ASCII);
            if (command[command_len] != '\0') {
                proto_tree_add_item(urbackup_tree, hf_urbackup_parameters, tvb, command_off + command_len + 1,
                                    body_len - (command_off - offset) - command_len - 1, ENC_ASCII);
            }
            col_add_fstr(pinfo->cinfo, COL_INFO, "Command: %s",
                         format_text(pinfo->pool, command, command_len));
            return tvb_captured_length(tvb);
        }
    }

    if (!from_server) {
        uint64_t seconds = 0, uptime = 0;
        unsigned challenge_len = urbackup_challenge_length(body, &seconds, &uptime);

        if (challenge_len > 0) {
            proto_tree *challenge_tree;
            nstime_t when;
            unsigned time_off = offset + URBACKUP_CHALLENGE_RANDOM_LEN + 1;
            unsigned time_len = (unsigned)strcspn(body + URBACKUP_CHALLENGE_RANDOM_LEN + 1, "-");

            ti = proto_tree_add_item(urbackup_tree, hf_urbackup_challenge, tvb, offset, challenge_len, ENC_ASCII);
            challenge_tree = proto_item_add_subtree(ti, ett_urbackup_challenge);
            proto_tree_add_item(challenge_tree, hf_urbackup_challenge_random, tvb, offset, URBACKUP_CHALLENGE_RANDOM_LEN, ENC_ASCII);
            when.secs = (time_t)seconds;
            when.nsecs = 0;
            proto_tree_add_time(challenge_tree, hf_urbackup_challenge_time, tvb, time_off, time_len, &when);
            proto_tree_add_uint64(challenge_tree, hf_urbackup_challenge_uptime, tvb, time_off + time_len + 1,
                                  challenge_len - URBACKUP_CHALLENGE_RANDOM_LEN - 1 - time_len - 1, uptime);
            if (challenge_len < body_len) {
                proto_tree_add_item(urbackup_tree, hf_urbackup_parameters, tvb, offset + challenge_len + 1,
                                    body_len - challenge_len - 1, ENC_ASCII);
            }
            col_set_str(pinfo->cinfo, COL_INFO, "Reply: challenge");
            return tvb_captured_length(tvb);
        }

        /* "ok=1" with or without a keyadd answers the ENC command: the rest of
         * this connection is compressed, and encrypted when a keyadd is given. */
        if (g_str_has_prefix(body, "ok=1") && !PINFO_FD_VISITED(pinfo)) {
            conversation_t *conversation = find_or_create_conversation(pinfo);

            if (conversation_get_proto_data(conversation, proto_urbackup) == NULL)
                conversation_add_proto_data(conversation, proto_urbackup, GUINT_TO_POINTER(pinfo->num));
        }
    }

    proto_tree_add_item(urbackup_tree, from_server ? hf_urbackup_command : hf_urbackup_reply, tvb, offset, body_len, ENC_ASCII);
    col_add_fstr(pinfo->cinfo, COL_INFO, "%s: %s", from_server ? "Command" : "Reply",
                 format_text(pinfo->pool, body, MIN(body_len, 60)));
    return tvb_captured_length(tvb);
}

static unsigned
get_urbackup_pdu_len(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
    uint32_t length = tvb_get_letohl(tvb, offset);

    /* Do not ask TCP to collect megabytes for something that is not a text
     * message: hand over what is here and let the PDU dissector flag it. */
    if (length > URBACKUP_MAX_TEXT_LEN)
        return tvb_reported_length_remaining(tvb, offset);
    return length + URBACKUP_LEN_SIZE;
}

static int
dissect_urbackup_tcp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    uint32_t enc_frame;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "UrBackup");
    col_clear(pinfo->cinfo, COL_INFO);

    /* The one thing remembered per connection: the frame in which the client
     * accepted ENC. The protocol gives no other sign that what follows is no
     * longer length-prefixed text. */
    enc_frame = GPOINTER_TO_UINT(conversation_get_proto_data(find_or_create_conversation(pinfo), proto_urbackup));
    if (enc_frame != 0 && pinfo->num > enc_frame)
        return dissect_urbackup_encrypted(tvb, pinfo, tree);

    tcp_dissect_pdus(tvb, pinfo, tree, true, URBACKUP_LEN_SIZE, get_urbackup_pdu_len, dissect_urbackup_pdu, data);
    return tvb_captured_length(tvb);
}

static int
dissect_urbackup_udp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_item *ti;
    proto_tree *urbackup_tree;
    uint32_t id;
    unsigned length = tvb_reported_length(tvb);

    if (length < 1)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "UrBackup");
    col_clear(pinfo->cinfo, COL_INFO);

    ti = proto_tree_add_item(tree, proto_urbackup, tvb, 0, -1, ENC_NA);
    urbackup_tree = proto_item_add_subtree(ti, ett_urbackup);

    proto_tree_add_item_ret_uint(urbackup_tree, hf_urbackup_discovery_id, tvb, 0, 1, ENC_NA, &id);
    switch (id) {
    case URBACKUP_ID_PING:
        col_set_str(pinfo->cinfo, COL_INFO, "Discovery Ping (server looking for clients)");
        break;
    case URBACKUP_ID_PONG:
        col_set_str(pinfo->cinfo, COL_INFO, "Discovery reply");
        if (length > 1)
            proto_tree_add_item(urbackup_tree, hf_urbackup_discovery_version, tvb, 1, 1, ENC_NA);
        if (length > 2) {
            const uint8_t *name;

            proto_tree_add_item_ret_string(urbackup_tree, hf_urbackup_discovery_name, tvb, 2, length - 2, ENC_ASCII, pinfo->pool, &name);
            col_append_fstr(pinfo->cinfo, COL_INFO, " from %s", format_text(pinfo->pool, (const char *)name, length - 2));
        }
        break;
    default:
        col_set_str(pinfo->cinfo, COL_INFO, "Discovery message");
        break;
    }
    return tvb_captured_length(tvb);
}

void
proto_register_urbackup(void)
{
    static hf_register_info hf[] = {
        { &hf_urbackup_length,
          { "Message length", "urbackup.length", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_identity,
          { "Server or session identity", "urbackup.identity", FT_STRING, BASE_NONE, NULL, 0x0,
            "The identity the server presents; the client only obeys identities it has paired with", HFILL } },
        { &hf_urbackup_command,
          { "Command", "urbackup.command", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_parameters,
          { "Parameters", "urbackup.parameters", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_reply,
          { "Reply", "urbackup.reply", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_challenge,
          { "Challenge", "urbackup.challenge", FT_STRING, BASE_NONE, NULL, 0x0,
            "The text the server must sign to prove its identity", HFILL } },
        { &hf_urbackup_challenge_random,
          { "Random part", "urbackup.challenge.random", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_challenge_time,
          { "Client time", "urbackup.challenge.time", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_challenge_uptime,
          { "Client millisecond counter", "urbackup.challenge.uptime", FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_encrypted,
          { "Encrypted data", "urbackup.encrypted", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_discovery_id,
          { "Message", "urbackup.discovery.id", FT_UINT8, BASE_DEC, VALS(urbackup_discovery_id_vals), 0x0, NULL, HFILL } },
        { &hf_urbackup_discovery_version,
          { "File service version", "urbackup.discovery.version", FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_urbackup_discovery_name,
          { "Client name", "urbackup.discovery.name", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL } },
    };

    static int *ett[] = {
        &ett_urbackup,
        &ett_urbackup_challenge,
    };

    static ei_register_info ei[] = {
        { &ei_urbackup_length_too_large,
          { "urbackup.length.too_large", PI_PROTOCOL, PI_NOTE, "Length is too large for a text message; the data is probably encrypted", EXPFILL } },
    };

    expert_module_t *expert_urbackup;

    proto_urbackup = proto_register_protocol("UrBackup", "UrBackup", "urbackup");
    proto_register_field_array(proto_urbackup, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_urbackup = expert_register_protocol(proto_urbackup);
    expert_register_field_array(expert_urbackup, ei, array_length(ei));

    urbackup_tcp_handle = register_dissector("urbackup.tcp", dissect_urbackup_tcp, proto_urbackup);
    urbackup_udp_handle = register_dissector("urbackup.udp", dissect_urbackup_udp, proto_urbackup);
}

void
proto_reg_handoff_urbackup(void)
{
    dissector_add_uint_with_preference("tcp.port", URBACKUP_TCP_PORT, urbackup_tcp_handle);
    dissector_add_uint_with_preference("udp.port", URBACKUP_UDP_CLIENT_PORT, urbackup_udp_handle);
    dissector_add_uint("udp.port", URBACKUP_UDP_SERVER_PORT, urbackup_udp_handle);
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
