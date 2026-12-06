/* packet-fortinet-sso.c
 * Routines for Fortinet Single Sign-On
 * Copyright 2020, Alexis La Goutte <alexis.lagoutte at gmail dot com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * No spec/doc is available based on reverse/analysis of protocol...
 *
 * The message carries no type field: what it is follows from the client IP
 * (255.255.255.255 for a keepalive) and from what comes after the string.
 *
 * The TS Agent fields are named from what the TS Agent and the Collector Agent
 * (5.0.0335) do with them. The Collector Agent logs "Received event from
 * TSAgent, type: %08x, session id: %u.", handles type 0x80 as a logon and 0x81
 * as a logoff, and keeps a "tsagent syncid" for each TS Agent to detect a
 * restart.
 *
 * With "Secure Communication" set on an agent the same messages are sent in a
 * TLS 1.3 connection (TCP, port 8003 by default) that uses a preshared key.
 *
 * The Collector Agent to FortiGate connection (TCP, port 8000 by default) is a
 * different format: nested fields, each made of a 4 byte length that counts
 * itself, a 1 byte ID, a 1 byte data type and the value. A message is a
 * nested field whose ID is the message type. The message and field names
 * are the ones the Collector Agent (5.0.0335) logs when it sends or processes
 * them ("send LOGON_EVENT", "packet seq:%d", "option:%08x ref point:%08x",
 * "monitorType:%d", "port range:%d-%d", ...). Fields it does not log are shown
 * by data type only. With SSL enabled on the FortiGate the same messages are
 * sent in a TLS connection (TCP, port 8001 by default).
 *
 * Both TLS forms are decoded when the TLS dissector has the secrets of the
 * session.
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/addr_resolv.h>
#include <epan/conversation.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include "packet-tcp.h"

#define UDP_FSSO        8002
#define TLS_FSSO        8003
#define TLS_FSSO_FGT    8001

void proto_register_fortinet_sso(void);
void proto_reg_handoff_fortinet_sso(void);

static int proto_fortinet_sso;
static int ett_fortinet_sso;

static int hf_fsso_length;
static int hf_fsso_timestamp;
static int hf_fsso_client_ip;
static int hf_fsso_payload_length;
static int hf_fsso_string;
static int hf_fsso_domain;
static int hf_fsso_user;
static int hf_fsso_host;
static int hf_fsso_version;
static int hf_fsso_message_kind;
static int hf_fsso_additional_ip;
static int hf_fsso_additional_ipv6;
static int hf_fsso_tsagent_sync_id;
static int hf_fsso_tsagent_event_type;
static int hf_fsso_tsagent_length;
static int hf_fsso_tsagent_session_id;
static int hf_fsso_tsagent_number_port_range;
static int hf_fsso_tsagent_port_range_min;
static int hf_fsso_tsagent_port_range_max;
static int hf_fsso_unknown;
static int hf_fsso_unknown_ipv4;

static int proto_fortinet_sso_fortigate;
static int ett_fortinet_sso_fortigate;

static int hf_fsso_fgt_message;
static int hf_fsso_fgt_message_type;
static int hf_fsso_fgt_sender;
static int hf_fsso_fgt_field_length;
static int hf_fsso_fgt_field_id;
static int hf_fsso_fgt_field_data_type;
static int hf_fsso_fgt_field_uint;
static int hf_fsso_fgt_field_string;
static int hf_fsso_fgt_field_bytes;
static int hf_fsso_fgt_field_nested;
static int hf_fsso_fgt_sequence;
static int hf_fsso_fgt_hello_option;
static int hf_fsso_fgt_hello_version;
static int hf_fsso_fgt_hello_auth_data;
static int hf_fsso_fgt_hello_name;
static int hf_fsso_fgt_hello_serial_number;
static int hf_fsso_fgt_hello_vdom;
static int hf_fsso_fgt_auth_status;
static int hf_fsso_fgt_get_ad_info_option;
static int hf_fsso_fgt_ad_info_flag;
static int hf_fsso_fgt_ad_info_group;
static int hf_fsso_fgt_get_logon_info_option;
static int hf_fsso_fgt_get_logon_info_ref_point;
static int hf_fsso_fgt_logon_info_flag;
static int hf_fsso_fgt_logon_event_flag;
static int hf_fsso_fgt_logon_info_ref_point;
static int hf_fsso_fgt_record;
static int hf_fsso_fgt_record_logon;
static int hf_fsso_fgt_record_ip;
static int hf_fsso_fgt_record_ipv6;
static int hf_fsso_fgt_record_workstation;
static int hf_fsso_fgt_record_domain;
static int hf_fsso_fgt_record_user;
static int hf_fsso_fgt_record_groups;
static int hf_fsso_fgt_record_group;
static int hf_fsso_fgt_record_time;
static int hf_fsso_fgt_record_monitor_type;
static int hf_fsso_fgt_record_session_id;
static int hf_fsso_fgt_record_port_range;
static int hf_fsso_fgt_record_port_range_min;
static int hf_fsso_fgt_record_port_range_max;

static int ett_fortinet_sso_fortigate_message;
static int ett_fortinet_sso_fortigate_field;

static expert_field ei_fsso_fgt_field_length;
static expert_field ei_fsso_fgt_auth_refused;
static expert_field ei_fsso_fgt_message_type_unknown;

static dissector_handle_t fortinet_sso_handle;
static dissector_handle_t fortinet_sso_tls_handle;
static dissector_handle_t fortinet_sso_fortigate_handle;

#define FSSO_KIND_DC_LOGON          1
#define FSSO_KIND_DC_KEEPALIVE      2
#define FSSO_KIND_TS_KEEPALIVE      3
#define FSSO_KIND_TS_LOGON          4
#define FSSO_KIND_TS_LOGOFF         5
#define FSSO_KIND_TS_EVENT          6
#define FSSO_KIND_LOGON_EXTENDED    7

static const value_string fsso_message_kind_vals[] = {
    { FSSO_KIND_DC_LOGON,       "DC Agent logon" },
    { FSSO_KIND_DC_KEEPALIVE,   "DC Agent keepalive" },
    { FSSO_KIND_TS_KEEPALIVE,   "TS Agent keepalive" },
    { FSSO_KIND_TS_LOGON,       "TS Agent logon" },
    { FSSO_KIND_TS_LOGOFF,      "TS Agent logoff" },
    { FSSO_KIND_TS_EVENT,       "TS Agent event" },
    { FSSO_KIND_LOGON_EXTENDED, "Logon with extra data" },
    { 0, NULL }
};

#define FSSO_TSAGENT_LOGON  0x80
#define FSSO_TSAGENT_LOGOFF 0x81

static const value_string fsso_tsagent_event_type_vals[] = {
    { FSSO_TSAGENT_LOGON,  "Logon" },
    { FSSO_TSAGENT_LOGOFF, "Logoff" },
    { 0, NULL }
};

/* Add the '/' delimited field at offset (limited to *remaining bytes) and
 * advance past it. If there is no delimiter the field takes all that is left. */
static void
fsso_add_field(proto_tree *tree, int hf, tvbuff_t *tvb, unsigned *offset, unsigned *remaining)
{
    unsigned found_offset;
    unsigned len;
    bool found = false;

    if (*remaining > 0)
        found = tvb_find_uint8_length(tvb, *offset, *remaining, '/', &found_offset);
    if (found) {
        len = found_offset - *offset;
        proto_tree_add_item(tree, hf, tvb, *offset, len, ENC_ASCII);
        *offset += len + 1;
        *remaining -= len + 1;
    } else {
        proto_tree_add_item(tree, hf, tvb, *offset, *remaining, ENC_ASCII);
        *offset += *remaining;
        *remaining = 0;
    }
}

static int
dissect_fortinet_sso(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
    proto_tree *ti;
    proto_item *kind_item;
    proto_tree *fsso_tree;
    uint32_t payload_length, client_ip;
    uint32_t event_type, session_id;
    unsigned kind, i;
    unsigned string_length, ipv6_length = 0;
    const char *string;
    unsigned offset = 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "FSSO");
    col_set_str(pinfo->cinfo, COL_INFO, "Fortinet Single Sign-On");

    ti = proto_tree_add_item(tree, proto_fortinet_sso, tvb, 0, -1, ENC_NA);
    fsso_tree = proto_item_add_subtree(ti, ett_fortinet_sso);

    proto_tree_add_item(fsso_tree, hf_fsso_length, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;

    proto_tree_add_item(fsso_tree, hf_fsso_timestamp, tvb, offset, 4, ENC_BIG_ENDIAN);
    offset += 4;

    proto_tree_add_item(fsso_tree, hf_fsso_client_ip, tvb, offset, 4, ENC_BIG_ENDIAN);
    client_ip = tvb_get_ipv4(tvb, offset);
    offset += 4;

    proto_tree_add_item_ret_uint(fsso_tree, hf_fsso_payload_length, tvb, offset, 2, ENC_BIG_ENDIAN, &payload_length);
    offset += 2;

    proto_tree_add_item_ret_string_and_length(fsso_tree, hf_fsso_string, tvb, offset, -1, ENC_ASCII, pinfo->pool, (const uint8_t**)&string, &string_length);
    col_add_str(pinfo->cinfo, COL_INFO, string);

    /* An agent on a machine with IPv6 addresses puts them after the string,
     * 16 bytes each. The Payload Length then counts the string, its NUL and
     * those addresses; without them it stops at the string. */
    if (payload_length > string_length && (payload_length - string_length) % 16 == 0) {
        ipv6_length = payload_length - string_length;
    }

    if(client_ip == 0xFFFFFFFF) { //if client_ip equal 255.255.255.255 (0xFFFFFFFF) is KeepAlive packet
        /* Host / "KEEPALIVE" / Version. The host is the name of the Domain
         * Controller (DC Agent) or the address of the terminal server (TS Agent),
         * whose version starts with "tsagent_". The word in the middle is the
         * same in every keepalive: it is skipped here and left to the String. */
        fsso_add_field(fsso_tree, hf_fsso_host, tvb, &offset, &string_length);
        fsso_add_field(NULL, hf_fsso_host, tvb, &offset, &string_length);
        fsso_add_field(fsso_tree, hf_fsso_version, tvb, &offset, &string_length);
        kind = strstr(string, "/tsagent_") ? FSSO_KIND_TS_KEEPALIVE : FSSO_KIND_DC_KEEPALIVE;
    } else {
        kind = FSSO_KIND_DC_LOGON;

        /* Host / Domain / User */
        fsso_add_field(fsso_tree, hf_fsso_host, tvb, &offset, &string_length);
        fsso_add_field(fsso_tree, hf_fsso_domain, tvb, &offset, &string_length);
        fsso_add_field(fsso_tree, hf_fsso_user, tvb, &offset, &string_length);
    }

    if (ipv6_length > 0) {
        for (size_t n = 0; n < ipv6_length; n += 16) {
            proto_tree_add_item(fsso_tree, hf_fsso_additional_ipv6, tvb, offset, 16, ENC_NA);
            offset += 16;
        }
        /* One more NUL closes the payload */
        offset += 1;
    }

    if(tvb_reported_length_remaining(tvb, offset) == 4) {

        /* There is some packet with extra IPv4 address... */
        if(kind == FSSO_KIND_DC_LOGON) {
            kind = FSSO_KIND_LOGON_EXTENDED;
        }
        proto_tree_add_item(fsso_tree, hf_fsso_unknown_ipv4, tvb, offset, 4, ENC_BIG_ENDIAN);
        offset += 4;

    } else {

        if(tvb_reported_length_remaining(tvb, offset)) {
            uint16_t value;
            uint32_t number_port_range;
            value = tvb_get_ntohs(tvb, offset);

            if(value == 0x2002) { /* Not a TS Agent additional Data */
                if(kind == FSSO_KIND_DC_LOGON) {
                    kind = FSSO_KIND_LOGON_EXTENDED;
                }
                proto_tree_add_item(fsso_tree, hf_fsso_unknown, tvb, offset, 2, ENC_NA);
                offset += 2;

                proto_tree_add_item(fsso_tree, hf_fsso_unknown_ipv4, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;

                proto_tree_add_item(fsso_tree, hf_fsso_unknown, tvb, offset, 6, ENC_NA);
                offset += 6;

                proto_tree_add_item(fsso_tree, hf_fsso_unknown_ipv4, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;

                proto_tree_add_item(fsso_tree, hf_fsso_unknown, tvb, offset, 1, ENC_NA);
                offset += 1;
            } else {
                /* Room for three more IPv4 addresses of the client, here the
                 * terminal server. The Collector Agent stops at the first one
                 * that is zero. */
                for (i = 0; i < 3; i++) {
                    proto_tree_add_item(fsso_tree, hf_fsso_additional_ip, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                }

                /* Kept by the Collector Agent for each TS Agent. When it changes
                 * the TS Agent has restarted and its old sessions are dropped. */
                proto_tree_add_item(fsso_tree, hf_fsso_tsagent_sync_id, tvb, offset, 4, ENC_BIG_ENDIAN);
                offset += 4;

                proto_tree_add_item_ret_uint(fsso_tree, hf_fsso_tsagent_event_type, tvb, offset, 1, ENC_BIG_ENDIAN, &event_type);
                offset += 1;
                if(event_type == FSSO_TSAGENT_LOGON) {
                    kind = FSSO_KIND_TS_LOGON;
                } else if(event_type == FSSO_TSAGENT_LOGOFF) {
                    kind = FSSO_KIND_TS_LOGOFF;
                } else {
                    kind = FSSO_KIND_TS_EVENT;
                }

                /* Not set by the TS Agent: seen with any value, in a logon
                 * and in a logoff */
                proto_tree_add_item(fsso_tree, hf_fsso_unknown, tvb, offset, 1, ENC_NA);
                offset += 1;

                /* Set by the TS Agent to 16 + 4 for each port range: the length
                 * from the Sync ID to the last port range. The Collector Agent
                 * does not read it. */
                proto_tree_add_item(fsso_tree, hf_fsso_tsagent_length, tvb, offset, 2, ENC_BIG_ENDIAN);
                offset += 2;

                /* Windows session of the user on the terminal server */
                proto_tree_add_item_ret_uint(fsso_tree, hf_fsso_tsagent_session_id, tvb, offset, 4, ENC_BIG_ENDIAN, &session_id);
                col_append_fstr(pinfo->cinfo, COL_INFO, ", session %u", session_id);
                offset += 4;

                /* Set to zero by the TS Agent, not read by the Collector Agent */
                proto_tree_add_item(fsso_tree, hf_fsso_unknown, tvb, offset, 2, ENC_NA);
                offset += 2;

                /* Port Range assigned to user for TS Agent (RDP/Citrix) */
                proto_tree_add_item_ret_uint(fsso_tree, hf_fsso_tsagent_number_port_range, tvb, offset, 2, ENC_BIG_ENDIAN, &number_port_range);
                offset += 2;

                while (number_port_range) {

                    proto_tree_add_item(fsso_tree, hf_fsso_tsagent_port_range_min, tvb, offset, 2, ENC_BIG_ENDIAN);
                    offset += 2;

                    proto_tree_add_item(fsso_tree, hf_fsso_tsagent_port_range_max, tvb, offset, 2, ENC_BIG_ENDIAN);
                    offset += 2;

                    number_port_range --;
                }
            }
        }

    }

    kind_item = proto_tree_add_uint(fsso_tree, hf_fsso_message_kind, tvb, 0, 0, kind);
    proto_item_set_generated(kind_item);

    col_prepend_fstr(pinfo->cinfo, COL_INFO, "%s: ", val_to_str_const(kind, fsso_message_kind_vals, "Unknown"));

    return offset;
}

/* Collector Agent to FortiGate connection (TCP) */

#define FSSO_FGT_FIELD_HEADER_LEN   6

#define FSSO_FGT_DATA_BYTES         0x01
#define FSSO_FGT_DATA_UINT32        0x03
#define FSSO_FGT_DATA_STRING        0x05
#define FSSO_FGT_DATA_NESTED        0x06

static const value_string fsso_fgt_data_type_vals[] = {
    { FSSO_FGT_DATA_BYTES,     "Bytes" },
    { FSSO_FGT_DATA_UINT32,    "32-bit integer" },
    { FSSO_FGT_DATA_STRING,    "String" },
    { FSSO_FGT_DATA_NESTED,    "Nested" },
    { 0, NULL }
};

#define FSSO_FGT_MSG_HELLO          0x80
#define FSSO_FGT_MSG_GET_AD_INFO    0x81
#define FSSO_FGT_MSG_AD_INFO        0x82
#define FSSO_FGT_MSG_GET_LOGON_INFO 0x83
#define FSSO_FGT_MSG_LOGON_INFO     0x84
#define FSSO_FGT_MSG_LOGON_EVENT    0x85
#define FSSO_FGT_MSG_HEARTBEAT      0x86
#define FSSO_FGT_MSG_AUTH           0x87
#define FSSO_FGT_MSG_NTLM_TYPE1     0x88

static const value_string fsso_fgt_message_type_vals[] = {
    { FSSO_FGT_MSG_HELLO,          "HELLO" },
    { FSSO_FGT_MSG_GET_AD_INFO,    "GET_AD_INFO" },
    { FSSO_FGT_MSG_AD_INFO,        "AD_INFO" },
    { FSSO_FGT_MSG_GET_LOGON_INFO, "GET_LOGON_INFO" },
    { FSSO_FGT_MSG_LOGON_INFO,     "LOGON_INFO" },
    { FSSO_FGT_MSG_LOGON_EVENT,    "LOGON_EVENT" },
    { FSSO_FGT_MSG_HEARTBEAT,      "Heartbeat" },
    { FSSO_FGT_MSG_AUTH,           "AUTH" },
    { FSSO_FGT_MSG_NTLM_TYPE1,     "NTLM_AUTH_TYPE1MSG" },
    { 0, NULL }
};

#define FSSO_FGT_ID_SEQUENCE                0x01
#define FSSO_FGT_ID_HELLO_OPTION            0x10
#define FSSO_FGT_ID_HELLO_VERSION           0x11
#define FSSO_FGT_ID_HELLO_AUTH_DATA         0x12
#define FSSO_FGT_ID_HELLO_NAME              0x13
#define FSSO_FGT_ID_GET_AD_INFO_OPTION      0x20
#define FSSO_FGT_ID_GET_LOGON_INFO_OPTION   0x30
#define FSSO_FGT_ID_GET_LOGON_INFO_REF      0x31
#define FSSO_FGT_ID_AD_INFO_FLAG            0x40
#define FSSO_FGT_ID_AD_INFO_GROUP           0x42
#define FSSO_FGT_ID_RECORD                  0x50
#define FSSO_FGT_ID_RECORD_LOGON            0x51
#define FSSO_FGT_ID_RECORD_IP               0x52
#define FSSO_FGT_ID_RECORD_WORKSTATION      0x53
#define FSSO_FGT_ID_RECORD_DOMAIN           0x54
#define FSSO_FGT_ID_RECORD_USER             0x55
#define FSSO_FGT_ID_RECORD_GROUPS           0x56
#define FSSO_FGT_ID_RECORD_TIME             0x57
#define FSSO_FGT_ID_RECORD_MONITOR_TYPE     0x59
#define FSSO_FGT_ID_RECORD_PORT_RANGE       0x5c
#define FSSO_FGT_ID_RECORD_SESSION_ID       0x5d
#define FSSO_FGT_ID_RECORD_IPV6             0x5e
#define FSSO_FGT_ID_LOGON_INFO_FLAG         0x60
#define FSSO_FGT_ID_LOGON_INFO_REF          0x61
#define FSSO_FGT_ID_LOGON_EVENT_FLAG        0x70
#define FSSO_FGT_ID_AUTH_STATUS             0x90

static const value_string fsso_fgt_record_logon_vals[] = {
    { 0, "Logoff" },
    { 1, "Logon" },
    { 0, NULL }
};

/* The Collector Agent closes the connection after a refusal */
static const value_string fsso_fgt_auth_status_vals[] = {
    { 0, "Refused" },
    { 1, "Accepted" },
    { 0, NULL }
};

/* The "monitorType" the Collector Agent logs for the event behind the record */
static const value_string fsso_fgt_monitor_type_vals[] = {
    { 0x00000010, "TS Agent" },
    { 0x00010000, "Event log polling" },
    { 0, NULL }
};

#define FSSO_FGT_SENDER_UNKNOWN     0
#define FSSO_FGT_SENDER_COLLECTOR   1
#define FSSO_FGT_SENDER_FORTIGATE   2

static const value_string fsso_fgt_sender_vals[] = {
    { FSSO_FGT_SENDER_COLLECTOR, "Collector Agent" },
    { FSSO_FGT_SENDER_FORTIGATE, "FortiGate" },
    { 0, NULL }
};

/* What is kept of a message while its fields are dissected */
typedef struct {
    uint32_t    type;
    unsigned    sender;
    unsigned    records;
    unsigned    groups;
} fsso_fgt_message_t;

/* The Collector Agent's end of a connection */
typedef struct {
    address     addr;
    uint32_t    port;
} fsso_fgt_conv_t;

/* Which side sent the message. There is no fixed port to go by, so the
 * Collector Agent's end is learned from the first message that tells: the
 * Collector Agent sends the first HELLO of a connection, and only it sends
 * AUTH, LOGON_INFO and LOGON_EVENT; only the FortiGate sends GET_AD_INFO and
 * GET_LOGON_INFO. The answer is kept for each frame, so it is the same on
 * every pass. A capture that starts between the two HELLO messages of a
 * connection gets the two ends the wrong way round. */
static unsigned
fsso_fgt_sender(packet_info *pinfo, uint32_t message_type)
{
    conversation_t *conversation;
    fsso_fgt_conv_t *conv;
    unsigned sender;
    bool from_collector;

    sender = GPOINTER_TO_UINT(p_get_proto_data(wmem_file_scope(), pinfo, proto_fortinet_sso_fortigate, 0));
    if (sender != FSSO_FGT_SENDER_UNKNOWN || PINFO_FD_VISITED(pinfo)) {
        return sender;
    }

    conversation = find_or_create_conversation(pinfo);
    conv = (fsso_fgt_conv_t *)conversation_get_proto_data(conversation, proto_fortinet_sso_fortigate);
    if (!conv) {
        switch (message_type) {
        case FSSO_FGT_MSG_HELLO:
        case FSSO_FGT_MSG_AUTH:
        case FSSO_FGT_MSG_LOGON_INFO:
        case FSSO_FGT_MSG_LOGON_EVENT:
            from_collector = true;
            break;
        case FSSO_FGT_MSG_GET_AD_INFO:
        case FSSO_FGT_MSG_GET_LOGON_INFO:
            from_collector = false;
            break;
        default:
            return FSSO_FGT_SENDER_UNKNOWN;
        }
        conv = wmem_new(wmem_file_scope(), fsso_fgt_conv_t);
        copy_address_wmem(wmem_file_scope(), &conv->addr, from_collector ? &pinfo->src : &pinfo->dst);
        conv->port = from_collector ? pinfo->srcport : pinfo->destport;
        conversation_add_proto_data(conversation, proto_fortinet_sso_fortigate, conv);
    }

    if (conv->port == pinfo->srcport && addresses_equal(&conv->addr, &pinfo->src)) {
        sender = FSSO_FGT_SENDER_COLLECTOR;
    } else {
        sender = FSSO_FGT_SENDER_FORTIGATE;
    }
    p_add_proto_data(wmem_file_scope(), pinfo, proto_fortinet_sso_fortigate, 0, GUINT_TO_POINTER(sender));
    return sender;
}

/* Length, ID and data type of a field, under the item that shows its value */
static proto_tree *
fsso_fgt_add_field_header(proto_item *item, tvbuff_t *tvb, unsigned offset)
{
    proto_tree *field_tree;

    field_tree = proto_item_add_subtree(item, ett_fortinet_sso_fortigate_field);
    proto_tree_add_item(field_tree, hf_fsso_fgt_field_length, tvb, offset, 4, ENC_BIG_ENDIAN);
    proto_tree_add_item(field_tree, hf_fsso_fgt_field_id, tvb, offset + 4, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(field_tree, hf_fsso_fgt_field_data_type, tvb, offset + 5, 1, ENC_BIG_ENDIAN);
    return field_tree;
}

/* Dissect the fields from offset to end. The data type of a field says how to
 * read its value and the ID what it is, so a known ID is only shown as such
 * with a data type that fits. What the fields of a logon record say is added
 * to the line of the record (record_item) as they come and, for a logon event,
 * to the Info column. */
static void
// NOLINTNEXTLINE(misc-no-recursion)
dissect_fsso_fgt_fields(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, unsigned end, proto_item *record_item, fsso_fgt_message_t *message)
{
    /* A logon event is about one user; LOGON_INFO lists any number of them */
    bool logon_event = message->type == FSSO_FGT_MSG_LOGON_EVENT;

    while (offset < end) {
        proto_item *item, *nested_record_item = record_item;
        proto_tree *field_tree = NULL;
        uint32_t length, value, port_min, port_max;
        uint8_t id, data_type;
        unsigned value_offset, value_length, value_end, name_end, hyphen, start, stop;
        const char *text;

        if (end - offset < FSSO_FGT_FIELD_HEADER_LEN) {
            proto_tree_add_expert(tree, pinfo, &ei_fsso_fgt_field_length, tvb, offset, end - offset);
            break;
        }
        length = tvb_get_ntohl(tvb, offset);
        if (length < FSSO_FGT_FIELD_HEADER_LEN || length > end - offset) {
            item = proto_tree_add_item(tree, hf_fsso_fgt_field_length, tvb, offset, 4, ENC_BIG_ENDIAN);
            expert_add_info(pinfo, item, &ei_fsso_fgt_field_length);
            break;
        }
        id = tvb_get_uint8(tvb, offset + 4);
        data_type = tvb_get_uint8(tvb, offset + 5);
        value_offset = offset + FSSO_FGT_FIELD_HEADER_LEN;
        value_length = length - FSSO_FGT_FIELD_HEADER_LEN;
        value_end = value_offset + value_length;

        if (data_type == FSSO_FGT_DATA_NESTED) {
            switch (id) {
            case FSSO_FGT_ID_RECORD:
                item = proto_tree_add_item(tree, hf_fsso_fgt_record, tvb, offset, length, ENC_NA);
                nested_record_item = item;
                message->records++;
                break;
            default:
                item = proto_tree_add_item(tree, hf_fsso_fgt_field_nested, tvb, offset, length, ENC_NA);
                break;
            }
            field_tree = fsso_fgt_add_field_header(item, tvb, offset);
            increment_dissection_depth(pinfo);
            dissect_fsso_fgt_fields(tvb, pinfo, field_tree, value_offset, value_end, nested_record_item, message);
            decrement_dissection_depth(pinfo);
        } else if (data_type == FSSO_FGT_DATA_UINT32 && value_length == 4) {
            switch (id) {
            case FSSO_FGT_ID_SEQUENCE:
                item = proto_tree_add_item(tree, hf_fsso_fgt_sequence, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_HELLO_OPTION:
                item = proto_tree_add_item(tree, hf_fsso_fgt_hello_option, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_GET_AD_INFO_OPTION:
                item = proto_tree_add_item(tree, hf_fsso_fgt_get_ad_info_option, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_GET_LOGON_INFO_OPTION:
                item = proto_tree_add_item(tree, hf_fsso_fgt_get_logon_info_option, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_GET_LOGON_INFO_REF:
                item = proto_tree_add_item(tree, hf_fsso_fgt_get_logon_info_ref_point, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_AD_INFO_FLAG:
                item = proto_tree_add_item(tree, hf_fsso_fgt_ad_info_flag, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_LOGON_INFO_FLAG:
                item = proto_tree_add_item(tree, hf_fsso_fgt_logon_info_flag, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_LOGON_INFO_REF:
                item = proto_tree_add_item(tree, hf_fsso_fgt_logon_info_ref_point, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_LOGON_EVENT_FLAG:
                item = proto_tree_add_item(tree, hf_fsso_fgt_logon_event_flag, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_AUTH_STATUS:
                item = proto_tree_add_item_ret_uint(tree, hf_fsso_fgt_auth_status, tvb, value_offset, 4, ENC_BIG_ENDIAN, &value);
                col_append_fstr(pinfo->cinfo, COL_INFO, ": %s", val_to_str_const(value, fsso_fgt_auth_status_vals, "Unknown"));
                if (value == 0) {
                    expert_add_info(pinfo, item, &ei_fsso_fgt_auth_refused);
                }
                break;
            case FSSO_FGT_ID_RECORD_LOGON:
                item = proto_tree_add_item_ret_uint(tree, hf_fsso_fgt_record_logon, tvb, value_offset, 4, ENC_BIG_ENDIAN, &value);
                text = val_to_str_const(value, fsso_fgt_record_logon_vals, "Unknown");
                proto_item_append_text(record_item, ": %s", text);
                if (logon_event) {
                    col_append_fstr(pinfo->cinfo, COL_INFO, ": %s", text);
                }
                break;
            case FSSO_FGT_ID_RECORD_MONITOR_TYPE:
                item = proto_tree_add_item_ret_uint(tree, hf_fsso_fgt_record_monitor_type, tvb, value_offset, 4, ENC_BIG_ENDIAN, &value);
                text = try_val_to_str(value, fsso_fgt_monitor_type_vals);
                if (text) {
                    proto_item_append_text(record_item, ", %s", text);
                }
                break;
            case FSSO_FGT_ID_RECORD_IP:
                item = proto_tree_add_item(tree, hf_fsso_fgt_record_ip, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                text = tvb_ip_to_str(pinfo->pool, tvb, value_offset);
                proto_item_append_text(record_item, ", %s", text);
                if (logon_event) {
                    col_append_fstr(pinfo->cinfo, COL_INFO, ", %s", text);
                }
                break;
            case FSSO_FGT_ID_RECORD_TIME:
                item = proto_tree_add_item(tree, hf_fsso_fgt_record_time, tvb, value_offset, 4, ENC_TIME_SECS|ENC_BIG_ENDIAN);
                break;
            case FSSO_FGT_ID_RECORD_SESSION_ID:
                item = proto_tree_add_item_ret_uint(tree, hf_fsso_fgt_record_session_id, tvb, value_offset, 4, ENC_BIG_ENDIAN, &value);
                if (logon_event) {
                    col_append_fstr(pinfo->cinfo, COL_INFO, ", session %u", value);
                }
                break;
            case FSSO_FGT_ID_RECORD_PORT_RANGE:
                /* Ports the TS Agent gave the user: first and last in 2 bytes each */
                item = proto_tree_add_item(tree, hf_fsso_fgt_record_port_range, tvb, value_offset, 4, ENC_NA);
                field_tree = fsso_fgt_add_field_header(item, tvb, offset);
                proto_tree_add_item_ret_uint(field_tree, hf_fsso_fgt_record_port_range_min, tvb, value_offset, 2, ENC_BIG_ENDIAN, &port_min);
                proto_tree_add_item_ret_uint(field_tree, hf_fsso_fgt_record_port_range_max, tvb, value_offset + 2, 2, ENC_BIG_ENDIAN, &port_max);
                proto_item_append_text(item, ": %u-%u", port_min, port_max);
                proto_item_append_text(record_item, ", ports %u-%u", port_min, port_max);
                break;
            default:
                item = proto_tree_add_item(tree, hf_fsso_fgt_field_uint, tvb, value_offset, 4, ENC_BIG_ENDIAN);
                break;
            }
        } else if (data_type == FSSO_FGT_DATA_STRING || data_type == FSSO_FGT_DATA_BYTES) {
            /* The FortiGate sends its strings as bytes padded with zeros */
            switch (id) {
            case FSSO_FGT_ID_HELLO_VERSION:
                item = proto_tree_add_item_ret_string(tree, hf_fsso_fgt_hello_version, tvb, value_offset, value_length, ENC_ASCII, pinfo->pool, (const uint8_t**)&text);
                col_append_fstr(pinfo->cinfo, COL_INFO, ": %s", text);
                break;
            case FSSO_FGT_ID_HELLO_AUTH_DATA:
                item = proto_tree_add_item(tree, hf_fsso_fgt_hello_auth_data, tvb, value_offset, value_length, ENC_NA);
                /* The Collector Agent's differs on every connection; the
                 * FortiGate is accepted or refused on what it sends back */
                if (message->sender == FSSO_FGT_SENDER_COLLECTOR) {
                    proto_item_append_text(item, " (challenge)");
                } else if (message->sender == FSSO_FGT_SENDER_FORTIGATE) {
                    proto_item_append_text(item, " (response)");
                }
                break;
            case FSSO_FGT_ID_HELLO_NAME:
                item = proto_tree_add_item_ret_string(tree, hf_fsso_fgt_hello_name, tvb, value_offset, value_length, ENC_ASCII, pinfo->pool, (const uint8_t**)&text);
                col_append_fstr(pinfo->cinfo, COL_INFO, ", %s", text);
                field_tree = fsso_fgt_add_field_header(item, tvb, offset);
                /* A FortiGate's name is its serial number, a hyphen and the VDOM.
                 * A serial number has no hyphen, a VDOM name can have one. */
                if (message->sender == FSSO_FGT_SENDER_FORTIGATE && value_length > 0) {
                    if (!tvb_find_uint8_length(tvb, value_offset, value_length, 0, &name_end)) {
                        name_end = value_end;
                    }
                    if (tvb_find_uint8_length(tvb, value_offset, name_end - value_offset, '-', &hyphen) &&
                        hyphen > value_offset && hyphen + 1 < name_end) {
                        proto_tree_add_item(field_tree, hf_fsso_fgt_hello_serial_number, tvb, value_offset, hyphen - value_offset, ENC_ASCII);
                        proto_tree_add_item(field_tree, hf_fsso_fgt_hello_vdom, tvb, hyphen + 1, name_end - hyphen - 1, ENC_ASCII);
                    }
                }
                break;
            case FSSO_FGT_ID_AD_INFO_GROUP:
                item = proto_tree_add_item(tree, hf_fsso_fgt_ad_info_group, tvb, value_offset, value_length, ENC_ASCII);
                message->groups++;
                break;
            case FSSO_FGT_ID_RECORD_WORKSTATION:
                item = proto_tree_add_item(tree, hf_fsso_fgt_record_workstation, tvb, value_offset, value_length, ENC_ASCII);
                break;
            case FSSO_FGT_ID_RECORD_DOMAIN:
                item = proto_tree_add_item_ret_string(tree, hf_fsso_fgt_record_domain, tvb, value_offset, value_length, ENC_ASCII, pinfo->pool, (const uint8_t**)&text);
                proto_item_append_text(record_item, ", %s", text);
                if (logon_event) {
                    col_append_fstr(pinfo->cinfo, COL_INFO, ", %s", text);
                }
                break;
            case FSSO_FGT_ID_RECORD_USER:
                /* Follows the domain: DOMAIN/USER, as the Collector Agent logs it */
                item = proto_tree_add_item_ret_string(tree, hf_fsso_fgt_record_user, tvb, value_offset, value_length, ENC_ASCII, pinfo->pool, (const uint8_t**)&text);
                proto_item_append_text(record_item, "/%s", text);
                if (logon_event) {
                    col_append_fstr(pinfo->cinfo, COL_INFO, "/%s", text);
                }
                break;
            case FSSO_FGT_ID_RECORD_IPV6:
                /* Takes the place of the IP Address for a user on IPv6 */
                if (value_length == 16) {
                    item = proto_tree_add_item(tree, hf_fsso_fgt_record_ipv6, tvb, value_offset, 16, ENC_NA);
                    text = tvb_ip6_to_str(pinfo->pool, tvb, value_offset);
                    proto_item_append_text(record_item, ", %s", text);
                    if (logon_event) {
                        col_append_fstr(pinfo->cinfo, COL_INFO, ", %s", text);
                    }
                } else {
                    item = proto_tree_add_item(tree, hf_fsso_fgt_field_bytes, tvb, value_offset, value_length, ENC_NA);
                }
                break;
            case FSSO_FGT_ID_RECORD_GROUPS:
                item = proto_tree_add_item(tree, hf_fsso_fgt_record_groups, tvb, value_offset, value_length, ENC_ASCII);
                field_tree = fsso_fgt_add_field_header(item, tvb, offset);
                /* A row for each group, so that one group can be filtered on */
                for (start = value_offset; start < value_end; start = stop + 1) {
                    if (!tvb_find_uint8_length(tvb, start, value_end - start, '+', &stop)) {
                        stop = value_end;
                    }
                    if (stop > start) {
                        proto_tree_add_item(field_tree, hf_fsso_fgt_record_group, tvb, start, stop - start, ENC_ASCII);
                    }
                }
                break;
            default:
                if (data_type == FSSO_FGT_DATA_STRING) {
                    item = proto_tree_add_item(tree, hf_fsso_fgt_field_string, tvb, value_offset, value_length, ENC_ASCII);
                } else {
                    item = proto_tree_add_item(tree, hf_fsso_fgt_field_bytes, tvb, value_offset, value_length, ENC_NA);
                }
                break;
            }
        } else {
            item = proto_tree_add_item(tree, hf_fsso_fgt_field_bytes, tvb, value_offset, value_length, ENC_NA);
        }

        /* Length, ID and data type, unless they are there already, above
         * the rows added under the field */
        if (!field_tree) {
            fsso_fgt_add_field_header(item, tvb, offset);
        }

        offset += length;
    }
}

static int
dissect_fortinet_sso_fortigate_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
    proto_item *ti, *message_item, *type_item;
    proto_tree *fsso_tree, *message_tree;
    fsso_fgt_message_t message = { 0, FSSO_FGT_SENDER_UNKNOWN, 0, 0 };
    unsigned length;
    const char *message_name;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "FSSO FortiGate");

    length = tvb_reported_length(tvb);

    ti = proto_tree_add_item(tree, proto_fortinet_sso_fortigate, tvb, 0, -1, ENC_NA);
    fsso_tree = proto_item_add_subtree(ti, ett_fortinet_sso_fortigate);

    message_item = proto_tree_add_item(fsso_tree, hf_fsso_fgt_message, tvb, 0, -1, ENC_NA);
    message_tree = proto_item_add_subtree(message_item, ett_fortinet_sso_fortigate_message);

    proto_tree_add_item(message_tree, hf_fsso_fgt_field_length, tvb, 0, 4, ENC_BIG_ENDIAN);
    type_item = proto_tree_add_item_ret_uint(message_tree, hf_fsso_fgt_message_type, tvb, 4, 1, ENC_BIG_ENDIAN, &message.type);
    if (!try_val_to_str(message.type, fsso_fgt_message_type_vals)) {
        expert_add_info(pinfo, type_item, &ei_fsso_fgt_message_type_unknown);
    }
    proto_tree_add_item(message_tree, hf_fsso_fgt_field_data_type, tvb, 5, 1, ENC_BIG_ENDIAN);

    message_name = val_to_str_const(message.type, fsso_fgt_message_type_vals, "Unknown message");
    proto_item_append_text(message_item, ": %s", message_name);
    col_append_sep_str(pinfo->cinfo, COL_INFO, " | ", message_name);

    message.sender = fsso_fgt_sender(pinfo, message.type);
    if (message.sender != FSSO_FGT_SENDER_UNKNOWN) {
        proto_item *sender_item = proto_tree_add_uint(message_tree, hf_fsso_fgt_sender, tvb, 0, 0, message.sender);
        proto_item_set_generated(sender_item);
    }

    dissect_fsso_fgt_fields(tvb, pinfo, message_tree, FSSO_FGT_FIELD_HEADER_LEN, length, NULL, &message);

    /* The user of a logon event is in the Info column by now */
    if (message.records > 0 && message.type != FSSO_FGT_MSG_LOGON_EVENT) {
        col_append_fstr(pinfo->cinfo, COL_INFO, ": %u record%s", message.records, message.records == 1 ? "" : "s");
    } else if (message.groups > 0) {
        col_append_fstr(pinfo->cinfo, COL_INFO, ": %u group%s", message.groups, message.groups == 1 ? "" : "s");
    }

    return length;
}

static unsigned
get_fortinet_sso_fortigate_message_len(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
    return tvb_get_ntohl(tvb, offset);
}

static int
dissect_fortinet_sso_fortigate(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data)
{
    col_clear(pinfo->cinfo, COL_INFO);
    tcp_dissect_pdus(tvb, pinfo, tree, true, 4, get_fortinet_sso_fortigate_message_len, dissect_fortinet_sso_fortigate_message, data);
    return tvb_reported_length(tvb);
}

/* Every message seen starts the same way: its own length, a message type from
 * 0x80, the nested data type, then the sequence number field. The port is
 * not checked, it can be changed on the Collector Agent. */
static bool
dissect_fortinet_fsso_fgt_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    conversation_t *conversation;

    if (tvb_captured_length(tvb) < 2 * FSSO_FGT_FIELD_HEADER_LEN + 4) {
        return false;
    }
    if (tvb_get_ntohl(tvb, 0) < 2 * FSSO_FGT_FIELD_HEADER_LEN + 4) {
        return false;
    }
    if ((tvb_get_uint8(tvb, 4) & 0xF0) != 0x80 || tvb_get_uint8(tvb, 5) != FSSO_FGT_DATA_NESTED) {
        return false;
    }
    if (tvb_get_ntohl(tvb, 6) != FSSO_FGT_FIELD_HEADER_LEN + 4 ||
        tvb_get_uint8(tvb, 10) != FSSO_FGT_ID_SEQUENCE ||
        tvb_get_uint8(tvb, 11) != FSSO_FGT_DATA_UINT32) {
        return false;
    }

    /* The rest of the connection is ours, also a segment that starts in the
     * middle of a message */
    conversation = find_or_create_conversation(pinfo);
    conversation_set_dissector(conversation, fortinet_sso_fortigate_handle);

    dissect_fortinet_sso_fortigate(tvb, pinfo, tree, data);
    return true;
}

static bool
dissect_fortinet_fsso_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    uint32_t length_remaining, length;

    if (tvb_captured_length(tvb) < 2) {
        return false;
    }

    length_remaining = tvb_reported_length_remaining(tvb, 0);
    //first bytes is the length of payload
    length = tvb_get_ntohs(tvb, 0);
    if(length_remaining != length)
    {
        return false;
    }

    //always send with UDP Destination Port 80002
    if(pinfo->destport != UDP_FSSO)
    {
        return false;
    }

    dissect_fortinet_sso(tvb, pinfo, tree, data);
    return true;
}

/* In the TLS connection of an agent the messages follow one another, each
 * with its own length. The TLS ports are preferences and not heuristics: the
 * messages have no fixed bytes to tell them from other decrypted data. */
static unsigned
get_fortinet_sso_message_len(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
    return tvb_get_ntohs(tvb, offset);
}

static int
dissect_fortinet_sso_tls(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data)
{
    tcp_dissect_pdus(tvb, pinfo, tree, true, 2, get_fortinet_sso_message_len, dissect_fortinet_sso, data);
    return tvb_reported_length(tvb);
}

void
proto_register_fortinet_sso(void)
{
    static hf_register_info hf[] = {
        { &hf_fsso_length,
        { "Length", "fortinet_sso.length", FT_UINT16, BASE_DEC, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_timestamp,
        { "Timestamp", "fortinet_sso.timestamp", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_client_ip,
        { "Client IP", "fortinet_sso.client_ip", FT_IPv4, BASE_NONE, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_payload_length,
        { "Payload Length", "fortinet_sso.payload_length", FT_UINT16, BASE_DEC, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_string,
        { "String", "fortinet_sso.string", FT_STRINGZ, BASE_NONE, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_user,
        { "User", "fortinet_sso.user", FT_STRING, BASE_NONE, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_domain,
        { "Domain", "fortinet_sso.domain", FT_STRING, BASE_NONE, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_host,
        { "Host", "fortinet_sso.host", FT_STRING, BASE_NONE, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_version,
        { "Version", "fortinet_sso.version", FT_STRING, BASE_NONE, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_message_kind,
        { "Message Kind", "fortinet_sso.message_kind", FT_UINT8, BASE_DEC, VALS(fsso_message_kind_vals), 0x0,
        "Worked out from the layout, the message has no type field", HFILL}},

        { &hf_fsso_additional_ip,
        { "Additional IP", "fortinet_sso.additional_ip", FT_IPv4, BASE_NONE, NULL, 0x0,
        "Another IPv4 address of the client, 0.0.0.0 when unused", HFILL}},

        { &hf_fsso_additional_ipv6,
        { "Additional IPv6", "fortinet_sso.additional_ipv6", FT_IPv6, BASE_NONE, NULL, 0x0,
        "An IPv6 address of the client", HFILL}},

        { &hf_fsso_tsagent_sync_id,
        { "Sync ID", "fortinet_sso.tsagent.sync_id", FT_UINT32, BASE_HEX, NULL, 0x0,
        "Changes when the TS Agent restarts", HFILL}},

        { &hf_fsso_tsagent_event_type,
        { "Event Type", "fortinet_sso.tsagent.event_type", FT_UINT8, BASE_HEX, VALS(fsso_tsagent_event_type_vals), 0x0,
        NULL, HFILL}},

        { &hf_fsso_tsagent_length,
        { "TS Agent Data Length", "fortinet_sso.tsagent.length", FT_UINT16, BASE_DEC, NULL, 0x0,
        "From the Sync ID to the last port range", HFILL}},

        { &hf_fsso_tsagent_session_id,
        { "Session ID", "fortinet_sso.tsagent.session_id", FT_UINT32, BASE_DEC, NULL, 0x0,
        "Session of the user on the terminal server", HFILL}},

        { &hf_fsso_tsagent_number_port_range,
        { "Number of Port Range", "fortinet_sso.tsagent.port_range.number", FT_UINT16, BASE_DEC, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_tsagent_port_range_min,
        { "Port Range (Min)", "fortinet_sso.tsagent.port_range.min", FT_UINT16, BASE_DEC, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_tsagent_port_range_max,
        { "Port Range (Max)", "fortinet_sso.tsagent.port_range.max", FT_UINT16, BASE_DEC, NULL, 0x0,
        NULL, HFILL}},

        { &hf_fsso_unknown,
        { "Unknown", "fortinet_sso.unknown", FT_BYTES, BASE_NONE, NULL, 0x0,
        "Unknown Data...", HFILL}},

        { &hf_fsso_unknown_ipv4,
        { "Unknown IPv4", "fortinet_sso.unknown.ipv4", FT_IPv4, BASE_NONE, NULL, 0x0,
        "Unknown Data...", HFILL}},

    };

    static hf_register_info hf_fortigate[] = {
        { &hf_fsso_fgt_message,
        { "Message", "fortinet_sso_fortigate.message", FT_NONE, BASE_NONE, NULL, 0x0,
        "A message between the Collector Agent and the FortiGate", HFILL}},

        { &hf_fsso_fgt_message_type,
        { "Message Type", "fortinet_sso_fortigate.message_type", FT_UINT8, BASE_HEX, VALS(fsso_fgt_message_type_vals), 0x0,
        "The ID of the field that holds the whole message", HFILL}},

        { &hf_fsso_fgt_sender,
        { "Sender", "fortinet_sso_fortigate.sender", FT_UINT8, BASE_DEC, VALS(fsso_fgt_sender_vals), 0x0,
        "Which side sent the message, worked out from the messages of the connection", HFILL}},

        { &hf_fsso_fgt_field_length,
        { "Field Length", "fortinet_sso_fortigate.field.length", FT_UINT32, BASE_DEC, NULL, 0x0,
        "Length of the field, these 4 bytes included", HFILL}},

        { &hf_fsso_fgt_field_id,
        { "Field ID", "fortinet_sso_fortigate.field.id", FT_UINT8, BASE_HEX, NULL, 0x0,
        "What the field is; the same ID means the same thing in every message", HFILL}},

        { &hf_fsso_fgt_field_data_type,
        { "Data Type", "fortinet_sso_fortigate.field.data_type", FT_UINT8, BASE_HEX, VALS(fsso_fgt_data_type_vals), 0x0,
        "How to read the value; a nested field holds more fields", HFILL}},

        { &hf_fsso_fgt_field_uint,
        { "Unknown Integer", "fortinet_sso_fortigate.field.uint", FT_UINT32, BASE_DEC_HEX, NULL, 0x0,
        "A field with no known meaning", HFILL}},

        { &hf_fsso_fgt_field_string,
        { "Unknown String", "fortinet_sso_fortigate.field.string", FT_STRING, BASE_NONE, NULL, 0x0,
        "A field with no known meaning", HFILL}},

        { &hf_fsso_fgt_field_bytes,
        { "Unknown Bytes", "fortinet_sso_fortigate.field.bytes", FT_BYTES, BASE_NONE, NULL, 0x0,
        "A field with no known meaning", HFILL}},

        { &hf_fsso_fgt_field_nested,
        { "Unknown Nested Field", "fortinet_sso_fortigate.field.nested", FT_NONE, BASE_NONE, NULL, 0x0,
        "A field that holds other fields, with no known meaning", HFILL}},

        { &hf_fsso_fgt_sequence,
        { "Sequence", "fortinet_sso_fortigate.sequence", FT_UINT32, BASE_DEC, NULL, 0x0,
        "Each side counts its own messages; a reply carries the number of the message it answers", HFILL}},

        { &hf_fsso_fgt_hello_option,
        { "Option", "fortinet_sso_fortigate.hello.option", FT_UINT32, BASE_HEX, NULL, 0x0,
        "Logged by the Collector Agent as \"option\"; the meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_hello_version,
        { "Version", "fortinet_sso_fortigate.hello.version", FT_STRINGZPAD, BASE_NONE, NULL, 0x0,
        "Version of the sender", HFILL}},

        { &hf_fsso_fgt_hello_auth_data,
        { "Authentication Data", "fortinet_sso_fortigate.hello.auth_data", FT_BYTES, BASE_NONE, NULL, 0x0,
        "16 bytes: the Collector Agent's differ on every connection, and it accepts or refuses the FortiGate on the ones the FortiGate sends back", HFILL}},

        { &hf_fsso_fgt_hello_name,
        { "Name", "fortinet_sso_fortigate.hello.name", FT_STRINGZPAD, BASE_NONE, NULL, 0x0,
        "Name of the sender: for a FortiGate its serial number, a hyphen and the VDOM", HFILL}},

        { &hf_fsso_fgt_hello_serial_number,
        { "Serial Number", "fortinet_sso_fortigate.hello.serial_number", FT_STRING, BASE_NONE, NULL, 0x0,
        "The part of a FortiGate's name before its first hyphen", HFILL}},

        { &hf_fsso_fgt_hello_vdom,
        { "VDOM", "fortinet_sso_fortigate.hello.vdom", FT_STRING, BASE_NONE, NULL, 0x0,
        "The part of a FortiGate's name after its first hyphen", HFILL}},

        { &hf_fsso_fgt_auth_status,
        { "Status", "fortinet_sso_fortigate.auth.status", FT_UINT32, BASE_DEC, VALS(fsso_fgt_auth_status_vals), 0x0,
        "Whether the Collector Agent accepted the FortiGate", HFILL}},

        { &hf_fsso_fgt_ad_info_flag,
        { "AD Info Flag", "fortinet_sso_fortigate.ad_info.flag", FT_UINT32, BASE_HEX, NULL, 0x0,
        "The meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_get_ad_info_option,
        { "Option", "fortinet_sso_fortigate.get_ad_info.option", FT_UINT32, BASE_HEX, NULL, 0x0,
        "Logged by the Collector Agent as \"option\"; the meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_ad_info_group,
        { "Group", "fortinet_sso_fortigate.ad_info.group", FT_STRING, BASE_NONE, NULL, 0x0,
        "A group of the domain, as DOMAIN/GROUP", HFILL}},

        { &hf_fsso_fgt_get_logon_info_option,
        { "Option", "fortinet_sso_fortigate.get_logon_info.option", FT_UINT32, BASE_HEX, NULL, 0x0,
        "Logged by the Collector Agent as \"option\"; the meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_get_logon_info_ref_point,
        { "Ref Point", "fortinet_sso_fortigate.get_logon_info.ref_point", FT_UINT32, BASE_HEX, NULL, 0x0,
        "Logged by the Collector Agent as \"ref point\"; the meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_logon_info_flag,
        { "Logon Info Flag", "fortinet_sso_fortigate.logon_info.flag", FT_UINT32, BASE_HEX, NULL, 0x0,
        "The meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_logon_info_ref_point,
        { "Ref Point", "fortinet_sso_fortigate.logon_info.ref_point", FT_UINT32, BASE_HEX, NULL, 0x0,
        "The meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_logon_event_flag,
        { "Logon Event Flag", "fortinet_sso_fortigate.logon_event.flag", FT_UINT32, BASE_HEX, NULL, 0x0,
        "Logged by the Collector Agent as \"logon event flag\"; the meaning of the value is not known", HFILL}},

        { &hf_fsso_fgt_record,
        { "Logon Record", "fortinet_sso_fortigate.record", FT_NONE, BASE_NONE, NULL, 0x0,
        "One user on one workstation", HFILL}},

        { &hf_fsso_fgt_record_logon,
        { "Event Type", "fortinet_sso_fortigate.record.logon", FT_UINT32, BASE_DEC, VALS(fsso_fgt_record_logon_vals), 0x0,
        "Whether the user logged on or logged off", HFILL}},

        { &hf_fsso_fgt_record_ip,
        { "IP Address", "fortinet_sso_fortigate.record.ip", FT_IPv4, BASE_NONE, NULL, 0x0,
        "Address the user is logged on from", HFILL}},

        { &hf_fsso_fgt_record_ipv6,
        { "IPv6 Address", "fortinet_sso_fortigate.record.ipv6", FT_IPv6, BASE_NONE, NULL, 0x0,
        "Address the user is logged on from, in place of the IP Address", HFILL}},

        { &hf_fsso_fgt_record_workstation,
        { "Workstation", "fortinet_sso_fortigate.record.workstation", FT_STRING, BASE_NONE, NULL, 0x0,
        "For a TS Agent user, the terminal server address, domain and session ID joined with '!'", HFILL}},

        { &hf_fsso_fgt_record_domain,
        { "Domain", "fortinet_sso_fortigate.record.domain", FT_STRING, BASE_NONE, NULL, 0x0,
        "Domain of the user", HFILL}},

        { &hf_fsso_fgt_record_user,
        { "User", "fortinet_sso_fortigate.record.user", FT_STRING, BASE_NONE, NULL, 0x0,
        "Name of the user", HFILL}},

        { &hf_fsso_fgt_record_time,
        { "Time", "fortinet_sso_fortigate.record.time", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0x0,
        "Time of the Collector Agent's entry: a logoff sent from its cache repeats the logon time", HFILL}},

        { &hf_fsso_fgt_record_session_id,
        { "Session ID", "fortinet_sso_fortigate.record.session_id", FT_UINT32, BASE_DEC, NULL, 0x0,
        "Session of the user on the terminal server", HFILL}},

        { &hf_fsso_fgt_record_port_range_min,
        { "Port Range (Min)", "fortinet_sso_fortigate.record.port_range.min", FT_UINT16, BASE_DEC, NULL, 0x0,
        "First port of the range", HFILL}},

        { &hf_fsso_fgt_record_port_range_max,
        { "Port Range (Max)", "fortinet_sso_fortigate.record.port_range.max", FT_UINT16, BASE_DEC, NULL, 0x0,
        "Last port of the range", HFILL}},

        { &hf_fsso_fgt_record_groups,
        { "Groups", "fortinet_sso_fortigate.record.groups", FT_STRING, BASE_NONE, NULL, 0x0,
        "Groups of the user, separated by '+'", HFILL}},

        { &hf_fsso_fgt_record_group,
        { "Group", "fortinet_sso_fortigate.record.group", FT_STRING, BASE_NONE, NULL, 0x0,
        "One group of the user, as DOMAIN/GROUP", HFILL}},

        { &hf_fsso_fgt_record_monitor_type,
        { "Monitor Type", "fortinet_sso_fortigate.record.monitor_type", FT_UINT32, BASE_HEX, VALS(fsso_fgt_monitor_type_vals), 0x0,
        "Where the Collector Agent learned of the logon", HFILL}},

        { &hf_fsso_fgt_record_port_range,
        { "Port Range", "fortinet_sso_fortigate.record.port_range", FT_NONE, BASE_NONE, NULL, 0x0,
        "Ports the TS Agent assigned to the user", HFILL}},

    };

    static int *ett[] = {
        &ett_fortinet_sso,
        &ett_fortinet_sso_fortigate,
        &ett_fortinet_sso_fortigate_message,
        &ett_fortinet_sso_fortigate_field,
    };

    static ei_register_info ei[] = {
        { &ei_fsso_fgt_field_length,
        { "fortinet_sso_fortigate.field.length.invalid", PI_MALFORMED, PI_ERROR,
        "Field length is too short or runs past the end of the field that holds it", EXPFILL }},
        { &ei_fsso_fgt_auth_refused,
        { "fortinet_sso_fortigate.auth.refused", PI_RESPONSE_CODE, PI_WARN,
        "The Collector Agent refused the FortiGate", EXPFILL }},
        { &ei_fsso_fgt_message_type_unknown,
        { "fortinet_sso_fortigate.message_type.unknown", PI_UNDECODED, PI_NOTE,
        "Message type with no known name", EXPFILL }},
    };

    expert_module_t *expert_fortinet_sso;

    proto_fortinet_sso = proto_register_protocol("Fortinet Single Sign On", "fortinet_sso", "fortinet_sso");
    fortinet_sso_handle = register_dissector("fortinet_sso", dissect_fortinet_sso, proto_fortinet_sso);
    fortinet_sso_tls_handle = register_dissector("fortinet_sso.tls", dissect_fortinet_sso_tls, proto_fortinet_sso);

    proto_register_field_array(proto_fortinet_sso, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    /* The Collector Agent to FortiGate connection: another format, so a
     * protocol of its own */
    proto_fortinet_sso_fortigate = proto_register_protocol("Fortinet Single Sign On - Collector Agent to FortiGate", "FSSO FortiGate", "fortinet_sso_fortigate");
    fortinet_sso_fortigate_handle = register_dissector("fortinet_sso_fortigate", dissect_fortinet_sso_fortigate, proto_fortinet_sso_fortigate);

    proto_register_field_array(proto_fortinet_sso_fortigate, hf_fortigate, array_length(hf_fortigate));

    expert_fortinet_sso = expert_register_protocol(proto_fortinet_sso_fortigate);
    expert_register_field_array(expert_fortinet_sso, ei, array_length(ei));
}


void
proto_reg_handoff_fortinet_sso(void)
{
    dissector_add_uint_with_preference("udp.port", 0, fortinet_sso_handle);
    heur_dissector_add("udp", dissect_fortinet_fsso_heur, "Fortinet SSO over UDP", "fortinet_sso", proto_fortinet_sso, HEURISTIC_ENABLE);
    dissector_add_uint_with_preference("tls.port", TLS_FSSO, fortinet_sso_tls_handle);

    dissector_add_for_decode_as_with_preference("tcp.port", fortinet_sso_fortigate_handle);
    heur_dissector_add("tcp", dissect_fortinet_fsso_fgt_heur, "Fortinet SSO FortiGate over TCP", "fortinet_sso_fortigate_tcp", proto_fortinet_sso_fortigate, HEURISTIC_ENABLE);
    dissector_add_uint_with_preference("tls.port", TLS_FSSO_FGT, fortinet_sso_fortigate_handle);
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
