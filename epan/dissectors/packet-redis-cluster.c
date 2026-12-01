/* packet-redis-cluster.c
 * Routines for Redis cluster bus dissection
 * Copyright 2026, Steve Loeb <research@admiraltylabs.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * The nodes of a Redis or Valkey cluster talk to each other over the cluster
 * bus, a binary protocol on a second TCP port (the client port plus 10000
 * unless configured otherwise), in TLS if the cluster is set up to use it.
 * Every message begins with the signature "RCmb" and its total length.
 * Most messages carry a 2256-byte header that describes the sender (name,
 * epochs, the hash slots it serves as a 2048-byte bitmap, addresses and
 * flags), followed by data that depends on the message type; publish and
 * module messages may use a 16-byte "light" header instead. All numbers are
 * big-endian.
 *
 * Protocol reference: the Redis and Valkey source code,
 * https://github.com/redis/redis and https://github.com/valkey-io/valkey
 *   src/cluster_legacy.h   (clusterMsg, clusterMsgLight, message data)
 *   src/cluster_legacy.c   (clusterIsValidPacket, clusterProcessPacket)
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/conversation.h>
#include <epan/unit_strings.h>
#include <wsutil/bits_count_ones.h>
#include "packet-tcp.h"
#include "packet-tls.h"

void proto_register_rcmb(void);
void proto_reg_handoff_rcmb(void);

#define RCMB_DEFAULT_PORT       16379

#define RCMB_SIGNATURE          "RCmb"
#define RCMB_FRAME_HEADER_LEN   8       /* signature and total length */
#define RCMB_LIGHT_HEADER_LEN   16
#define RCMB_HEADER_LEN         2256
#define RCMB_NAME_LEN           40
#define RCMB_SECRET_LEN         40
#define RCMB_IP_LEN             46
#define RCMB_SLOTS_LEN          2048    /* 16384 hash slots, one bit each */
#define RCMB_GOSSIP_LEN         104
#define RCMB_EXT_HEADER_LEN     8
/* The servers allocate what the length field says; this only keeps a
 * corrupted length from making TCP wait for a gigabyte. */
#define RCMB_MAX_MESSAGE_LEN    (512 * 1024 * 1024)

#define RCMB_TYPE_LIGHT         0x8000
#define RCMB_TYPE_MASK          0x7FFF

#define RCMB_PING                   0
#define RCMB_PONG                   1
#define RCMB_MEET                   2
#define RCMB_FAIL                   3
#define RCMB_PUBLISH                4
#define RCMB_FAILOVER_AUTH_REQUEST  5
#define RCMB_FAILOVER_AUTH_ACK      6
#define RCMB_UPDATE                 7
#define RCMB_MFSTART                8
#define RCMB_MODULE                 9
#define RCMB_PUBLISHSHARD           10
#define RCMB_FAILOVER_AUTH_NACK     11

#define RCMB_EXT_HOSTNAME           0
#define RCMB_EXT_HUMAN_NODENAME     1
#define RCMB_EXT_FORGOTTEN_NODE     2
#define RCMB_EXT_SHARD_ID           3
#define RCMB_EXT_CLIENT_IPV4        4   /* Internal secret in Redis */
#define RCMB_EXT_CLIENT_IPV6        5
#define RCMB_EXT_CLIENT_PORT        6
#define RCMB_EXT_CLIENT_TLS_PORT    7
#define RCMB_EXT_AVAILABILITY_ZONE  8
#define RCMB_EXT_REPLICA_PRIORITY   9

static dissector_handle_t rcmb_handle;

static int proto_rcmb;

static int hf_rcmb_signature;
static int hf_rcmb_total_length;
static int hf_rcmb_version;
static int hf_rcmb_port;
static int hf_rcmb_type;
static int hf_rcmb_type_light;
static int hf_rcmb_unused;
static int hf_rcmb_gossip_count;
static int hf_rcmb_current_epoch;
static int hf_rcmb_config_epoch;
static int hf_rcmb_replication_offset;
static int hf_rcmb_sender;
static int hf_rcmb_slots;
static int hf_rcmb_slot_count;
static int hf_rcmb_replica_of;
static int hf_rcmb_ip;
static int hf_rcmb_extension_count;
static int hf_rcmb_reserved;
static int hf_rcmb_secondary_port;
static int hf_rcmb_bus_port;
static int hf_rcmb_flags;
static int hf_rcmb_flags_primary;
static int hf_rcmb_flags_replica;
static int hf_rcmb_flags_pfail;
static int hf_rcmb_flags_fail;
static int hf_rcmb_flags_myself;
static int hf_rcmb_flags_handshake;
static int hf_rcmb_flags_noaddr;
static int hf_rcmb_flags_meet;
static int hf_rcmb_flags_migrate_to;
static int hf_rcmb_flags_nofailover;
static int hf_rcmb_flags_extensions;
static int hf_rcmb_flags_light_publish;
static int hf_rcmb_flags_light_module;
static int hf_rcmb_flags_primary_fail;
static int hf_rcmb_flags_nack;
static int hf_rcmb_state;
static int hf_rcmb_mflags;
static int hf_rcmb_mflags_paused;
static int hf_rcmb_mflags_forceack;
static int hf_rcmb_mflags_ext_data;
static int hf_rcmb_gossip;
static int hf_rcmb_gossip_node;
static int hf_rcmb_gossip_ping_sent;
static int hf_rcmb_gossip_pong_received;
static int hf_rcmb_gossip_ip;
static int hf_rcmb_gossip_port;
static int hf_rcmb_gossip_bus_port;
static int hf_rcmb_gossip_secondary_port;
static int hf_rcmb_gossip_unused;
static int hf_rcmb_ext;
static int hf_rcmb_ext_length;
static int hf_rcmb_ext_type;
static int hf_rcmb_ext_unused;
static int hf_rcmb_ext_hostname;
static int hf_rcmb_ext_human_nodename;
static int hf_rcmb_ext_forgotten_node;
static int hf_rcmb_ext_forgotten_ttl;
static int hf_rcmb_ext_shard_id;
static int hf_rcmb_ext_client_ipv4;
static int hf_rcmb_ext_internal_secret;
static int hf_rcmb_ext_client_ipv6;
static int hf_rcmb_ext_client_port;
static int hf_rcmb_ext_client_tls_port;
static int hf_rcmb_ext_availability_zone;
static int hf_rcmb_ext_replica_priority;
static int hf_rcmb_ext_data;
static int hf_rcmb_fail_node;
static int hf_rcmb_publish_channel_length;
static int hf_rcmb_publish_message_length;
static int hf_rcmb_publish_channel;
static int hf_rcmb_publish_message;
static int hf_rcmb_update_config_epoch;
static int hf_rcmb_update_node;
static int hf_rcmb_module_id;
static int hf_rcmb_module_length;
static int hf_rcmb_module_type;
static int hf_rcmb_module_data;
static int hf_rcmb_nack_epoch;
static int hf_rcmb_nack_reason;
static int hf_rcmb_nack_reserved;
static int hf_rcmb_data;

static int ett_rcmb;
static int ett_rcmb_flags;
static int ett_rcmb_mflags;
static int ett_rcmb_gossip;
static int ett_rcmb_ext;

static expert_field ei_rcmb_total_length_invalid;
static expert_field ei_rcmb_ext_length_invalid;

static const value_string rcmb_type_vals[] = {
    { RCMB_PING,                  "PING" },
    { RCMB_PONG,                  "PONG" },
    { RCMB_MEET,                  "MEET" },
    { RCMB_FAIL,                  "FAIL" },
    { RCMB_PUBLISH,               "PUBLISH" },
    { RCMB_FAILOVER_AUTH_REQUEST, "FAILOVER_AUTH_REQUEST" },
    { RCMB_FAILOVER_AUTH_ACK,     "FAILOVER_AUTH_ACK" },
    { RCMB_UPDATE,                "UPDATE" },
    { RCMB_MFSTART,               "MFSTART" },
    { RCMB_MODULE,                "MODULE" },
    { RCMB_PUBLISHSHARD,          "PUBLISHSHARD" },
    { RCMB_FAILOVER_AUTH_NACK,    "FAILOVER_AUTH_NACK" },
    { 0, NULL }
};

static const value_string rcmb_ext_type_vals[] = {
    { RCMB_EXT_HOSTNAME,          "Hostname" },
    { RCMB_EXT_HUMAN_NODENAME,    "Human node name" },
    { RCMB_EXT_FORGOTTEN_NODE,    "Forgotten node" },
    { RCMB_EXT_SHARD_ID,          "Shard ID" },
    { RCMB_EXT_CLIENT_IPV4,       "Client IPv4 address or internal secret" },
    { RCMB_EXT_CLIENT_IPV6,       "Client IPv6 address" },
    { RCMB_EXT_CLIENT_PORT,       "Client port" },
    { RCMB_EXT_CLIENT_TLS_PORT,   "Client TLS port" },
    { RCMB_EXT_AVAILABILITY_ZONE, "Availability zone" },
    { RCMB_EXT_REPLICA_PRIORITY,  "Replica priority" },
    { 0, NULL }
};

static const value_string rcmb_state_vals[] = {
    { 0, "OK" },
    { 1, "FAIL" },
    { 0, NULL }
};

static const value_string rcmb_nack_reason_vals[] = {
    { 1, "Voter is not safe to vote yet" },
    { 2, "Request epoch is older than the voter's" },
    { 3, "Voter already voted in this epoch" },
    { 4, "Requester is a primary" },
    { 5, "Voter does not know the requester's primary" },
    { 6, "Voter still sees the primary up" },
    { 7, "Replica's slot configuration is stale" },
    { 0, NULL }
};

static int * const rcmb_flags_fields[] = {
    &hf_rcmb_flags_primary,
    &hf_rcmb_flags_replica,
    &hf_rcmb_flags_pfail,
    &hf_rcmb_flags_fail,
    &hf_rcmb_flags_myself,
    &hf_rcmb_flags_handshake,
    &hf_rcmb_flags_noaddr,
    &hf_rcmb_flags_meet,
    &hf_rcmb_flags_migrate_to,
    &hf_rcmb_flags_nofailover,
    &hf_rcmb_flags_extensions,
    &hf_rcmb_flags_light_publish,
    &hf_rcmb_flags_light_module,
    &hf_rcmb_flags_primary_fail,
    &hf_rcmb_flags_nack,
    NULL
};

static int * const rcmb_mflags_fields[] = {
    &hf_rcmb_mflags_paused,
    &hf_rcmb_mflags_forceack,
    &hf_rcmb_mflags_ext_data,
    NULL
};

/* PING, PONG and MEET: gossip about other nodes, then extensions that say
 * more about the sender. */
static unsigned
dissect_rcmb_ping(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                  uint32_t gossip_count, uint32_t extension_count, bool has_extensions, unsigned offset)
{
    proto_item *item, *length_item;
    proto_tree *subtree;
    const uint8_t *text;
    uint32_t length, type, port;

    for (size_t i = 0; i < gossip_count; i++) {
        item = proto_tree_add_item(tree, hf_rcmb_gossip, tvb, offset, RCMB_GOSSIP_LEN, ENC_NA);
        subtree = proto_item_add_subtree(item, ett_rcmb_gossip);
        proto_tree_add_item_ret_string(subtree, hf_rcmb_gossip_node, tvb, offset, RCMB_NAME_LEN, ENC_ASCII,
                                       pinfo->pool, &text);
        offset += RCMB_NAME_LEN;
        proto_item_append_text(item, ": %s", text);
        proto_tree_add_item(subtree, hf_rcmb_gossip_ping_sent, tvb, offset, 4, ENC_BIG_ENDIAN);
        offset += 4;
        proto_tree_add_item(subtree, hf_rcmb_gossip_pong_received, tvb, offset, 4, ENC_BIG_ENDIAN);
        offset += 4;
        proto_tree_add_item_ret_string(subtree, hf_rcmb_gossip_ip, tvb, offset, RCMB_IP_LEN, ENC_ASCII,
                                       pinfo->pool, &text);
        offset += RCMB_IP_LEN;
        proto_tree_add_item_ret_uint(subtree, hf_rcmb_gossip_port, tvb, offset, 2, ENC_BIG_ENDIAN, &port);
        offset += 2;
        proto_item_append_text(item, " at %s:%u", text, port);
        proto_tree_add_item(subtree, hf_rcmb_gossip_bus_port, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_bitmask(subtree, tvb, offset, hf_rcmb_flags, ett_rcmb_flags, rcmb_flags_fields, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_item(subtree, hf_rcmb_gossip_secondary_port, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_item(subtree, hf_rcmb_gossip_unused, tvb, offset, 2, ENC_NA);
        offset += 2;
    }

    /* Extensions are decoded only when the header's flag is set. */
    if (!has_extensions)
        return offset;

    for (size_t i = 0; i < extension_count; i++) {
        unsigned start = offset;

        item = proto_tree_add_item(tree, hf_rcmb_ext, tvb, offset, -1, ENC_NA);
        subtree = proto_item_add_subtree(item, ett_rcmb_ext);
        length_item = proto_tree_add_item_ret_uint(subtree, hf_rcmb_ext_length, tvb, offset, 4, ENC_BIG_ENDIAN, &length);
        offset += 4;
        proto_tree_add_item_ret_uint(subtree, hf_rcmb_ext_type, tvb, offset, 2, ENC_BIG_ENDIAN, &type);
        offset += 2;
        proto_tree_add_item(subtree, hf_rcmb_ext_unused, tvb, offset, 2, ENC_NA);
        offset += 2;
        proto_item_append_text(item, ": %s", val_to_str(pinfo->pool, type, rcmb_ext_type_vals, "Unknown (%u)"));
        if (length < RCMB_EXT_HEADER_LEN || length % 8 != 0 || length > tvb_reported_length_remaining(tvb, start)) {
            /* The length counts the eight header bytes and is padded to a
             * multiple of eight. */
            expert_add_info(pinfo, length_item, &ei_rcmb_ext_length_invalid);
            return tvb_reported_length(tvb);
        }
        length -= RCMB_EXT_HEADER_LEN;

        switch (type) {
        case RCMB_EXT_HOSTNAME:
            proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_hostname, tvb, offset, length, ENC_ASCII,
                                           pinfo->pool, &text);
            proto_item_append_text(item, " %s", text);
            break;

        case RCMB_EXT_HUMAN_NODENAME:
            proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_human_nodename, tvb, offset, length, ENC_ASCII,
                                           pinfo->pool, &text);
            proto_item_append_text(item, " %s", text);
            break;

        case RCMB_EXT_FORGOTTEN_NODE:
            proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_forgotten_node, tvb, offset, RCMB_NAME_LEN, ENC_ASCII,
                                           pinfo->pool, &text);
            proto_item_append_text(item, " %s", text);
            proto_tree_add_item(subtree, hf_rcmb_ext_forgotten_ttl, tvb, offset + RCMB_NAME_LEN, 8, ENC_BIG_ENDIAN);
            break;

        case RCMB_EXT_SHARD_ID:
            proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_shard_id, tvb, offset, RCMB_NAME_LEN, ENC_ASCII,
                                           pinfo->pool, &text);
            proto_item_append_text(item, " %s", text);
            break;

        case RCMB_EXT_CLIENT_IPV4:
            /* Valkey sends the client IPv4 address as text under this type,
             * Redis the shard's internal secret, always 40 characters. An
             * address with its padding is at most 16 bytes. */
            if (length == RCMB_SECRET_LEN) {
                proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_internal_secret, tvb, offset, length, ENC_ASCII,
                                               pinfo->pool, &text);
                proto_item_set_text(item, "Extension: Internal secret %s", text);
            } else {
                proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_client_ipv4, tvb, offset, length, ENC_ASCII,
                                               pinfo->pool, &text);
                proto_item_set_text(item, "Extension: Client IPv4 address %s", text);
            }
            break;

        case RCMB_EXT_CLIENT_IPV6:
            proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_client_ipv6, tvb, offset, length, ENC_ASCII,
                                           pinfo->pool, &text);
            proto_item_append_text(item, " %s", text);
            break;

        case RCMB_EXT_CLIENT_PORT:
            proto_tree_add_item(subtree, hf_rcmb_ext_client_port, tvb, offset, 2, ENC_BIG_ENDIAN);
            break;

        case RCMB_EXT_CLIENT_TLS_PORT:
            proto_tree_add_item(subtree, hf_rcmb_ext_client_tls_port, tvb, offset, 2, ENC_BIG_ENDIAN);
            break;

        case RCMB_EXT_AVAILABILITY_ZONE:
            proto_tree_add_item_ret_string(subtree, hf_rcmb_ext_availability_zone, tvb, offset, length, ENC_ASCII,
                                           pinfo->pool, &text);
            proto_item_append_text(item, " %s", text);
            break;

        case RCMB_EXT_REPLICA_PRIORITY:
            proto_tree_add_item(subtree, hf_rcmb_ext_replica_priority, tvb, offset, 4, ENC_BIG_ENDIAN);
            break;

        default:
            if (length > 0)
                proto_tree_add_item(subtree, hf_rcmb_ext_data, tvb, offset, length, ENC_NA);
            break;
        }
        offset += length;
        proto_item_set_end(item, tvb, offset);
    }
    return offset;
}

/* The data after the header, which is the same after a full and after a
 * light header. */
static unsigned
dissect_rcmb_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, proto_item *ti,
                  uint32_t type, unsigned offset)
{
    const uint8_t *text;
    uint32_t channel_length, message_length, length, reason;
    uint64_t epoch;

    switch (type) {
    case RCMB_FAIL:
        proto_tree_add_item_ret_string(tree, hf_rcmb_fail_node, tvb, offset, RCMB_NAME_LEN, ENC_ASCII,
                                       pinfo->pool, &text);
        offset += RCMB_NAME_LEN;
        col_append_fstr(pinfo->cinfo, COL_INFO, ": node %s", text);
        proto_item_append_text(ti, ": node %s", text);
        break;

    case RCMB_PUBLISH:
    case RCMB_PUBLISHSHARD:
        proto_tree_add_item_ret_uint(tree, hf_rcmb_publish_channel_length, tvb, offset, 4, ENC_BIG_ENDIAN, &channel_length);
        offset += 4;
        proto_tree_add_item_ret_uint(tree, hf_rcmb_publish_message_length, tvb, offset, 4, ENC_BIG_ENDIAN, &message_length);
        offset += 4;
        proto_tree_add_item_ret_string(tree, hf_rcmb_publish_channel, tvb, offset, channel_length, ENC_ASCII,
                                       pinfo->pool, &text);
        offset += channel_length;
        col_append_fstr(pinfo->cinfo, COL_INFO, ": channel %s, %u bytes", text, message_length);
        proto_item_append_text(ti, ": channel %s, %u bytes", text, message_length);
        proto_tree_add_item(tree, hf_rcmb_publish_message, tvb, offset, message_length, ENC_NA);
        offset += message_length;
        break;

    case RCMB_UPDATE:
        proto_tree_add_item_ret_uint64(tree, hf_rcmb_update_config_epoch, tvb, offset, 8, ENC_BIG_ENDIAN, &epoch);
        offset += 8;
        proto_tree_add_item_ret_string(tree, hf_rcmb_update_node, tvb, offset, RCMB_NAME_LEN, ENC_ASCII,
                                       pinfo->pool, &text);
        offset += RCMB_NAME_LEN;
        col_append_fstr(pinfo->cinfo, COL_INFO, ": node %s, config epoch %" PRIu64, text, epoch);
        proto_item_append_text(ti, ": node %s, config epoch %" PRIu64, text, epoch);
        proto_tree_add_item(tree, hf_rcmb_slots, tvb, offset, RCMB_SLOTS_LEN, ENC_NA);
        offset += RCMB_SLOTS_LEN;
        break;

    case RCMB_MODULE:
        proto_tree_add_item(tree, hf_rcmb_module_id, tvb, offset, 8, ENC_BIG_ENDIAN);
        offset += 8;
        proto_tree_add_item_ret_uint(tree, hf_rcmb_module_length, tvb, offset, 4, ENC_BIG_ENDIAN, &length);
        offset += 4;
        proto_tree_add_item(tree, hf_rcmb_module_type, tvb, offset, 1, ENC_BIG_ENDIAN);
        offset += 1;
        proto_tree_add_item(tree, hf_rcmb_module_data, tvb, offset, length, ENC_NA);
        offset += length;
        break;

    case RCMB_FAILOVER_AUTH_NACK:
        proto_tree_add_item_ret_uint64(tree, hf_rcmb_nack_epoch, tvb, offset, 8, ENC_BIG_ENDIAN, &epoch);
        offset += 8;
        proto_tree_add_item_ret_uint(tree, hf_rcmb_nack_reason, tvb, offset, 1, ENC_BIG_ENDIAN, &reason);
        offset += 1;
        col_append_fstr(pinfo->cinfo, COL_INFO, ": %s", val_to_str(pinfo->pool, reason, rcmb_nack_reason_vals, "reason %u"));
        proto_item_append_text(ti, ": %s", val_to_str(pinfo->pool, reason, rcmb_nack_reason_vals, "reason %u"));
        proto_tree_add_item(tree, hf_rcmb_nack_reserved, tvb, offset, 7, ENC_NA);
        offset += 7;
        break;

    case RCMB_FAILOVER_AUTH_REQUEST:
    case RCMB_FAILOVER_AUTH_ACK:
    case RCMB_MFSTART:
        /* The header says it all. */
        break;

    default:
        break;
    }
    return offset;
}

static int
dissect_rcmb_pdu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    proto_item *ti, *length_item, *item;
    proto_tree *rcmb_tree;
    const uint8_t *sender;
    uint32_t total_length, type, gossip_count, extension_count, port;
    uint64_t epoch, mflags;
    unsigned offset = 0, slots = 0;
    bool is_light;
    const char *type_name;

    ti = proto_tree_add_item(tree, proto_rcmb, tvb, 0, -1, ENC_NA);
    rcmb_tree = proto_item_add_subtree(ti, ett_rcmb);

    proto_tree_add_item(rcmb_tree, hf_rcmb_signature, tvb, offset, 4, ENC_ASCII);
    offset += 4;
    length_item = proto_tree_add_item_ret_uint(rcmb_tree, hf_rcmb_total_length, tvb, offset, 4, ENC_BIG_ENDIAN, &total_length);
    offset += 4;
    proto_tree_add_item(rcmb_tree, hf_rcmb_version, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;

    type = tvb_get_ntohs(tvb, offset + 2);
    is_light = (type & RCMB_TYPE_LIGHT) != 0;
    type &= RCMB_TYPE_MASK;
    type_name = val_to_str(pinfo->pool, type, rcmb_type_vals, "Unknown type %u");

    if (total_length < (uint32_t)(is_light ? RCMB_LIGHT_HEADER_LEN : RCMB_HEADER_LEN) || total_length > RCMB_MAX_MESSAGE_LEN) {
        expert_add_info(pinfo, length_item, &ei_rcmb_total_length_invalid);
        col_append_sep_str(pinfo->cinfo, COL_INFO, " | ", "Invalid total length");
        col_set_fence(pinfo->cinfo, COL_INFO);
        return tvb_captured_length(tvb);
    }

    if (is_light) {
        /* Signature, length, version, two unused bytes, type, two unused
         * bytes: the sender is known from the connection. */
        proto_tree_add_item(rcmb_tree, hf_rcmb_unused, tvb, offset, 2, ENC_NA);
        offset += 2;
        proto_tree_add_item(rcmb_tree, hf_rcmb_type, tvb, offset, 2, ENC_BIG_ENDIAN);
        proto_tree_add_item(rcmb_tree, hf_rcmb_type_light, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_item(rcmb_tree, hf_rcmb_unused, tvb, offset, 2, ENC_NA);
        offset += 2;
        col_append_sep_fstr(pinfo->cinfo, COL_INFO, " | ", "%s (light header)", type_name);
        proto_item_append_text(ti, ", %s (light header)", type_name);
        offset = dissect_rcmb_data(tvb, pinfo, rcmb_tree, ti, type, offset);
    } else {
        proto_tree_add_item_ret_uint(rcmb_tree, hf_rcmb_port, tvb, offset, 2, ENC_BIG_ENDIAN, &port);
        offset += 2;
        proto_tree_add_item(rcmb_tree, hf_rcmb_type, tvb, offset, 2, ENC_BIG_ENDIAN);
        proto_tree_add_item(rcmb_tree, hf_rcmb_type_light, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_item_ret_uint(rcmb_tree, hf_rcmb_gossip_count, tvb, offset, 2, ENC_BIG_ENDIAN, &gossip_count);
        offset += 2;
        proto_tree_add_item_ret_uint64(rcmb_tree, hf_rcmb_current_epoch, tvb, offset, 8, ENC_BIG_ENDIAN, &epoch);
        offset += 8;
        proto_tree_add_item(rcmb_tree, hf_rcmb_config_epoch, tvb, offset, 8, ENC_BIG_ENDIAN);
        offset += 8;
        proto_tree_add_item(rcmb_tree, hf_rcmb_replication_offset, tvb, offset, 8, ENC_BIG_ENDIAN);
        offset += 8;
        proto_tree_add_item_ret_string(rcmb_tree, hf_rcmb_sender, tvb, offset, RCMB_NAME_LEN, ENC_ASCII, pinfo->pool, &sender);
        offset += RCMB_NAME_LEN;
        col_append_sep_fstr(pinfo->cinfo, COL_INFO, " | ", "%s from %.8s, epoch %" PRIu64, type_name, sender, epoch);
        proto_item_append_text(ti, ", %s from %.8s, epoch %" PRIu64, type_name, sender, epoch);

        /* One bit for each of the 16384 hash slots the sender serves, or
         * that its primary serves if it is a replica. */
        proto_tree_add_item(rcmb_tree, hf_rcmb_slots, tvb, offset, RCMB_SLOTS_LEN, ENC_NA);
        for (size_t i = 0; i < RCMB_SLOTS_LEN; i += 8)
            slots += ws_count_ones(tvb_get_ntoh64(tvb, offset + (unsigned)i));
        item = proto_tree_add_uint(rcmb_tree, hf_rcmb_slot_count, tvb, offset, RCMB_SLOTS_LEN, slots);
        proto_item_set_generated(item);
        offset += RCMB_SLOTS_LEN;
        proto_tree_add_item(rcmb_tree, hf_rcmb_replica_of, tvb, offset, RCMB_NAME_LEN, ENC_ASCII);
        offset += RCMB_NAME_LEN;
        proto_tree_add_item(rcmb_tree, hf_rcmb_ip, tvb, offset, RCMB_IP_LEN, ENC_ASCII);
        offset += RCMB_IP_LEN;
        proto_tree_add_item_ret_uint(rcmb_tree, hf_rcmb_extension_count, tvb, offset, 2, ENC_BIG_ENDIAN, &extension_count);
        offset += 2;
        proto_tree_add_item(rcmb_tree, hf_rcmb_reserved, tvb, offset, 30, ENC_NA);
        offset += 30;
        proto_tree_add_item(rcmb_tree, hf_rcmb_secondary_port, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_item(rcmb_tree, hf_rcmb_bus_port, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_bitmask(rcmb_tree, tvb, offset, hf_rcmb_flags, ett_rcmb_flags, rcmb_flags_fields, ENC_BIG_ENDIAN);
        offset += 2;
        proto_tree_add_item(rcmb_tree, hf_rcmb_state, tvb, offset, 1, ENC_BIG_ENDIAN);
        offset += 1;
        proto_tree_add_bitmask_ret_uint64(rcmb_tree, tvb, offset, hf_rcmb_mflags, ett_rcmb_mflags,
                                          rcmb_mflags_fields, ENC_BIG_ENDIAN, &mflags);
        offset += 3;

        switch (type) {
        case RCMB_PING:
        case RCMB_PONG:
        case RCMB_MEET:
            col_append_fstr(pinfo->cinfo, COL_INFO, ", %u slots, %u gossip", slots, gossip_count);
            proto_item_append_text(ti, ", %u slots, %u gossip", slots, gossip_count);
            /* The flag is in the first of the three bytes. */
            offset = dissect_rcmb_ping(tvb, pinfo, rcmb_tree, gossip_count, extension_count,
                                       (mflags & 0x040000) != 0, offset);
            break;

        default:
            offset = dissect_rcmb_data(tvb, pinfo, rcmb_tree, ti, type, offset);
            break;
        }
    }

    /* Data of a type that is not decoded above, or bytes left over. */
    if (tvb_reported_length_remaining(tvb, offset) > 0)
        proto_tree_add_item(rcmb_tree, hf_rcmb_data, tvb, offset, -1, ENC_NA);

    /* One TCP segment can hold several messages: keep what this one wrote in
     * the Info column so that the next one adds to it. */
    col_set_fence(pinfo->cinfo, COL_INFO);

    return tvb_captured_length(tvb);
}

static unsigned
get_rcmb_pdu_len(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
    uint32_t total_length = tvb_get_ntohl(tvb, offset + 4);

    /* Do not ask TCP to collect data for a length no server would send:
     * hand over what is here and let the message dissector flag it. */
    if (total_length < RCMB_LIGHT_HEADER_LEN || total_length > RCMB_MAX_MESSAGE_LEN)
        return tvb_reported_length_remaining(tvb, offset);
    return total_length;
}

static int
dissect_rcmb(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    /* A cluster set up for TLS uses the same port: leave anything that does
     * not start with the signature to TLS. */
    if (tvb_captured_length(tvb) < 4 || tvb_strneql(tvb, 0, RCMB_SIGNATURE, 4) != 0)
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "RCMB");
    col_clear(pinfo->cinfo, COL_INFO);

    tcp_dissect_pdus(tvb, pinfo, tree, true, RCMB_FRAME_HEADER_LEN, get_rcmb_pdu_len, dissect_rcmb_pdu, data);
    return tvb_captured_length(tvb);
}

/* The bus port is the client port plus 10000 by default, and the client port
 * is whatever the administrator chose, so a connection is also recognized by
 * the signature at the start of a segment. The conversation keeps the
 * dissector, so that the segments of a long message that follow, which do
 * not start with the signature, are put together with it. */
static bool
dissect_rcmb_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    conversation_t *conversation;

    if (tvb_captured_length(tvb) < RCMB_LIGHT_HEADER_LEN || tvb_strneql(tvb, 0, RCMB_SIGNATURE, 4) != 0)
        return false;

    conversation = find_or_create_conversation(pinfo);
    conversation_set_dissector(conversation, rcmb_handle);
    dissect_rcmb(tvb, pinfo, tree, data);
    return true;
}

/* The same in decrypted TLS data; TLS keeps the dissector for the session. */
static bool
dissect_rcmb_heur_tls(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    struct tlsinfo *tlsinfo = (struct tlsinfo *)data;

    if (tvb_captured_length(tvb) < RCMB_LIGHT_HEADER_LEN || tvb_strneql(tvb, 0, RCMB_SIGNATURE, 4) != 0)
        return false;

    *(tlsinfo->app_handle) = rcmb_handle;
    dissect_rcmb(tvb, pinfo, tree, data);
    return true;
}

void
proto_register_rcmb(void)
{
    static hf_register_info hf[] = {
        { &hf_rcmb_signature,
          { "Signature", "redis_cluster.signature", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_total_length,
          { "Total length", "redis_cluster.total_length", FT_UINT32, BASE_DEC, NULL, 0x0,
            "Length of the whole message, the signature included", HFILL } },
        { &hf_rcmb_version,
          { "Protocol version", "redis_cluster.version", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_port,
          { "Client port", "redis_cluster.port", FT_UINT16, BASE_DEC, NULL, 0x0,
            "The sender's port for clients", HFILL } },
        { &hf_rcmb_type,
          { "Type", "redis_cluster.type", FT_UINT16, BASE_DEC, VALS(rcmb_type_vals), RCMB_TYPE_MASK,
            NULL, HFILL } },
        { &hf_rcmb_type_light,
          { "Light header", "redis_cluster.type.light", FT_BOOLEAN, 16, NULL, RCMB_TYPE_LIGHT,
            "The message has the 16-byte header and no description of the sender", HFILL } },
        { &hf_rcmb_unused,
          { "Unused", "redis_cluster.unused", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_gossip_count,
          { "Gossip entries", "redis_cluster.gossip_count", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_current_epoch,
          { "Current epoch", "redis_cluster.current_epoch", FT_UINT64, BASE_DEC, NULL, 0x0,
            "The cluster's epoch as the sender knows it", HFILL } },
        { &hf_rcmb_config_epoch,
          { "Config epoch", "redis_cluster.config_epoch", FT_UINT64, BASE_DEC, NULL, 0x0,
            "The sender's configuration epoch, or its primary's if it is a replica", HFILL } },
        { &hf_rcmb_replication_offset,
          { "Replication offset", "redis_cluster.replication_offset", FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_sender,
          { "Sender", "redis_cluster.sender", FT_STRING, BASE_NONE, NULL, 0x0,
            "The sender's node name", HFILL } },
        { &hf_rcmb_slots,
          { "Hash slots", "redis_cluster.slots", FT_BYTES, BASE_NONE, NULL, 0x0,
            "One bit for each of the 16384 hash slots", HFILL } },
        { &hf_rcmb_slot_count,
          { "Hash slots served", "redis_cluster.slot_count", FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_replica_of,
          { "Replica of", "redis_cluster.replica_of", FT_STRING, BASE_NONE, NULL, 0x0,
            "The node name of the sender's primary; all zero bytes for a primary", HFILL } },
        { &hf_rcmb_ip,
          { "Announced address", "redis_cluster.ip", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            "The address the sender wants to be reached at; empty if it leaves that to the receiver", HFILL } },
        { &hf_rcmb_extension_count,
          { "Extensions", "redis_cluster.extension_count", FT_UINT16, BASE_DEC, NULL, 0x0,
            "Number of extensions after the gossip entries", HFILL } },
        { &hf_rcmb_reserved,
          { "Reserved", "redis_cluster.reserved", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_secondary_port,
          { "Secondary port", "redis_cluster.secondary_port", FT_UINT16, BASE_DEC, NULL, 0x0,
            "The TLS port if the client port is plain, or the other way round", HFILL } },
        { &hf_rcmb_bus_port,
          { "Cluster bus port", "redis_cluster.bus_port", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_flags,
          { "Node flags", "redis_cluster.flags", FT_UINT16, BASE_HEX, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_flags_primary,
          { "Primary", "redis_cluster.flags.primary", FT_BOOLEAN, 16, NULL, 0x0001,
            NULL, HFILL } },
        { &hf_rcmb_flags_replica,
          { "Replica", "redis_cluster.flags.replica", FT_BOOLEAN, 16, NULL, 0x0002,
            NULL, HFILL } },
        { &hf_rcmb_flags_pfail,
          { "Possibly failing", "redis_cluster.flags.pfail", FT_BOOLEAN, 16, NULL, 0x0004,
            "The node does not answer the sender", HFILL } },
        { &hf_rcmb_flags_fail,
          { "Failing", "redis_cluster.flags.fail", FT_BOOLEAN, 16, NULL, 0x0008,
            "The cluster agreed that the node is down", HFILL } },
        { &hf_rcmb_flags_myself,
          { "Myself", "redis_cluster.flags.myself", FT_BOOLEAN, 16, NULL, 0x0010,
            NULL, HFILL } },
        { &hf_rcmb_flags_handshake,
          { "In handshake", "redis_cluster.flags.handshake", FT_BOOLEAN, 16, NULL, 0x0020,
            NULL, HFILL } },
        { &hf_rcmb_flags_noaddr,
          { "No address", "redis_cluster.flags.noaddr", FT_BOOLEAN, 16, NULL, 0x0040,
            NULL, HFILL } },
        { &hf_rcmb_flags_meet,
          { "Send MEET", "redis_cluster.flags.meet", FT_BOOLEAN, 16, NULL, 0x0080,
            NULL, HFILL } },
        { &hf_rcmb_flags_migrate_to,
          { "Replica migration target", "redis_cluster.flags.migrate_to", FT_BOOLEAN, 16, NULL, 0x0100,
            NULL, HFILL } },
        { &hf_rcmb_flags_nofailover,
          { "No failover", "redis_cluster.flags.nofailover", FT_BOOLEAN, 16, NULL, 0x0200,
            NULL, HFILL } },
        { &hf_rcmb_flags_extensions,
          { "Extensions supported", "redis_cluster.flags.extensions", FT_BOOLEAN, 16, NULL, 0x0400,
            NULL, HFILL } },
        { &hf_rcmb_flags_light_publish,
          { "Light header for publish supported", "redis_cluster.flags.light_publish", FT_BOOLEAN, 16, NULL, 0x0800,
            NULL, HFILL } },
        { &hf_rcmb_flags_light_module,
          { "Light header for module messages supported", "redis_cluster.flags.light_module", FT_BOOLEAN, 16, NULL, 0x1000,
            NULL, HFILL } },
        { &hf_rcmb_flags_primary_fail,
          { "My primary is failing", "redis_cluster.flags.primary_fail", FT_BOOLEAN, 16, NULL, 0x2000,
            NULL, HFILL } },
        { &hf_rcmb_flags_nack,
          { "FAILOVER_AUTH_NACK supported", "redis_cluster.flags.nack", FT_BOOLEAN, 16, NULL, 0x4000,
            NULL, HFILL } },
        { &hf_rcmb_state,
          { "Cluster state", "redis_cluster.state", FT_UINT8, BASE_DEC, VALS(rcmb_state_vals), 0x0,
            "The state of the cluster as the sender sees it", HFILL } },
        { &hf_rcmb_mflags,
          { "Message flags", "redis_cluster.mflags", FT_UINT24, BASE_HEX, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_mflags_paused,
          { "Primary paused for manual failover", "redis_cluster.mflags.paused", FT_BOOLEAN, 24, NULL, 0x010000,
            NULL, HFILL } },
        { &hf_rcmb_mflags_forceack,
          { "Vote even if the primary is up", "redis_cluster.mflags.forceack", FT_BOOLEAN, 24, NULL, 0x020000,
            NULL, HFILL } },
        { &hf_rcmb_mflags_ext_data,
          { "Has extensions", "redis_cluster.mflags.ext_data", FT_BOOLEAN, 24, NULL, 0x040000,
            NULL, HFILL } },
        { &hf_rcmb_gossip,
          { "Gossip", "redis_cluster.gossip", FT_NONE, BASE_NONE, NULL, 0x0,
            "What the sender knows about another node", HFILL } },
        { &hf_rcmb_gossip_node,
          { "Node", "redis_cluster.gossip.node", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_gossip_ping_sent,
          { "Ping sent", "redis_cluster.gossip.ping_sent", FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_seconds), 0x0,
            "When the sender last pinged the node; zero if no ping is waiting for an answer", HFILL } },
        { &hf_rcmb_gossip_pong_received,
          { "Pong received", "redis_cluster.gossip.pong_received", FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_seconds), 0x0,
            "When the sender last heard from the node", HFILL } },
        { &hf_rcmb_gossip_ip,
          { "Address", "redis_cluster.gossip.ip", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_gossip_port,
          { "Client port", "redis_cluster.gossip.port", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_gossip_bus_port,
          { "Cluster bus port", "redis_cluster.gossip.bus_port", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_gossip_secondary_port,
          { "Secondary port", "redis_cluster.gossip.secondary_port", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_gossip_unused,
          { "Unused", "redis_cluster.gossip.unused", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext,
          { "Extension", "redis_cluster.ext", FT_NONE, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_length,
          { "Length", "redis_cluster.ext.length", FT_UINT32, BASE_DEC, NULL, 0x0,
            "Length of the extension with its eight-byte header, a multiple of eight", HFILL } },
        { &hf_rcmb_ext_type,
          { "Type", "redis_cluster.ext.type", FT_UINT16, BASE_DEC, VALS(rcmb_ext_type_vals), 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_unused,
          { "Unused", "redis_cluster.ext.unused", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_hostname,
          { "Hostname", "redis_cluster.ext.hostname", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_human_nodename,
          { "Human node name", "redis_cluster.ext.human_nodename", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_forgotten_node,
          { "Forgotten node", "redis_cluster.ext.forgotten_node", FT_STRING, BASE_NONE, NULL, 0x0,
            "A node the sender was told to forget", HFILL } },
        { &hf_rcmb_ext_forgotten_ttl,
          { "Forget for", "redis_cluster.ext.forgotten_ttl", FT_UINT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_seconds), 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_shard_id,
          { "Shard ID", "redis_cluster.ext.shard_id", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_client_ipv4,
          { "Client IPv4 address", "redis_cluster.ext.client_ipv4", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_internal_secret,
          { "Internal secret", "redis_cluster.ext.internal_secret", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_client_ipv6,
          { "Client IPv6 address", "redis_cluster.ext.client_ipv6", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_client_port,
          { "Client port", "redis_cluster.ext.client_port", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_client_tls_port,
          { "Client TLS port", "redis_cluster.ext.client_tls_port", FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_availability_zone,
          { "Availability zone", "redis_cluster.ext.availability_zone", FT_STRINGZ, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_replica_priority,
          { "Replica priority", "redis_cluster.ext.replica_priority", FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_ext_data,
          { "Extension data", "redis_cluster.ext.data", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_fail_node,
          { "Failing node", "redis_cluster.fail.node", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_publish_channel_length,
          { "Channel length", "redis_cluster.publish.channel_length", FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_publish_message_length,
          { "Message length", "redis_cluster.publish.message_length", FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_publish_channel,
          { "Channel", "redis_cluster.publish.channel", FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_publish_message,
          { "Message", "redis_cluster.publish.message", FT_BYTES, BASE_NONE | BASE_SHOW_ASCII_PRINTABLE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_update_config_epoch,
          { "Config epoch", "redis_cluster.update.config_epoch", FT_UINT64, BASE_DEC, NULL, 0x0,
            "The configuration epoch of the node the update is about", HFILL } },
        { &hf_rcmb_update_node,
          { "Node", "redis_cluster.update.node", FT_STRING, BASE_NONE, NULL, 0x0,
            "The node that serves the slots that follow", HFILL } },
        { &hf_rcmb_module_id,
          { "Module ID", "redis_cluster.module.id", FT_UINT64, BASE_HEX, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_module_length,
          { "Data length", "redis_cluster.module.length", FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_module_type,
          { "Module message type", "redis_cluster.module.type", FT_UINT8, BASE_DEC, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_module_data,
          { "Module data", "redis_cluster.module.data", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_nack_epoch,
          { "Refused epoch", "redis_cluster.nack.epoch", FT_UINT64, BASE_DEC, NULL, 0x0,
            "The current epoch of the request that is refused", HFILL } },
        { &hf_rcmb_nack_reason,
          { "Reason", "redis_cluster.nack.reason", FT_UINT8, BASE_DEC, VALS(rcmb_nack_reason_vals), 0x0,
            NULL, HFILL } },
        { &hf_rcmb_nack_reserved,
          { "Reserved", "redis_cluster.nack.reserved", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
        { &hf_rcmb_data,
          { "Data (not decoded)", "redis_cluster.data", FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL } },
    };

    static int *ett[] = {
        &ett_rcmb,
        &ett_rcmb_flags,
        &ett_rcmb_mflags,
        &ett_rcmb_gossip,
        &ett_rcmb_ext,
    };

    static ei_register_info ei[] = {
        { &ei_rcmb_total_length_invalid,
          { "redis_cluster.total_length.invalid", PI_MALFORMED, PI_ERROR,
            "Total length is below the size of the header or far above what a node sends", EXPFILL } },
        { &ei_rcmb_ext_length_invalid,
          { "redis_cluster.ext.length.invalid", PI_MALFORMED, PI_ERROR,
            "Extension length is below 8, not a multiple of 8, or more than is left of the message", EXPFILL } },
    };

    expert_module_t *expert_rcmb;

    proto_rcmb = proto_register_protocol("Redis Cluster Bus", "RCMB", "redis_cluster");
    proto_register_field_array(proto_rcmb, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_rcmb = expert_register_protocol(proto_rcmb);
    expert_register_field_array(expert_rcmb, ei, array_length(ei));

    rcmb_handle = register_dissector("redis_cluster", dissect_rcmb, proto_rcmb);
}

void
proto_reg_handoff_rcmb(void)
{
    dissector_add_uint_with_preference("tcp.port", RCMB_DEFAULT_PORT, rcmb_handle);
    heur_dissector_add("tcp", dissect_rcmb_heur, "Redis Cluster Bus over TCP", "redis_cluster_tcp", proto_rcmb,
                       HEURISTIC_ENABLE);
    heur_dissector_add("tls", dissect_rcmb_heur_tls, "Redis Cluster Bus over TLS", "redis_cluster_tls", proto_rcmb,
                       HEURISTIC_ENABLE);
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
