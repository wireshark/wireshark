/* packet-btmesh-proxy.c
 * Routines for Bluetooth mesh Proxy PDU dissection
 *
 * Copyright 2019, Piotr Winiarczyk <wino45@gmail.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref: Mesh Profile v1.0
 * https://www.bluetooth.com/specifications/mesh-specifications
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/reassemble.h>
#include <epan/expert.h>
#include <wsutil/array.h>
#include "dissectors.h"
#include "packet-btmesh.h"

#define PROXY_COMPLETE_MESSAGE      0x00
#define PROXY_FIRST_SEGMENT         0x01
#define PROXY_CONTINUATION_SEGMENT  0x02
#define PROXY_LAST_SEGMENT          0x03

#define PROXY_PDU_NETWORK           0x00
#define PROXY_PDU_MESH_BEACON       0x01
#define PROXY_PDU_CONFIGURATION     0x02
#define PROXY_PDU_PROVISIONING      0x03

#define PROXY_SET_FILTER_TYPE               0x00
#define PROXY_ADD_ADDRESSES_TO_FILTER       0x01
#define PROXY_REMOVE_ADDRESSES_FROM_FILTER  0x02
#define PROXY_FILTER_STATUS                 0x03

#define UNICAST_ADDRESS_MASK        0x8000

void proto_register_btmesh_proxy(void);
void proto_reg_handoff_btmesh_proxy(void);

static int proto_btmesh_proxy;

static int hf_btmesh_proxy_type;
static int hf_btmesh_proxy_sar;
static int hf_btmesh_proxy_data;
static int hf_btmesh_proxy_data_fragment;
static int hf_btmesh_proxy_fragments;
static int hf_btmesh_proxy_fragment;
static int hf_btmesh_proxy_fragment_overlap;
static int hf_btmesh_proxy_fragment_overlap_conflict;
static int hf_btmesh_proxy_fragment_multiple_tails;
static int hf_btmesh_proxy_fragment_too_long_fragment;
static int hf_btmesh_proxy_fragment_error;
static int hf_btmesh_proxy_fragment_count;
static int hf_btmesh_proxy_reassembled_length;
static int hf_btmesh_proxy_ivi;
static int hf_btmesh_proxy_nid;
static int hf_btmesh_proxy_ctl;
static int hf_btmesh_proxy_ttl;
static int hf_btmesh_proxy_seq;
static int hf_btmesh_proxy_src;
static int hf_btmesh_proxy_dst;
static int hf_btmesh_proxy_transport_pdu;
static int hf_btmesh_proxy_netmic;
static int hf_btmesh_proxy_control_opcode;
static int hf_btmesh_proxy_control_parameters;
static int hf_btmesh_proxy_control_filter_type;
static int hf_btmesh_proxy_control_list_size;
static int hf_btmesh_proxy_control_list_item;

static int ett_btmesh_proxy;
static int ett_btmesh_proxy_network_pdu;
static int ett_btmesh_proxy_transport_pdu;
static int ett_btmesh_proxy_fragments;
static int ett_btmesh_proxy_fragment;

static expert_field ei_btmesh_proxy_unknown_opcode;
static expert_field ei_btmesh_proxy_unknown_payload;
static expert_field ei_btmesh_proxy_wrong_ctl;
static expert_field ei_btmesh_proxy_wrong_ttl;
static expert_field ei_btmesh_proxy_wrong_dst;
static expert_field ei_btmesh_proxy_unknown_filter_type;
static expert_field ei_btmesh_proxy_wrong_address_type;

static dissector_handle_t btmesh_handle;
static dissector_handle_t btmesh_provisioning_handle;
static dissector_handle_t btmesh_beacon_handle;

static wmem_tree_t *connection_info_tree;
static wmem_allocator_t *pool;

static const value_string btmesh_proxy_type[] = {
    { 0, "Network PDU" },
    { 1, "Mesh Beacon" },
    { 2, "Proxy Configuration" },
    { 3, "Provisioning PDU" },
    { 0, NULL }
};

static const value_string btmesh_proxy_sar[] = {
    { 0, "Data field contains a complete message" },
    { 1, "Data field contains the first segment of a message" },
    { 2, "Data field contains a continuation segment of a message" },
    { 3, "Data field contains the last segment of a message" },
    { 0, NULL }
};

static const value_string btmesh_proxy_ctl_vals[] = {
    { 0, "Unknown Message" },
    { 1, "Proxy Message" },
    { 0, NULL }
};

static const value_string btmesh_proxy_control_opcode[] = {
    { 0, "Set Filter Type" },
    { 1, "Add Addresses To Filter" },
    { 2, "Remove Addresses From Filter" },
    { 3, "Filter Status" },
    { 0, NULL }
};

static const value_string btmesh_proxy_control_filter_type[] = {
    { 0, "White list filter" },
    { 1, "Black list filter" },
    { 0, NULL }
};

static const fragment_items btmesh_proxy_frag_items = {
    &ett_btmesh_proxy_fragments,
    &ett_btmesh_proxy_fragment,

    &hf_btmesh_proxy_fragments,
    &hf_btmesh_proxy_fragment,
    &hf_btmesh_proxy_fragment_overlap,
    &hf_btmesh_proxy_fragment_overlap_conflict,
    &hf_btmesh_proxy_fragment_multiple_tails,
    &hf_btmesh_proxy_fragment_too_long_fragment,
    &hf_btmesh_proxy_fragment_error,
    &hf_btmesh_proxy_fragment_count,
    NULL,
    &hf_btmesh_proxy_reassembled_length,
    /* Reassembled data field */
    NULL,
    "fragments"
};

static reassembly_table proxy_reassembly_table;

/* SAR state of one proxy connection and direction */
typedef struct {
    uint32_t reassembly_id;
    uint32_t fragment_counter;
} proxy_sar_state_t;

static wmem_tree_t *sar_state_tree;
static uint32_t last_reassembly_id;

static proxy_sar_state_t *
proxy_get_sar_state(const btle_mesh_proxy_ctx_t *proxy_ctx)
{
    wmem_tree_key_t key[5];
    uint32_t interface_id = proxy_ctx->interface_id;
    uint32_t adapter_id = proxy_ctx->adapter_id;
    uint32_t chandle = proxy_ctx->chandle;
    uint32_t side = (uint32_t)proxy_ctx->proxy_side;
    proxy_sar_state_t *state;

    key[0].length = 1;
    key[0].key = &interface_id;
    key[1].length = 1;
    key[1].key = &adapter_id;
    key[2].length = 1;
    key[2].key = &chandle;
    key[3].length = 1;
    key[3].key = &side;
    key[4].length = 0;
    key[4].key = NULL;

    state = (proxy_sar_state_t *)wmem_tree_lookup32_array(sar_state_tree, key);
    if (!state) {
        state = wmem_new0(wmem_file_scope(), proxy_sar_state_t);
        state->reassembly_id = ++last_reassembly_id;
        wmem_tree_insert32_array(sar_state_tree, key, state);
    }
    return state;
}

static int
dissect_btmesh_proxy_configuration_msg(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    int32_t enc_data_len = 0;
    uint8_t *decrypted_data = NULL;
    tvbuff_t *de_obf_tvb;
    tvbuff_t *de_cry_tvb;
    proto_tree *sub_tree, *cntrl_sub_tree;
    uint32_t net_mic_size, seq, src, dst, opcode, ttl, bd_address;
    uint32_t filter_type, list_size;
    uint32_t offset = 0;
    uint32_t decry_off = 0;
    network_decryption_ctx_t *dec_ctx;

    proto_tree_add_item(tree, hf_btmesh_proxy_data, tvb, 0, tvb_reported_length(tvb), ENC_NA);

    dec_ctx = wmem_new(pinfo->pool, network_decryption_ctx_t);
    dec_ctx->net_nonce_type = BTMESH_NONCE_TYPE_PROXY;

    de_obf_tvb = btmesh_network_find_key_and_decrypt(tvb, pinfo, &decrypted_data, &enc_data_len, dec_ctx);
    if (de_obf_tvb) {
        sub_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_btmesh_proxy_network_pdu, NULL, "Proxy Network PDU");

        proto_tree_add_item(sub_tree, hf_btmesh_proxy_ivi, tvb, offset, 1, ENC_BIG_ENDIAN);
        proto_tree_add_item(sub_tree, hf_btmesh_proxy_nid, tvb, offset, 1, ENC_BIG_ENDIAN);
        offset++;

        add_new_data_source(pinfo, de_obf_tvb, "Deobfuscated data");

        /* CTL 1 bit Network Control*/
        proto_tree_add_item_ret_uint(sub_tree, hf_btmesh_proxy_ctl, de_obf_tvb, 0, 1, ENC_BIG_ENDIAN, &net_mic_size);
        if (net_mic_size != 1) {
            proto_tree_add_expert(sub_tree, pinfo, &ei_btmesh_proxy_wrong_ctl, de_obf_tvb, 0, 1);
        }
        net_mic_size = (net_mic_size + 1) * 4;
        /* The TTL field is a 7-bit field */
        proto_tree_add_item_ret_uint(sub_tree, hf_btmesh_proxy_ttl, de_obf_tvb, 0, 1, ENC_BIG_ENDIAN, &ttl);
        if (ttl != 0) {
            proto_tree_add_expert(sub_tree, pinfo, &ei_btmesh_proxy_wrong_ttl, de_obf_tvb, 0, 1);
        }
        /* SEQ field is a 24-bit integer */
        proto_tree_add_item_ret_uint(sub_tree, hf_btmesh_proxy_seq, de_obf_tvb, 1, 3, ENC_BIG_ENDIAN, &seq);

        /* SRC field is a 16-bit value */
        proto_tree_add_item_ret_uint(sub_tree, hf_btmesh_proxy_src, de_obf_tvb, 4, 2, ENC_BIG_ENDIAN, &src);
        if (src & UNICAST_ADDRESS_MASK ) {
            proto_tree_add_expert(sub_tree, pinfo, &ei_btmesh_proxy_wrong_address_type, de_obf_tvb, 4, 2);
        }
        offset += 6;

        de_cry_tvb = tvb_new_child_real_data(tvb, decrypted_data, enc_data_len, enc_data_len);
        add_new_data_source(pinfo, de_cry_tvb, "Decrypted data");

        proto_tree_add_item_ret_uint(sub_tree, hf_btmesh_proxy_dst, de_cry_tvb, decry_off, 2, ENC_BIG_ENDIAN, &dst);
        if (dst != 0) {
            proto_tree_add_expert(sub_tree, pinfo, &ei_btmesh_proxy_wrong_dst, de_cry_tvb, decry_off, 2);
        }
        decry_off += 2;

        /* TransportPDU */
        proto_tree_add_item(sub_tree, hf_btmesh_proxy_transport_pdu, de_cry_tvb, decry_off, enc_data_len - 2, ENC_NA);
        offset += enc_data_len;

        proto_tree_add_item(sub_tree, hf_btmesh_proxy_netmic, tvb, offset, net_mic_size, ENC_BIG_ENDIAN);
        offset += net_mic_size;

        cntrl_sub_tree = proto_tree_add_subtree(tree, de_cry_tvb, decry_off, -1, ett_btmesh_proxy_transport_pdu, NULL, "Proxy Transport PDU");
        /* Opcode */
        proto_tree_add_item_ret_uint(cntrl_sub_tree, hf_btmesh_proxy_control_opcode, de_cry_tvb, decry_off, 1, ENC_BIG_ENDIAN, &opcode);
        decry_off += 1;

        /* Parameters */
        switch (opcode) {
          case PROXY_SET_FILTER_TYPE:
              proto_tree_add_item_ret_uint(cntrl_sub_tree, hf_btmesh_proxy_control_filter_type, de_cry_tvb, decry_off, 1, ENC_BIG_ENDIAN, &filter_type);
              if (filter_type > 1) {
                  proto_tree_add_expert(cntrl_sub_tree, pinfo, &ei_btmesh_proxy_unknown_filter_type, de_cry_tvb, decry_off, 1);
              }
              decry_off += 1;

          break;
          case PROXY_ADD_ADDRESSES_TO_FILTER:
              while (tvb_reported_length_remaining(de_cry_tvb, decry_off) >= 2) {
                proto_tree_add_item_ret_uint(cntrl_sub_tree, hf_btmesh_proxy_control_list_item, de_cry_tvb, decry_off, 2, ENC_BIG_ENDIAN, &bd_address);
                  if (bd_address == 0 ) {
                      proto_tree_add_expert(cntrl_sub_tree, pinfo, &ei_btmesh_proxy_wrong_address_type, de_cry_tvb, decry_off, 2);
                  }
                  decry_off += 2;
              }

          break;
          case PROXY_REMOVE_ADDRESSES_FROM_FILTER:
              while (tvb_reported_length_remaining(de_cry_tvb, decry_off) >= 2) {
                proto_tree_add_item_ret_uint(cntrl_sub_tree, hf_btmesh_proxy_control_list_item, de_cry_tvb, decry_off, 2, ENC_BIG_ENDIAN, &bd_address);
                if (bd_address == 0 ) {
                      proto_tree_add_expert(cntrl_sub_tree, pinfo, &ei_btmesh_proxy_wrong_address_type, de_cry_tvb, decry_off, 2);
                }
                decry_off += 2;
              }

          break;
          case PROXY_FILTER_STATUS:
              proto_tree_add_item_ret_uint(cntrl_sub_tree, hf_btmesh_proxy_control_filter_type, de_cry_tvb, decry_off, 1, ENC_BIG_ENDIAN, &filter_type);
              if (filter_type > 1) {
                  proto_tree_add_expert(cntrl_sub_tree, pinfo, &ei_btmesh_proxy_unknown_filter_type, de_cry_tvb, decry_off, 1);
              }
              decry_off += 1;

              proto_tree_add_item_ret_uint(cntrl_sub_tree, hf_btmesh_proxy_control_list_size, de_cry_tvb, decry_off, 2, ENC_BIG_ENDIAN, &list_size);
              decry_off += 2;
          break;
          default:
              proto_tree_add_expert(cntrl_sub_tree, pinfo, &ei_btmesh_proxy_unknown_opcode, de_cry_tvb, decry_off -1 , 1);
              if (tvb_reported_length_remaining(de_cry_tvb, decry_off) > 0) {
                  unsigned param_len = tvb_reported_length_remaining(de_cry_tvb, decry_off);
                  proto_tree_add_item(cntrl_sub_tree, hf_btmesh_proxy_control_parameters, de_cry_tvb, decry_off, param_len, ENC_NA);
                  decry_off += param_len;
              }
        }
        /* Still some octets left */
        if (tvb_reported_length_remaining(de_cry_tvb, decry_off) > 0) {
            proto_tree_add_expert_remaining(cntrl_sub_tree, pinfo, &ei_btmesh_proxy_unknown_payload, de_cry_tvb, decry_off);
        }
    }
    return offset;
}

static int
dissect_btmesh_proxy_msg(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *proxy_data)
{
    proto_item *item;
    proto_tree *sub_tree;
    tvbuff_t *next_tvb = NULL;
    fragment_head *fd_head = NULL;
    uint32_t *sequence_counter_ptr;
    proxy_sar_state_t *sar_state;
    void *storage;
    btle_mesh_transport_ctx_t tr_ctx;
    unsigned offset = 0;
    btle_mesh_proxy_ctx_t *proxy_ctx = NULL;

    /* Needs the context BT ATT passes */
    if (!proxy_data)
        return 0;
    proxy_ctx = (btle_mesh_proxy_ctx_t *)proxy_data;
    DISSECTOR_ASSERT(proxy_ctx->proxy_side < E_BTMESH_PROXY_SIDE_LAST);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "BT Mesh Proxy");

    item = proto_tree_add_item(tree, proto_btmesh_proxy, tvb, offset, -1, ENC_NA);
    sub_tree = proto_item_add_subtree(item, ett_btmesh_proxy);

    proto_tree_add_item(sub_tree, hf_btmesh_proxy_sar, tvb, offset, 1, ENC_NA);
    proto_tree_add_item(sub_tree, hf_btmesh_proxy_type, tvb, offset, 1, ENC_NA);

    uint8_t proxy_sar = (tvb_get_uint8(tvb, offset) & 0xC0 ) >> 6;
    uint8_t proxy_type = tvb_get_uint8(tvb, offset) & 0x3F;
    offset += 1;
    uint32_t length = tvb_reported_length(tvb) - offset;

    bool packet_reassembled = false;
    bool packet_completed = false;

    col_set_str(pinfo->cinfo, COL_INFO, val_to_str_const(proxy_type, btmesh_proxy_type, "Unknown Proxy PDU"));

    switch (proxy_sar){
        case PROXY_COMPLETE_MESSAGE:
            packet_completed = true;
            next_tvb = tvb_new_subset_remaining(tvb, offset);
            col_append_str(pinfo->cinfo, COL_INFO," (Complete)");

        break;
        case PROXY_FIRST_SEGMENT:
            proto_tree_add_item(sub_tree, hf_btmesh_proxy_data_fragment, tvb, offset, length, ENC_NA);
            if (!pinfo->fd->visited) {
                sar_state = proxy_get_sar_state(proxy_ctx);
                sar_state->reassembly_id = ++last_reassembly_id;
                sar_state->fragment_counter = 0;

                fragment_add_seq(&proxy_reassembly_table,
                    tvb, offset, pinfo,
                    sar_state->reassembly_id, NULL,
                    sar_state->fragment_counter,
                    tvb_captured_length_remaining(tvb, offset),
                    true, 0);

                sar_state->fragment_counter++;
            }
            col_append_str(pinfo->cinfo, COL_INFO," (First Segment)");

        break;
        case PROXY_CONTINUATION_SEGMENT:
            proto_tree_add_item(sub_tree, hf_btmesh_proxy_data_fragment, tvb, offset, length, ENC_NA);
            if (!pinfo->fd->visited) {
                sar_state = proxy_get_sar_state(proxy_ctx);
                fragment_add_seq(&proxy_reassembly_table,
                    tvb, offset, pinfo,
                    sar_state->reassembly_id, NULL,
                    sar_state->fragment_counter,
                    tvb_captured_length_remaining(tvb, offset),
                    true, 0);
                sar_state->fragment_counter++;
            }
            col_append_str(pinfo->cinfo, COL_INFO," (Continuation Segment)");

        break;
        case PROXY_LAST_SEGMENT:

            proto_tree_add_item(sub_tree, hf_btmesh_proxy_data_fragment, tvb, offset, length, ENC_NA);
            if (!pinfo->fd->visited) {
                sar_state = proxy_get_sar_state(proxy_ctx);
                fragment_add_seq(&proxy_reassembly_table,
                    tvb, offset, pinfo,
                    sar_state->reassembly_id, NULL,
                    sar_state->fragment_counter,
                    tvb_captured_length_remaining(tvb, offset),
                    false, 0);
                sar_state->fragment_counter++;

                //add mapping "pinfo->num" -> reassembly id
                storage = wmem_alloc0(pool, sizeof(uint32_t));
                *((uint32_t *)storage) = sar_state->reassembly_id;
                wmem_tree_insert32(connection_info_tree, pinfo->num, storage);

                /* A new First Segment starts the next message */
                sar_state->reassembly_id = ++last_reassembly_id;
                sar_state->fragment_counter = 0;
           }
           packet_reassembled = true;
           col_append_str(pinfo->cinfo, COL_INFO," (Last Segment)");

        //No default since this is 2 bit value
    }

    if (packet_reassembled || packet_completed) {
        if (next_tvb == NULL) {
            sequence_counter_ptr = (uint32_t *)wmem_tree_lookup32(connection_info_tree, pinfo->num);

            if (sequence_counter_ptr != NULL) {
                fd_head = fragment_get(&proxy_reassembly_table, pinfo, *sequence_counter_ptr, NULL);

                if (fd_head) {
                    next_tvb = process_reassembled_data(tvb, offset, pinfo,
                        "Reassembled Message", fd_head, &btmesh_proxy_frag_items,
                        NULL, sub_tree);
                    col_append_str(pinfo->cinfo, COL_INFO, " (Message Reassembled)");
                }
            }
        }

        if (next_tvb) {
            offset = 0;
            tr_ctx.transport = E_BTMESH_TR_PROXY;
            if (packet_completed) {
                tr_ctx.fragmented = false;
            } else {
                tr_ctx.fragmented = true;
            }
            tr_ctx.segment_index = 0;

            switch (proxy_type) {
                case PROXY_PDU_NETWORK:
                    if (btmesh_handle) {
                        call_dissector(btmesh_handle, next_tvb, pinfo, proto_tree_get_root(tree));
                    } else {
                        proto_tree_add_item(sub_tree, hf_btmesh_proxy_data, next_tvb, offset, length, ENC_NA);
                    }

                break;
                case PROXY_PDU_MESH_BEACON:
                    if (btmesh_beacon_handle) {
                        call_dissector_with_data(btmesh_beacon_handle, next_tvb, pinfo, proto_tree_get_root(tree), &tr_ctx);
                    } else {
                        proto_tree_add_item(sub_tree, hf_btmesh_proxy_data, next_tvb, offset, length, ENC_NA);
                    }

                break;
                case PROXY_PDU_CONFIGURATION:
                    dissect_btmesh_proxy_configuration_msg(next_tvb, pinfo, sub_tree, NULL);

                break;
                case PROXY_PDU_PROVISIONING:
                    if (btmesh_provisioning_handle) {
                        call_dissector_with_data(btmesh_provisioning_handle, next_tvb, pinfo, proto_tree_get_root(tree), &tr_ctx);
                    } else {
                        proto_tree_add_item(sub_tree, hf_btmesh_proxy_data, next_tvb, offset, length, ENC_NA);
                    }

                break;
                default:
                    proto_tree_add_item(sub_tree, hf_btmesh_proxy_data, next_tvb, offset, length, ENC_NA);
                break;
            }
        }
    }

    return tvb_reported_length(tvb);
}

static void
proxy_init_routine(void)
{
    last_reassembly_id = 0;
    pool = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);
}

static void
proxy_cleanup_dissector(void)
{
    wmem_destroy_allocator(pool);
    pool = NULL;
}

void
proto_register_btmesh_proxy(void)
{
    static hf_register_info hf[] = {
        { &hf_btmesh_proxy_type,
            { "Type", "btmproxy.type",
                FT_UINT8, BASE_DEC, VALS(btmesh_proxy_type), 0x3F,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_sar,
            { "SAR", "btmproxy.sar",
                FT_UINT8, BASE_DEC, VALS(btmesh_proxy_sar), 0xC0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_data,
            { "Data", "btmproxy.data",
                FT_BYTES, BASE_NONE, NULL, 0x00,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_data_fragment,
            { "Data Fragment", "btmproxy.data_fragment",
                FT_BYTES, BASE_NONE, NULL, 0x00,
                NULL, HFILL }
        },
        //Proxy Payload Reassembly
        { &hf_btmesh_proxy_fragments,
            { "Reassembled Proxy Payload Fragments", "btmproxy.fragments",
                FT_NONE, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_fragment,
            { "Proxy Payload Fragment", "btmproxy.fragment",
                FT_FRAMENUM, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_fragment_overlap,
            { "Fragment overlap", "btmproxy.fragment.overlap",
                FT_BOOLEAN, BASE_NONE, NULL, 0x0,
                "Fragment overlaps with other fragments", HFILL }
        },
        { &hf_btmesh_proxy_fragment_overlap_conflict,
            { "Conflicting data in fragment overlap", "btmproxy.fragment.overlap.conflict",
                FT_BOOLEAN, BASE_NONE, NULL, 0x0,
                "Overlapping fragments contained conflicting data", HFILL }
        },
        { &hf_btmesh_proxy_fragment_multiple_tails,
            { "Multiple tail fragments found", "btmproxy.fragment.multipletails",
                FT_BOOLEAN, BASE_NONE, NULL, 0x0,
                "Several tails were found when defragmenting the packet", HFILL }
        },
        { &hf_btmesh_proxy_fragment_too_long_fragment,
            { "Fragment too long", "btmproxy.fragment.toolongfragment",
                FT_BOOLEAN, BASE_NONE, NULL, 0x0,
                "Fragment contained data past end of packet", HFILL }
        },
        { &hf_btmesh_proxy_fragment_error,
            { "Defragmentation error", "btmproxy.fragment.error",
                FT_FRAMENUM, BASE_NONE, NULL, 0x0,
                "Defragmentation error due to illegal fragments", HFILL }
        },
        { &hf_btmesh_proxy_fragment_count,
            { "Fragment count", "btmproxy.fragment.count",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_reassembled_length,
            { "Reassembled Proxy Payload length", "btmproxy.reassembled.length",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                "The total length of the reassembled payload", HFILL }
        },
        { &hf_btmesh_proxy_ivi,
            { "IVI", "btmproxy.ivi",
                FT_UINT8, BASE_DEC, NULL, 0x80,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_nid,
            { "NID", "btmproxy.nid",
                FT_UINT8, BASE_DEC, NULL, 0x7f,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_ctl,
            { "CTL", "btmproxy.ctl",
                FT_UINT8, BASE_DEC, VALS(btmesh_proxy_ctl_vals), 0x80,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_ttl,
            { "TTL", "btmproxy.ttl",
                FT_UINT8, BASE_DEC, NULL, 0x7f,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_seq,
            { "SEQ", "btmproxy.seq",
                FT_UINT24, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_src,
            { "SRC", "btmproxy.src",
                FT_UINT16, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_dst,
            { "DST", "btmproxy.dst",
                FT_UINT16, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_transport_pdu,
            { "Proxy Transport PDU", "btmproxy.transport_pdu",
                FT_BYTES, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_netmic,
            { "ProxyNetMIC", "btmproxy.netmic",
                FT_UINT64, BASE_HEX, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_control_opcode,
            { "Opcode", "btmproxy.control.opcode",
                FT_UINT8, BASE_DEC, VALS(btmesh_proxy_control_opcode), 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_control_parameters,
            { "Proxy Control Parameters", "btmproxy.control.parameters",
                FT_BYTES, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_control_filter_type,
            { "Filter Type", "btmproxy.control.filter_type",
                FT_UINT8, BASE_DEC, VALS(btmesh_proxy_control_filter_type), 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_control_list_size,
            { "List Size", "btmproxy.control.list_size",
                FT_UINT16, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_btmesh_proxy_control_list_item,
            { "List Item", "btmproxy.control.list_item",
                FT_UINT16, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
    };

    static int *ett[] = {
        &ett_btmesh_proxy,
        &ett_btmesh_proxy_network_pdu,
        &ett_btmesh_proxy_transport_pdu,
        &ett_btmesh_proxy_fragments,
        &ett_btmesh_proxy_fragment,
    };

    static ei_register_info ei[] = {
        { &ei_btmesh_proxy_unknown_opcode,{ "btmproxy.unknown_opcode", PI_PROTOCOL, PI_ERROR, "Unknown Opcode", EXPFILL } },
        { &ei_btmesh_proxy_unknown_payload,{ "btmproxy.unknown_payload", PI_PROTOCOL, PI_ERROR, "Unknown Payload", EXPFILL } },
        { &ei_btmesh_proxy_wrong_ctl,{ "btmproxy.wrong_ctl", PI_PROTOCOL, PI_ERROR, "Wrong CTL value", EXPFILL } },
        { &ei_btmesh_proxy_wrong_ttl,{ "btmproxy.wrong_ttl", PI_PROTOCOL, PI_ERROR, "Wrong TTL value", EXPFILL } },
        { &ei_btmesh_proxy_wrong_dst,{ "btmproxy.wrong_dst", PI_PROTOCOL, PI_ERROR, "Wrong DST value", EXPFILL } },
        { &ei_btmesh_proxy_unknown_filter_type,{ "btmproxy.unknown_filter_type", PI_PROTOCOL, PI_ERROR, "Unknown Filter Type", EXPFILL } },
        { &ei_btmesh_proxy_wrong_address_type,{ "btmproxy.wrong_address_type", PI_PROTOCOL, PI_ERROR, "Wrong Address Type", EXPFILL } },
    };

    expert_module_t* expert_btmesh_proxy;

    proto_btmesh_proxy = proto_register_protocol("Bluetooth Mesh Proxy", "BT Mesh proxy", "btmproxy");

    proto_register_field_array(proto_btmesh_proxy, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_btmesh_proxy = expert_register_protocol(proto_btmesh_proxy);
    expert_register_field_array(expert_btmesh_proxy, ei, array_length(ei));

    prefs_register_protocol_subtree("Bluetooth", proto_btmesh_proxy, NULL);
    register_dissector("btmesh.proxy", dissect_btmesh_proxy_msg, proto_btmesh_proxy);

    connection_info_tree = wmem_tree_new_autoreset(wmem_epan_scope(), wmem_file_scope());
    sar_state_tree = wmem_tree_new_autoreset(wmem_epan_scope(), wmem_file_scope());

    register_init_routine(proxy_init_routine);
    register_cleanup_routine(proxy_cleanup_dissector);
    reassembly_table_register(&proxy_reassembly_table, &addresses_reassembly_table_functions);
}

dissector_group_info_t proto_reg_group_btmesh_proxy(void)
{
        dissector_group_info_t group_info = { PROTOCOL_GROUP_BLUETOOTH, "btmproxy" };
        return group_info;
}

void
proto_reg_handoff_btmesh_proxy(void)
{
    btmesh_handle = find_dissector("btmesh.msg");
    btmesh_provisioning_handle = find_dissector("btmesh.provisioning");
    btmesh_beacon_handle = find_dissector("btmesh.beacon");
}

/*
 * Editor modelines
 *
 * Local Variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
