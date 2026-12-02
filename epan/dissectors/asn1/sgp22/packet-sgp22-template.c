/* packet-sgp22.c
 * Routines for SGP.22 packet dissection.
 *
 * Copyright 2025, Stig Bjorlykke <stig@bjorlykke.org>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include <epan/exceptions.h>
#include <epan/oids.h>

#include "packet-ber.h"
#include "packet-e212.h"
#include "packet-media-type.h"
#include "packet-pkix1explicit.h"
#include "packet-pkix1implicit.h"
#include "packet-sgp22.h"

void proto_register_sgp22(void);
void proto_reg_handoff_sgp22(void);

static int proto_sgp22;
static int hf_sgp22_tag_len1;
static int hf_sgp22_tag_len2;
static int hf_sgp22_tag_01;
static int hf_sgp22_bsp_payload;
static int hf_sgp22_bsp_mac;
static int hf_sgp22_bsp_reassembled;
#include "packet-sgp22-hf.c"

static int ett_sgp22;
static int ett_sgp22_tagList;
static int ett_sgp22_bsp_segment;
static int ett_sgp22_mccMnc;
#include "packet-sgp22-ett.c"

static expert_field ei_sgp22_bsp_segment_short;
static expert_field ei_sgp22_bsp_nesting;

#define SGP22_MAX_BPP_NESTING 4

static dissector_handle_t sgp22_handle;
static dissector_table_t sgp22_request_table;
static dissector_table_t sgp22_response_table;

static const value_string sgp22_tag_vals[] = {
  { 0x4F, "isdpAid" },
  { 0x5A, "iccid" },
  { 0x90, "profileNickname" },
  { 0x91, "serviceProviderName" },
  { 0x92, "profileName" },
  { 0x93, "iconType" },
  { 0x94, "icon" },
  { 0x95, "profileClass" },
  { 0x99, "profilePolicyRules" },
  { 0xB6, "notificationConfigurationInfo" },
  { 0xB7, "profileOwner" },
  { 0xB8, "dpProprietaryData" },
  { 0x9F26, "fallbackAttribute" },  // SGP.32
  { 0x9F67, "fallbackAllowed" },    // SGP.32
  { 0x9F70, "profileState" },
  { 0x9F7B, "ecallIndication" },    // SGP.32
  { 0, NULL }
};

static const value_string sgp22_tag_01_vals[] = {
  { 0x5A, "eidValue" },
  { 0, NULL }
};

static int dissect_sgp22_taglist(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree)
{
  unsigned offset = 0;

  while (tvb_reported_length_remaining(tvb, offset)) {
    if ((tvb_get_uint8(tvb, offset) & 0x1F) == 0x1F) { /* Continue */
      proto_tree_add_item(tree, hf_sgp22_tag_len2, tvb, offset, 2, ENC_BIG_ENDIAN);
      offset += 2;
    } else {
      proto_tree_add_item(tree, hf_sgp22_tag_len1, tvb, offset, 1, ENC_NA);
      offset += 1;
    }
  }

  return offset;
}

/* A BoundProfilePackage part is split into segments of at most 1020 bytes without regard
 * to its content (SGP.22 2.5.3), each carrying a trailing 8 byte C-MAC (SGP.22 2.6.4.4). */
#define SGP22_BSP_MAC_LEN 8

enum {
  SGP22_BSP_SEQ_FIRST_87,
  SGP22_BSP_SEQ_88,
  SGP22_BSP_SEQ_SECOND_87,
  SGP22_BSP_SEQ_86,
  SGP22_BSP_SEQ_MAX
};

typedef struct {
  proto_tree *tree[SGP22_BSP_SEQ_MAX];
  wmem_array_t *payload[SGP22_BSP_SEQ_MAX];
} sgp22_bpp_t;

static void sgp22_bsp_add_segment(asn1_ctx_t *actx, proto_tree *tree, tvbuff_t *tvb, unsigned seq)
{
  sgp22_bpp_t *bpp = (sgp22_bpp_t *)actx->private_data;
  proto_tree *subtree;
  tvbuff_t *payload;
  int len;

  if (!tvb || !bpp) {
    return;
  }

  len = tvb_reported_length(tvb);
  if (len <= SGP22_BSP_MAC_LEN) {
    expert_add_info(actx->pinfo, actx->created_item, &ei_sgp22_bsp_segment_short);
    return;
  }

  subtree = proto_item_add_subtree(actx->created_item, ett_sgp22_bsp_segment);
  proto_tree_add_item(subtree, hf_sgp22_bsp_payload, tvb, 0, len - SGP22_BSP_MAC_LEN, ENC_NA);
  proto_tree_add_item(subtree, hf_sgp22_bsp_mac, tvb, len - SGP22_BSP_MAC_LEN, SGP22_BSP_MAC_LEN, ENC_NA);

  if (!bpp->payload[seq]) {
    bpp->payload[seq] = wmem_array_new(actx->pinfo->pool, sizeof(tvbuff_t *));
  }
  payload = tvb_new_subset_length(tvb, 0, len - SGP22_BSP_MAC_LEN);
  wmem_array_append_one(bpp->payload[seq], payload);
  bpp->tree[seq] = tree;
}

/* Dissect a nested request one level deeper. The counter is restored even
 * when the nested dissector throws. */
static void
sgp22_dissect_nested_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned depth)
{
  p_set_proto_depth(pinfo, proto_sgp22, depth + 1);
  TRY {
    dissector_try_uint(sgp22_request_table, tvb_get_ntohs(tvb, 0), tvb, pinfo, tree);
  }
  FINALLY {
    p_set_proto_depth(pinfo, proto_sgp22, depth);
  }
  ENDTRY;
}

static void sgp22_bsp_reassemble(asn1_ctx_t *actx, sgp22_bpp_t *bpp)
{
  for (unsigned seq = 0; seq < SGP22_BSP_SEQ_MAX; seq++) {
    wmem_array_t *segments = bpp->payload[seq];
    tvbuff_t *next_tvb;
    unsigned count;

    if (!segments) {
      continue;
    }

    count = wmem_array_get_count(segments);
    if (count > 1) {
      next_tvb = tvb_new_composite();
      for (unsigned i = 0; i < count; i++) {
        tvb_composite_append(next_tvb, *(tvbuff_t **)wmem_array_index(segments, i));
      }
      tvb_composite_finalize(next_tvb);
      add_new_data_source(actx->pinfo, next_tvb, "Reassembled BSP");
      proto_tree_add_item(bpp->tree[seq], hf_sgp22_bsp_reassembled, next_tvb, 0, -1, ENC_NA);
    } else {
      next_tvb = *(tvbuff_t **)wmem_array_index(segments, 0);
    }

    if ((seq == SGP22_BSP_SEQ_88) && (tvb_reported_length(next_tvb) > 2)) {
      /* The '88' segments are MACed only, not encrypted (SGP.22 2.5.4.3). */
      unsigned depth = p_get_proto_depth(actx->pinfo, proto_sgp22);
      if (depth >= SGP22_MAX_BPP_NESTING) {
        expert_add_info(actx->pinfo, actx->created_item, &ei_sgp22_bsp_nesting);
        continue;
      }
      sgp22_dissect_nested_request(next_tvb, actx->pinfo, bpp->tree[seq], depth);
    }
  }
}

#include "packet-sgp22-fn.c"

unsigned get_rsp_tag(tvbuff_t *tvb, uint32_t *tag)
{
  unsigned offset = 0;

  /* The dissector tables use the raw identifier octets as key, e.g. 0xBF22.
   * All RSP tags are one or two octets. */
  *tag = tvb_get_uint8(tvb, offset++);
  if ((*tag & 0x1F) == 0x1F) {
    *tag = (*tag << 8) | tvb_get_uint8(tvb, offset++);
  }

  return offset;
}

bool is_rsp_asn1_header(tvbuff_t *tvb, uint32_t *tag)
{
  uint32_t length = 0;
  unsigned offset;

  offset = get_rsp_tag(tvb, tag);
  offset = get_ber_length(tvb, offset, &length, NULL);

  return ((offset + length) == tvb_reported_length(tvb));
}

bool is_sgp22_request(tvbuff_t *tvb)
{
  uint32_t tag;

  if (!is_rsp_asn1_header(tvb, &tag)) {
    return false;
  }

  return dissector_get_uint_handle(sgp22_request_table, tag) != NULL;
}

bool is_sgp22_response(tvbuff_t *tvb)
{
  uint32_t tag;

  if (!is_rsp_asn1_header(tvb, &tag)) {
    return false;
  }

  return dissector_get_uint_handle(sgp22_response_table, tag) != NULL;
}

static int dissect_sgp22_table(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, dissector_table_t table)
{
  proto_item *sgp22_ti;
  proto_tree *sgp22_tree;
  uint32_t tag = 0;

  col_set_str(pinfo->cinfo, COL_PROTOCOL, "SGP.22");

  sgp22_ti = proto_tree_add_item(tree, proto_sgp22, tvb, 0, -1, ENC_NA);
  sgp22_tree = proto_item_add_subtree(sgp22_ti, ett_sgp22);

  get_rsp_tag(tvb, &tag);

  return dissector_try_uint(table, tag, tvb, pinfo, sgp22_tree);
}

int dissect_sgp22_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_sgp22_table(tvb, pinfo, tree, sgp22_request_table);
}

int dissect_sgp22_response(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_sgp22_table(tvb, pinfo, tree, sgp22_response_table);
}

static int dissect_sgp22(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  media_content_info_t *content_info = (media_content_info_t *)data;
  proto_item *sgp22_ti;
  proto_tree *sgp22_tree;
  int offset;

  if (!content_info ||
      ((content_info->type != MEDIA_CONTAINER_HTTP_REQUEST) &&
       (content_info->type != MEDIA_CONTAINER_HTTP_RESPONSE))) {
    return 0;
  }

  col_set_str(pinfo->cinfo, COL_PROTOCOL, "SGP.22");
  col_clear(pinfo->cinfo, COL_INFO);

  sgp22_ti = proto_tree_add_item(tree, proto_sgp22, tvb, 0, -1, ENC_NA);
  sgp22_tree = proto_item_add_subtree(sgp22_ti, ett_sgp22);

  if (content_info->type == MEDIA_CONTAINER_HTTP_REQUEST) {
    offset = dissect_RemoteProfileProvisioningRequest_PDU(tvb, pinfo, sgp22_tree, NULL);
  } else {
    offset = dissect_RemoteProfileProvisioningResponse_PDU(tvb, pinfo, sgp22_tree, NULL);
  }

  return offset;
}

void proto_register_sgp22(void)
{
  static hf_register_info hf[] = {
    { &hf_sgp22_tag_len1,
      { "Tag", "sgp22.tag",
        FT_UINT8, BASE_HEX, VALS(sgp22_tag_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_tag_len2,
      { "Tag", "sgp22.tag",
        FT_UINT16, BASE_HEX, VALS(sgp22_tag_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_tag_01,
      { "Tag", "sgp22.tag_01",
        FT_UINT8, BASE_HEX, VALS(sgp22_tag_01_vals), 0,
        NULL, HFILL }},
    { &hf_sgp22_bsp_payload,
      { "BSP payload", "sgp22.bsp.payload",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_bsp_mac,
      { "BSP C-MAC", "sgp22.bsp.mac",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sgp22_bsp_reassembled,
      { "Reassembled BSP", "sgp22.bsp.reassembled",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
#include "packet-sgp22-hfarr.c"
  };

  static int *ett[] = {
    &ett_sgp22,
    &ett_sgp22_tagList,
    &ett_sgp22_bsp_segment,
    &ett_sgp22_mccMnc,
#include "packet-sgp22-ettarr.c"
  };

  static ei_register_info ei[] = {
    { &ei_sgp22_bsp_segment_short,
      { "sgp22.bsp.segment_too_short", PI_MALFORMED, PI_ERROR,
        "BSP segment is too short to hold a C-MAC", EXPFILL }},
    { &ei_sgp22_bsp_nesting,
      { "sgp22.bsp.nesting_too_deep", PI_MALFORMED, PI_ERROR,
        "Nested BoundProfilePackage is too deep", EXPFILL }},
  };

  expert_module_t *expert_sgp22;

  proto_sgp22 = proto_register_protocol("SGP.22 GSMA Remote SIM Provisioning (RSP)", "SGP.22", "sgp22");
  proto_register_field_array(proto_sgp22, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_sgp22 = expert_register_protocol(proto_sgp22);
  expert_register_field_array(expert_sgp22, ei, array_length(ei));

  sgp22_handle = register_dissector("sgp22", dissect_sgp22, proto_sgp22);

  sgp22_request_table = register_dissector_table("sgp22.request", "SGP.22 Request", proto_sgp22, FT_UINT16, BASE_HEX);
  sgp22_response_table = register_dissector_table("sgp22.response", "SGP.22 Response", proto_sgp22, FT_UINT16, BASE_HEX);

  register_ber_syntax_dissector("SGP.22 Request", proto_sgp22, dissect_sgp22_request);
  register_ber_syntax_dissector("SGP.22 Response", proto_sgp22, dissect_sgp22_response);
}

void proto_reg_handoff_sgp22(void)
{
  oid_add_from_string("id-rsp", id_rsp);
  oid_add_from_string("id-rsp-metadata", id_rsp_metadata);
  oid_add_from_string("id-rsp-metadata-serviceSpecificOIDs", id_rsp_metadata_serviceSpecificOIDs);
  oid_add_from_string("id-rsp-cert-objects", id_rsp_cert_objects);
  oid_add_from_string("id-rspExt", id_rspExt);
  oid_add_from_string("id-rspRole", id_rspRole);
  oid_add_from_string("id-rspRole-ci", id_rspRole_ci);
  oid_add_from_string("id-rspRole-euicc", id_rspRole_euicc);
  oid_add_from_string("id-rspRole-eum", id_rspRole_eum);
  oid_add_from_string("id-rspRole-dp-tls", id_rspRole_dp_tls);
  oid_add_from_string("id-rspRole-dp-auth", id_rspRole_dp_auth);
  oid_add_from_string("id-rspRole-dp-pb", id_rspRole_dp_pb);
  oid_add_from_string("id-rspRole-ds-tls", id_rspRole_ds_tls);
  oid_add_from_string("id-rspRole-ds-auth", id_rspRole_ds_auth);

  dissector_add_for_decode_as("media_type", sgp22_handle);

#include "packet-sgp22-dis-tab.c"
}
