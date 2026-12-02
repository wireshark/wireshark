/* packet-sabp-template.c
 * Routines for UTRAN Iu-BC Interface: Service Area Broadcast Protocol (SABP) packet dissection
 * Copyright 2007, Tomas Kukosa <tomas.kukosa@siemens.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref: 3GPP TS 25.419 version  V9.0.0 (2009-12)
 */

#include "config.h"

#include <epan/packet.h>

#include <epan/asn1.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include <epan/exceptions.h>
#include <epan/prefs.h>
#include <wsutil/array.h>

#include "packet-tcp.h"
#include "packet-per.h"
#include "packet-e212.h"
#include "packet-gsm_map.h"
#include "packet-gsm_sms.h"
#include "packet-sctp.h"
#include "packet-cell_broadcast.h"

#include "packet-sabp-val.h"

void proto_register_sabp(void);
void proto_reg_handoff_sabp(void);

/* Initialize the protocol and registered fields */
static int proto_sabp;

static int hf_sabp_no_of_pages;
static int hf_sabp_cb_inf_len;
static int hf_sabp_cb_msg_inf_page;
static int hf_sabp_cbs_page_content;
#include "packet-sabp-hf.c"

/* Initialize the subtree pointers */
static int ett_sabp;
static int ett_sabp_e212;
static int ett_sabp_cbs_data_coding;
static int ett_sabp_bcast_msg;
static int ett_sabp_cbs_serial_number;
static int ett_sabp_cbs_page;
static int ett_sabp_cbs_page_content;

#include "packet-sabp-ett.c"

/* Global variables */
static uint32_t ProcedureCode;
static uint32_t ProtocolIE_ID;
static uint32_t ProtocolExtensionID;

/* Extensions can contain IEs (MessageStructure inside MessageStructure):
 * nesting is counted per packet with p_get_proto_depth() and stopped at
 * this limit */
#define SABP_MAX_NESTING 16
static expert_field ei_sabp_too_deep;

#define SABP_PORT 3452

/* Dissector tables */
static dissector_table_t sabp_ies_dissector_table;
static dissector_table_t sabp_extension_dissector_table;
static dissector_table_t sabp_proc_imsg_dissector_table;
static dissector_table_t sabp_proc_sout_dissector_table;
static dissector_table_t sabp_proc_uout_dissector_table;

static dissector_handle_t sabp_handle;
static dissector_handle_t sabp_tcp_handle;

static int dissect_ProtocolIEFieldValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_ProtocolExtensionFieldExtensionValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_InitiatingMessageValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_SuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_UnsuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static void dissect_sabp_cb_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree);

/* The encoding of the Broadcast-Message-Content is set by the
 * Data-Coding-Scheme: keep it with the PDU, so that nothing is carried
 * over from an earlier PDU or frame, or when an IE is reached directly
 * through a dissector table. */
static uint8_t
sabp_get_sms_encoding(packet_info *pinfo)
{
  uint8_t *enc = (uint8_t *)p_get_proto_data(pinfo->pool, pinfo, proto_sabp, 0);

  return enc ? *enc : SMS_ENCODING_NOT_SET;
}

static void
sabp_set_sms_encoding(packet_info *pinfo, uint8_t encoding)
{
  uint8_t *enc = (uint8_t *)p_get_proto_data(pinfo->pool, pinfo, proto_sabp, 0);

  if (!enc) {
    enc = wmem_new(pinfo->pool, uint8_t);
    p_add_proto_data(pinfo->pool, pinfo, proto_sabp, 0, enc);
  }
  *enc = encoding;
}

#include "packet-sabp-fn.c"

/* Dissect an open type value through a dissector table. The nesting
 * counter and the depth are restored when the value throws an exception. */
static int
sabp_open_type(dissector_table_t table, uint32_t id, tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  unsigned nesting = p_get_proto_depth(pinfo, proto_sabp);
  unsigned saved_depth = pinfo->dissection_depth;
  volatile int ret = 0;

  if (nesting >= SABP_MAX_NESTING) {
    proto_tree_add_expert_remaining(tree, pinfo, &ei_sabp_too_deep, tvb, 0);
    return tvb_captured_length(tvb);
  }
  p_set_proto_depth(pinfo, proto_sabp, nesting + 1);
  TRY {
    ret = dissector_try_uint(table, id, tvb, pinfo, tree) ? tvb_captured_length(tvb) : 0;
  }
  FINALLY {
    pinfo->dissection_depth = saved_depth;
    p_set_proto_depth(pinfo, proto_sabp, nesting);
  }
  ENDTRY;
  return ret;
}

static int dissect_ProtocolIEFieldValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return sabp_open_type(sabp_ies_dissector_table, ProtocolIE_ID, tvb, pinfo, tree);
}

static int dissect_ProtocolExtensionFieldExtensionValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return sabp_open_type(sabp_extension_dissector_table, ProtocolExtensionID, tvb, pinfo, tree);
}

static int dissect_InitiatingMessageValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return (dissector_try_uint(sabp_proc_imsg_dissector_table, ProcedureCode, tvb, pinfo, tree)) ? tvb_captured_length(tvb) : 0;
}

static int dissect_SuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return (dissector_try_uint(sabp_proc_sout_dissector_table, ProcedureCode, tvb, pinfo, tree)) ? tvb_captured_length(tvb) : 0;
}

static int dissect_UnsuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return (dissector_try_uint(sabp_proc_uout_dissector_table, ProcedureCode, tvb, pinfo, tree)) ? tvb_captured_length(tvb) : 0;
}


/* 3GPP TS 23.041 version 11.4.0
 * 9.4.2.2.5 CB Data
 */
static void
dissect_sabp_cb_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  proto_item *cbs_page_item;
  proto_tree *subtree;
  tvbuff_t *page_tvb, *unpacked_tvb;
  int offset = 0;
  int n;
  uint8_t nr_pages, cb_inf_msg_len;
  unsigned len;


  /* Octet 1 Number-of-Pages */
  nr_pages = tvb_get_uint8(tvb, offset);
  proto_tree_add_item(tree, hf_sabp_no_of_pages, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  /*
   * NOTE: n equal to or less than 15
   */
  if(nr_pages > 15){
    /* Error */
    return;
  }

  for (n = 0; n < nr_pages; n++) {
    subtree = proto_tree_add_subtree_format(tree, tvb, offset, 83, ett_sabp_cbs_page, NULL,
                "CB page %u data",  n+1);
    /* octet 2 - 83 CBS-Message-Information-Page 1  */
    cbs_page_item = proto_tree_add_item(subtree, hf_sabp_cb_msg_inf_page, tvb, offset, 82, ENC_NA);
    cb_inf_msg_len = tvb_get_uint8(tvb,offset+82);
    if (cb_inf_msg_len > 82)
      cb_inf_msg_len = 82;
    page_tvb = tvb_new_subset_length(tvb, offset, cb_inf_msg_len);
    unpacked_tvb = dissect_cbs_data(sabp_get_sms_encoding(pinfo), page_tvb, subtree, pinfo, 0);
    if (unpacked_tvb != NULL){
      len = tvb_captured_length(unpacked_tvb);
      if (tree != NULL){
        proto_tree *cbs_page_subtree = proto_item_add_subtree(cbs_page_item, ett_sabp_cbs_page_content);
        proto_tree_add_item(cbs_page_subtree, hf_sabp_cbs_page_content, unpacked_tvb, 0, len, ENC_UTF_8);
      }
    }

    offset = offset+82;
    /* 84 CBS-Message-Information-Length 1 */
    proto_tree_add_item(subtree, hf_sabp_cb_inf_len, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset++;
  }
}

static int
dissect_sabp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
  proto_item  *sabp_item = NULL;
  proto_tree  *sabp_tree = NULL;
  unsigned saved_depth = pinfo->dissection_depth;
  volatile int ret = 0;

  /* remove any state from previous PDUs in this packet */
  p_remove_proto_data(pinfo->pool, pinfo, proto_sabp, 0);

  /* make entry in the Protocol column on summary display */
  col_set_str(pinfo->cinfo, COL_PROTOCOL, "SABP");

  /* create the sabp protocol tree */
  sabp_item = proto_tree_add_item(tree, proto_sabp, tvb, 0, -1, ENC_NA);
  sabp_tree = proto_item_add_subtree(sabp_item, ett_sabp);

  /* The asn2wrs guards are not unwound when an exception is thrown, and
   * SCTP continues with the next chunk: restore the depth here. */
  TRY {
    ret = dissect_SABP_PDU_PDU(tvb, pinfo, sabp_tree, NULL);
  }
  FINALLY {
    pinfo->dissection_depth = saved_depth;
    p_set_proto_depth(pinfo, proto_sabp, 0);
  }
  ENDTRY;
  return ret;
}

/* Note a little bit of a hack assumes length max takes two bytes and that the length starts at byte 4 */
static unsigned
get_sabp_tcp_pdu_len(packet_info *pinfo, tvbuff_t *tvb, int offset, void *data _U_)
{
  uint32_t type_length;
  unsigned msg_len, avail;
  unsigned bit_offset;
  bool is_fragmented;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_PER, true, pinfo);

  avail = tvb_captured_length_remaining(tvb, offset);

  /* Length should be in the 3:d octet (the fixed part is 5 octets).
   * Offset in bits, relative to the start of the PDU. */
  bit_offset = 24;
  /* Get the length of the sabp packet. */
  do {
    if ((bit_offset >> 3) + 2 > avail) {
      /* Not enough data for the next length field: ask for more */
      return (bit_offset >> 3) + 2;
    }
    bit_offset = dissect_per_length_determinant(tvb, 8*(unsigned)offset + bit_offset, &asn1_ctx, NULL, -1, &type_length, &is_fragmented) - 8*(unsigned)offset;
    if (type_length > (UINT32_MAX >> 4)) {
      /* Cannot be a valid PDU, let the dissector report it */
      return avail;
    }
    bit_offset += 8*type_length;
    msg_len = (bit_offset + 7) >> 3;
    if (is_fragmented) {
      /* Next length field will take 1 or 2 bytes; let's ask for the maximum */
      msg_len += 2;
    }
    if (msg_len > avail) {
      return msg_len;
    }
  } while (is_fragmented);

  return msg_len;
}

static int
dissect_sabp_tcp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data)
{
  tcp_dissect_pdus(tvb, pinfo, tree, true, 5, get_sabp_tcp_pdu_len, dissect_sabp, data);
  return tvb_captured_length(tvb);
}

/*--- proto_register_sabp -------------------------------------------*/
void proto_register_sabp(void) {

  /* List of fields */

  static hf_register_info hf[] = {
    { &hf_sabp_no_of_pages,
      { "Number-of-Pages", "sabp.no_of_pages",
        FT_UINT8, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_sabp_cb_msg_inf_page,
      { "CBS-Message-Information-Page", "sabp.cb_msg_inf_page",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sabp_cbs_page_content,
      { "CBS Page Content", "sabp.cb_page_content",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_sabp_cb_inf_len,
      { "CBS-Message-Information-Length", "sabp.cb_inf_len",
        FT_UINT8, BASE_DEC, NULL, 0,
        NULL, HFILL }},

#include "packet-sabp-hfarr.c"
  };

  /* List of subtrees */
  static int *ett[] = {
    &ett_sabp,
    &ett_sabp_e212,
    &ett_sabp_cbs_data_coding,
    &ett_sabp_bcast_msg,
    &ett_sabp_cbs_serial_number,
    &ett_sabp_cbs_page,
    &ett_sabp_cbs_page_content,
#include "packet-sabp-ettarr.c"
  };


  static ei_register_info ei[] = {
    { &ei_sabp_too_deep, { "sabp.too_deep", PI_MALFORMED, PI_ERROR, "Information elements nested too deeply", EXPFILL }}
  };
  expert_module_t *expert_sabp;

  /* Register protocol */
  proto_sabp = proto_register_protocol("UTRAN IuBC interface SABP signaling", "SABP", "sabp");
  /* Register fields and subtrees */
  proto_register_field_array(proto_sabp, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_sabp = expert_register_protocol(proto_sabp);
  expert_register_field_array(expert_sabp, ei, array_length(ei));

  /* Register dissector */
  sabp_handle = register_dissector("sabp", dissect_sabp, proto_sabp);
  sabp_tcp_handle = register_dissector("sabp.tcp", dissect_sabp_tcp, proto_sabp);

  /* Register dissector tables */
  sabp_ies_dissector_table = register_dissector_table("sabp.ies", "SABP-PROTOCOL-IES", proto_sabp, FT_UINT32, BASE_DEC);
  sabp_extension_dissector_table = register_dissector_table("sabp.extension", "SABP-PROTOCOL-EXTENSION", proto_sabp, FT_UINT32, BASE_DEC);
  sabp_proc_imsg_dissector_table = register_dissector_table("sabp.proc.imsg", "SABP-ELEMENTARY-PROCEDURE InitiatingMessage", proto_sabp, FT_UINT32, BASE_DEC);
  sabp_proc_sout_dissector_table = register_dissector_table("sabp.proc.sout", "SABP-ELEMENTARY-PROCEDURE SuccessfulOutcome", proto_sabp, FT_UINT32, BASE_DEC);
  sabp_proc_uout_dissector_table = register_dissector_table("sabp.proc.uout", "SABP-ELEMENTARY-PROCEDURE UnsuccessfulOutcome", proto_sabp, FT_UINT32, BASE_DEC);
}


/*--- proto_reg_handoff_sabp ---------------------------------------*/
void
proto_reg_handoff_sabp(void)
{
  dissector_add_uint_with_preference("udp.port", SABP_PORT, sabp_handle);
  dissector_add_uint_with_preference("tcp.port", SABP_PORT, sabp_tcp_handle);
  dissector_add_uint("sctp.ppi", SABP_PAYLOAD_PROTOCOL_ID, sabp_handle);

#include "packet-sabp-dis-tab.c"
}


