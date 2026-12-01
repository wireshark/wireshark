/* packet-nrppa.c
 * Routines for 3GPP NR Positioning Protocol A (NRPPa) packet dissection
 * Copyright 2019, Anders Broman <anders.broman@ericsson.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref 3GPP TS 38.455 V19.1.0 (2025-12)
 * https://www.3gpp.org
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/asn1.h>
#include <epan/expert.h>
#include <epan/prefs.h>
#include <epan/proto_data.h>
#include <epan/exceptions.h>
#include <wsutil/array.h>

#include "packet-per.h"
#include "packet-nrppa.h"

void proto_register_nrppa(void);
void proto_reg_handoff_nrppa(void);

/* Initialize the protocol and registered fields */
static int proto_nrppa;

#include "packet-nrppa-hf.c"

/* Initialize the subtree pointers */
static int ett_nrppa;
#include "packet-nrppa-ett.c"

static expert_field ei_nrppa_too_deep;

/* A choice can carry the same IE again through choice-Extensions. Count the
 * nesting of IEs per packet and stop at a small limit, well before the
 * dissection depth limit is reached. */
#define NRPPA_MAX_IE_NESTING 8

/* Global variables */
static uint32_t ProcedureCode;
static uint32_t ProtocolIE_ID;

/* Dissector tables */
static dissector_table_t nrppa_ies_dissector_table;
static dissector_table_t nrppa_extension_dissector_table;
static dissector_table_t nrppa_proc_imsg_dissector_table;
static dissector_table_t nrppa_proc_sout_dissector_table;
static dissector_table_t nrppa_proc_uout_dissector_table;

/* Include constants */
#include "packet-nrppa-val.h"

static int dissect_ProtocolIEFieldValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_ProtocolExtensionFieldExtensionValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_InitiatingMessageValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_SuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);
static int dissect_UnsuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *);

#include "packet-nrppa-fn.c"

static int
dissect_nrppa_nested_value(dissector_table_t table, tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  unsigned depth = p_get_proto_depth(pinfo, proto_nrppa);
  int ret;

  if (depth >= NRPPA_MAX_IE_NESTING ||
      wmem_list_count(pinfo->layers) + 16 >= prefs.gui_max_tree_depth ||
      pinfo->dissection_depth + 32 >= prefs.gui_max_tree_depth) {
    proto_tree_add_expert_remaining(tree, pinfo, &ei_nrppa_too_deep, tvb, 0);
    return tvb_captured_length(tvb);
  }
  p_set_proto_depth(pinfo, proto_nrppa, depth + 1);
  ret = (dissector_try_uint_with_data(table, ProtocolIE_ID, tvb, pinfo, tree, false, NULL)) ? tvb_captured_length(tvb) : 0;
  p_set_proto_depth(pinfo, proto_nrppa, depth);
  return ret;
}

static int dissect_ProtocolIEFieldValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_nrppa_nested_value(nrppa_ies_dissector_table, tvb, pinfo, tree);
}

static int dissect_ProtocolExtensionFieldExtensionValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_nrppa_nested_value(nrppa_extension_dissector_table, tvb, pinfo, tree);
}

/* The asn2wrs depth guards and the nesting counter do not unwind on an
 * exception. Restore them, so that the next PDU of the frame (NGAP
 * through SCTP, for example) does not inherit them. */
static int
dissect_nrppa(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  volatile unsigned saved_depth = pinfo->dissection_depth;
  volatile unsigned saved_nesting = p_get_proto_depth(pinfo, proto_nrppa);
  volatile int ret = 0;

  TRY {
    ret = dissect_NRPPA_PDU_PDU(tvb, pinfo, tree, data);
  }
  FINALLY {
    pinfo->dissection_depth = saved_depth;
    p_set_proto_depth(pinfo, proto_nrppa, saved_nesting);
  }
  ENDTRY;
  return ret;
}

static int dissect_InitiatingMessageValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return (dissector_try_uint_with_data(nrppa_proc_imsg_dissector_table, ProcedureCode, tvb, pinfo, tree, false, NULL)) ? tvb_captured_length(tvb) : 0;
}

static int dissect_SuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return (dissector_try_uint_with_data(nrppa_proc_sout_dissector_table, ProcedureCode, tvb, pinfo, tree, false, NULL)) ? tvb_captured_length(tvb) : 0;
}

static int dissect_UnsuccessfulOutcomeValue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return (dissector_try_uint_with_data(nrppa_proc_uout_dissector_table, ProcedureCode, tvb, pinfo, tree, false, NULL)) ? tvb_captured_length(tvb) : 0;
}

/*--- proto_register_nrppa -------------------------------------------*/
void proto_register_nrppa(void) {

  /* List of fields */
  static hf_register_info hf[] = {
#include "packet-nrppa-hfarr.c"
  };

  /* List of subtrees */
  static int *ett[] = {
    &ett_nrppa,
#include "packet-nrppa-ettarr.c"
  };

  static ei_register_info ei[] = {
    { &ei_nrppa_too_deep, { "nrppa.ie_too_deep", PI_MALFORMED, PI_ERROR, "IE nesting too deep", EXPFILL }},
  };
  expert_module_t *expert_nrppa;

  /* Register protocol */
  proto_nrppa = proto_register_protocol("NR Positioning Protocol A (NRPPa)", "NRPPa", "nrppa");
  register_dissector("nrppa", dissect_nrppa, proto_nrppa);

  /* Register fields and subtrees */
  proto_register_field_array(proto_nrppa, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_nrppa = expert_register_protocol(proto_nrppa);
  expert_register_field_array(expert_nrppa, ei, array_length(ei));

   /* Register dissector tables */
  nrppa_ies_dissector_table = register_dissector_table("nrppa.ies", "NRPPA-PROTOCOL-IES", proto_nrppa, FT_UINT32, BASE_DEC);
  nrppa_extension_dissector_table = register_dissector_table("nrppa.extension", "NRPPA-PROTOCOL-EXTENSION", proto_nrppa, FT_UINT32, BASE_DEC);
  nrppa_proc_imsg_dissector_table = register_dissector_table("nrppa.proc.imsg", "NRPPA-ELEMENTARY-PROCEDURE InitiatingMessage", proto_nrppa, FT_UINT32, BASE_DEC);
  nrppa_proc_sout_dissector_table = register_dissector_table("nrppa.proc.sout", "NRPPA-ELEMENTARY-PROCEDURE SuccessfulOutcome", proto_nrppa, FT_UINT32, BASE_DEC);
  nrppa_proc_uout_dissector_table = register_dissector_table("nrppa.proc.uout", "NRPPA-ELEMENTARY-PROCEDURE UnsuccessfulOutcome", proto_nrppa, FT_UINT32, BASE_DEC);
}

/*--- proto_reg_handoff_nrppa ---------------------------------------*/
void
proto_reg_handoff_nrppa(void)
{
#include "packet-nrppa-dis-tab.c"
}
