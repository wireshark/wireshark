/* packet-p7.c
 * Routines for X.413 (P7) packet dissection
 * Graeme Lunt 2007
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/oids.h>
#include <epan/asn1.h>
#include <epan/proto_data.h>
#include <epan/exceptions.h>
#include <epan/expert.h>
#include <wsutil/array.h>

#include "packet-ber.h"
#include "packet-acse.h"
#include "packet-ros.h"
#include "packet-rtse.h"
#include "packet-p7.h"

#include "packet-p1.h"
#include <epan/strutil.h>

void proto_register_p7(void);
void proto_reg_handoff_p7(void);

/* Initialize the protocol and registered fields */
static int proto_p7;

/* Maximum nesting of Filter inside Filter */
#define P7_MAX_FILTER_NESTING 32
/* Dissection depth added by the generated code around dissect_p7_Filter */
#define P7_FILTER_DEPTH_STEP 2

static expert_field ei_p7_filter_too_deep;

/* Dissect an attribute value with the dissector for the attribute type seen
 * last in the enclosing sequence (the sequences that hold a type reset it on
 * entry, so that a missing type does not leave a stale one behind). */
static void
p7_call_attribute_value(tvbuff_t *tvb, unsigned offset, asn1_ctx_t *actx, proto_tree *tree)
{
	if (actx->external.direct_reference) {
		call_ber_oid_callback(actx->external.direct_reference, tvb, offset, actx->pinfo, tree, NULL);
	}
}

#include "packet-p7-val.h"

#include "packet-p7-hf.c"

/* Initialize the subtree pointers */
static int ett_p7;
#include "packet-p7-ett.c"

#include "packet-p7-table.c"   /* operation and error codes */

static unsigned p7_dissect_nested_filter(bool implicit_tag, asn1_ctx_t *actx, proto_tree *tree, tvbuff_t *tvb, unsigned offset, int hf_index, unsigned nesting);

#include "packet-p7-fn.c"

/* Dissect one nested filter level; the nesting counter and the dissection
 * depth raised by the generated code are put back if an exception passes
 * through, as a caller (TPKT) may continue with the next PDU. */
static unsigned
p7_dissect_nested_filter(bool implicit_tag _U_, asn1_ctx_t *actx, proto_tree *tree, tvbuff_t *tvb, unsigned offset, int hf_index, unsigned nesting)
{
  volatile unsigned new_offset = offset;

  p_set_proto_depth(actx->pinfo, proto_p7, nesting + 1);
  TRY {
    new_offset = dissect_ber_choice(actx, tree, tvb, offset, Filter_choice, hf_index, ett_p7_Filter, NULL);
  }
  CATCH_ALL {
    p_set_proto_depth(actx->pinfo, proto_p7, nesting);
    actx->pinfo->dissection_depth -= P7_FILTER_DEPTH_STEP;
    RETHROW;
  }
  ENDTRY;
  p_set_proto_depth(actx->pinfo, proto_p7, nesting);
  return new_offset;
}

#include "packet-p7-table11.c" /* operation argument/result dissectors */
#include "packet-p7-table21.c" /* error dissector */

static const ros_info_t p7_ros_info = {
  "P7",
  &proto_p7,
  &ett_p7,
  p7_opr_code_string_vals,
  p7_opr_tab,
  p7_err_code_string_vals,
  p7_err_tab
};


/*--- proto_register_p7 -------------------------------------------*/
void proto_register_p7(void) {

  /* List of fields */
  static hf_register_info hf[] =
  {
#include "packet-p7-hfarr.c"
  };

  /* List of subtrees */
  static int *ett[] = {
    &ett_p7,
#include "packet-p7-ettarr.c"
  };
  module_t *p7_module;

  /* Register protocol */
  expert_module_t *expert_p7;
  static ei_register_info ei[] = {
    { &ei_p7_filter_too_deep, { "p7.filter_too_deep", PI_PROTOCOL, PI_WARN, "Filter nested too deeply, not dissected", EXPFILL }},
  };

  proto_p7 = proto_register_protocol("X.413 Message Store Service", "P7", "p7");
  expert_p7 = expert_register_protocol(proto_p7);
  expert_register_field_array(expert_p7, ei, array_length(ei));

  /* Register fields and subtrees */
  proto_register_field_array(proto_p7, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));

  /* Register our configuration options for P7, particularly our port */

  p7_module = prefs_register_protocol_subtree("OSI/X.400", proto_p7, NULL);

  prefs_register_obsolete_preference(p7_module, "tcp.port");

  prefs_register_static_text_preference(p7_module, "tcp_port_info",
            "The TCP ports used by the P7 protocol should be added to the TPKT preference \"TPKT TCP ports\", or by selecting \"TPKT\" as the \"Transport\" protocol in the \"Decode As\" dialog.",
            "P7 TCP Port preference moved information");
}


/*--- proto_reg_handoff_p7 --- */
void proto_reg_handoff_p7(void) {

  #include "packet-p7-dis-tab.c"

  /* APPLICATION CONTEXT */

  oid_add_from_string("id-ac-ms-access","2.6.0.1.11");
  oid_add_from_string("id-ac-ms-reliable-access","2.6.0.1.12");

  /* ABSTRACT SYNTAXES */

  /* Register P7 with ROS (with no use of RTSE) */
  register_ros_protocol_info("2.6.0.2.9", &p7_ros_info, 0, "id-as-ms", false);
  register_ros_protocol_info("2.6.0.2.5", &p7_ros_info, 0, "id-as-mrse", false);
  register_ros_protocol_info("2.6.0.2.1", &p7_ros_info, 0, "id-as-msse", false);
}
