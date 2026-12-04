/* packet-rc-v3-template.c
 * Copyright 2021, Martin Mathieson
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * References: ORAN-WG3.E2SM-rc-v03.05
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/strutil.h>
#include <epan/asn1.h>
#include <epan/expert.h>
#include <epan/exceptions.h>
#include <epan/proto_data.h>
#include <wsutil/array.h>

#include "packet-e2ap.h"
#include "packet-per.h"
#include "packet-ntp.h"

void proto_register_rc_v3(void);
void proto_reg_handoff_rc_v3(void);


#include "packet-rc-v3-val.h"

/* Initialize the protocol and registered fields */
static int proto_rc_v3;
#include "packet-rc-v3-hf.c"

static int hf_rc_v3_timestamp_string;

static expert_field ei_rc_v3_too_deep;

/* Nesting limit for the recursive RANParameter types (definition, value
 * type and testing item). Real parameter trees are only a few levels deep. */
#define RC_V3_MAX_PARAMETER_NESTING 8


#include "packet-rc-v3-ett.c"


/* Forward declarations */
static int dissect_E2SM_RC_EventTrigger_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_ActionDefinition_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_RANFunctionDefinition_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_IndicationMessage_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_IndicationHeader_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_CallProcessID_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_ControlHeader_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_ControlMessage_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_ControlOutcome_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);

static int dissect_E2SM_RC_QueryOutcome_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_QueryDefinition_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);
static int dissect_E2SM_RC_QueryHeader_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_);



static bool
rc_v3_nesting_too_deep(tvbuff_t *tvb, uint32_t offset, asn1_ctx_t *actx, proto_tree *tree, unsigned nesting)
{
  if (nesting < RC_V3_MAX_PARAMETER_NESTING) {
    return false;
  }
  proto_tree_add_expert(tree, actx->pinfo, &ei_rc_v3_too_deep, tvb, offset >> 3, 0);
  return true;
}

/* Dissect a RANParameter type that can contain itself, with a per-packet
 * nesting counter that is restored even when the nested value throws. */
static uint32_t
rc_v3_nested_sequence(tvbuff_t *tvb, uint32_t offset, asn1_ctx_t *actx, proto_tree *tree, int hf_index,
                    int ett_index, const per_sequence_t *sequence)
{
  unsigned nesting = p_get_proto_depth(actx->pinfo, proto_rc_v3);
  volatile uint32_t new_offset = offset;

  if (rc_v3_nesting_too_deep(tvb, offset, actx, tree, nesting))
    return offset;
  p_set_proto_depth(actx->pinfo, proto_rc_v3, nesting + 1);
  TRY {
    new_offset = dissect_per_sequence(tvb, new_offset, actx, tree, hf_index, ett_index, sequence);
  }
  FINALLY {
    p_set_proto_depth(actx->pinfo, proto_rc_v3, nesting);
  }
  ENDTRY;
  return new_offset;
}

static uint32_t
rc_v3_nested_choice(tvbuff_t *tvb, uint32_t offset, asn1_ctx_t *actx, proto_tree *tree, int hf_index,
                  int ett_index, const per_choice_t *choice)
{
  unsigned nesting = p_get_proto_depth(actx->pinfo, proto_rc_v3);
  volatile uint32_t new_offset = offset;

  if (rc_v3_nesting_too_deep(tvb, offset, actx, tree, nesting))
    return offset;
  p_set_proto_depth(actx->pinfo, proto_rc_v3, nesting + 1);
  TRY {
    new_offset = dissect_per_choice(tvb, new_offset, actx, tree, hf_index, ett_index, choice, NULL);
  }
  FINALLY {
    p_set_proto_depth(actx->pinfo, proto_rc_v3, nesting);
  }
  ENDTRY;
  return new_offset;
}

#include "packet-rc-v3-fn.c"


/*--- proto_reg_handoff_rc_v3 ---------------------------------------*/
void
proto_reg_handoff_rc_v3(void)
{
//#include "packet-rc-v3-dis-tab.c"

    static const ran_function_dissector_t rc_v3 =
    { "ORAN-E2SM-RC",  "1.3.6.1.4.1.53148.1.1.2.3", 3, 5,
      {  dissect_E2SM_RC_RANFunctionDefinition_PDU,

         dissect_E2SM_RC_ControlHeader_PDU,
         dissect_E2SM_RC_ControlMessage_PDU,
         dissect_E2SM_RC_ControlOutcome_PDU,
         /* new for v3 */
         dissect_E2SM_RC_QueryOutcome_PDU,
         dissect_E2SM_RC_QueryDefinition_PDU,
         dissect_E2SM_RC_QueryHeader_PDU,

         dissect_E2SM_RC_ActionDefinition_PDU,
         dissect_E2SM_RC_IndicationMessage_PDU,
         dissect_E2SM_RC_IndicationHeader_PDU,
         dissect_E2SM_RC_CallProcessID_PDU,
         dissect_E2SM_RC_EventTrigger_PDU
      }
    };

    /* Register dissector with e2ap */
    register_e2ap_ran_function_dissector(RC_RANFUNCTIONS, &rc_v3);
}



/*--- proto_register_rc_v3 -------------------------------------------*/
void proto_register_rc_v3(void) {

  /* List of fields */

  static hf_register_info hf[] = {
#include "packet-rc-v3-hfarr.c"
      { &hf_rc_v3_timestamp_string,
          { "Timestamp string", "rc-v3.timestamp-string",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},
  };

  /* List of subtrees */
  static int *ett[] = {
#include "packet-rc-v3-ettarr.c"
  };

  static ei_register_info ei[] = {
    { &ei_rc_v3_too_deep, { "rc-v3.too_deep", PI_MALFORMED, PI_ERROR, "RANParameter nesting too deep", EXPFILL }},
  };
  expert_module_t *expert_rc_v3;


  /* Register protocol */
  proto_rc_v3 = proto_register_protocol("RC V3", "RCv3", "rc-v3");
  /* Register fields and subtrees */
  proto_register_field_array(proto_rc_v3, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_rc_v3 = expert_register_protocol(proto_rc_v3);
  expert_register_field_array(expert_rc_v3, ei, array_length(ei));
}

/*
 * Editor modelines
 *
 * Local Variables:
 * c-basic-offset: 2
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * ex: set shiftwidth=2 tabstop=8 expandtab:
 * :indentSize=2:tabSize=8:noTabs=true:
 */
