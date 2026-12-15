/* packet-maccontrol.c
 * Routines for MAC Control ethernet header disassembly
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * 04/26/2010: WMeier: "Class-Based Flow Control [CBFC] Pause Frame"  dissection added
 *             See: http://www.ieee802.org/1/files/public/docs2007/new-cm-barrass-pause-proposal.pdf
 * 2014-04:    David Miller <d.miller[at]cablelabs.com> and
 *             Philip Rosenberg-Watt <p.rosenberg-watt[at]cablelabs.com>
 *             + Added MPCP Gate, Report, and Register messages.
 *
 * The Ultra Ethernet CC_Update message of Credit-Based Flow Control, which
 * uses the organization specific extension opcode, follows section 5.2.6.2 of
 * the UE Specification 1.1: https://ultraethernet.org/specification
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/etypes.h>

void proto_register_macctrl(void);
void proto_reg_handoff_macctrl(void);

static dissector_handle_t macctrl_handle;

static int proto_macctrl;

static int hf_macctrl_opcode;
static int hf_macctrl_timestamp;
static int hf_macctrl_pause_time;
static int hf_macctrl_cbfc_enbv;
static int hf_macctrl_cbfc_enbv_c0;
static int hf_macctrl_cbfc_enbv_c1;
static int hf_macctrl_cbfc_enbv_c2;
static int hf_macctrl_cbfc_enbv_c3;
static int hf_macctrl_cbfc_enbv_c4;
static int hf_macctrl_cbfc_enbv_c5;
static int hf_macctrl_cbfc_enbv_c6;
static int hf_macctrl_cbfc_enbv_c7;
static int hf_macctrl_cbfc_pause_time_c0;
static int hf_macctrl_cbfc_pause_time_c1;
static int hf_macctrl_cbfc_pause_time_c2;
static int hf_macctrl_cbfc_pause_time_c3;
static int hf_macctrl_cbfc_pause_time_c4;
static int hf_macctrl_cbfc_pause_time_c5;
static int hf_macctrl_cbfc_pause_time_c6;
static int hf_macctrl_cbfc_pause_time_c7;

static int hf_macctrl_ext_oui;
static int hf_macctrl_ext_data;
static int hf_macctrl_ue_msg_type;
static int hf_macctrl_ue_s_vc_cc;

static int hf_reg_flags;
static int hf_reg_req_grants;
static int hf_reg_grants;
static int hf_reg_port;
static int hf_reg_ack_port;
static int hf_reg_time;
static int hf_reg_ack_time;

static int ett_macctrl;
static int ett_macctrl_cbfc_enbv;
static int ett_macctrl_cbfc_pause_times;
static int ett_macctrl_ue_cc;

static expert_field ei_macctrl_opcode;
static expert_field ei_macctrl_cbfc_enbv;
static expert_field ei_macctrl_dst_address;
static expert_field ei_macctrl_ue_msg_type;

static int * const macctrl_cbfc_enbv_list[] = {
  &hf_macctrl_cbfc_enbv_c0,
  &hf_macctrl_cbfc_enbv_c1,
  &hf_macctrl_cbfc_enbv_c2,
  &hf_macctrl_cbfc_enbv_c3,
  &hf_macctrl_cbfc_enbv_c4,
  &hf_macctrl_cbfc_enbv_c5,
  &hf_macctrl_cbfc_enbv_c6,
  &hf_macctrl_cbfc_enbv_c7,
  NULL
};

static int * const macctrl_cbfc_pause_times_list[] = {
  &hf_macctrl_cbfc_pause_time_c0,
  &hf_macctrl_cbfc_pause_time_c1,
  &hf_macctrl_cbfc_pause_time_c2,
  &hf_macctrl_cbfc_pause_time_c3,
  &hf_macctrl_cbfc_pause_time_c4,
  &hf_macctrl_cbfc_pause_time_c5,
  &hf_macctrl_cbfc_pause_time_c6,
  &hf_macctrl_cbfc_pause_time_c7
};

#define MACCTRL_PAUSE                        0x0001
#define MACCTRL_GATE                         0x0002
#define MACCTRL_REPORT                       0x0003
#define MACCTRL_REGISTER_REQ                 0x0004
#define MACCTRL_REGISTER                     0x0005
#define MACCTRL_REGISTER_ACK                 0x0006
#define MACCTRL_CLASS_BASED_FLOW_CNTRL_PAUSE 0x0101
#define MACCTRL_EXTENSION                    0xFFFE

/* Ultra Ethernet messages behind the extension opcode and the UEC company ID */
#define MACCTRL_CID_UEC                      0xFA7ACB
#define MACCTRL_UE_CC_UPDATE_VC0_15          0x01
#define MACCTRL_UE_CC_UPDATE_VC16_31         0x02
#define MACCTRL_UE_CC_UPDATE_COUNTERS        16
#define MACCTRL_UE_CC_BITS                   20

static const value_string opcode_vals[] = {
  { MACCTRL_PAUSE,                        "Pause" },
  { MACCTRL_GATE,                         "Gate" },
  { MACCTRL_REPORT,                       "Report" },
  { MACCTRL_REGISTER_REQ,                 "Register Req" },
  { MACCTRL_REGISTER,                     "Register" },
  { MACCTRL_REGISTER_ACK,                 "Register Ack" },
  { MACCTRL_CLASS_BASED_FLOW_CNTRL_PAUSE, "Class Based Flow Control [CBFC] Pause" },
  { MACCTRL_EXTENSION,                    "Organization Specific Extension" },
  { 0, NULL }
};

static const value_string ue_msg_type_vals[] = {
  { MACCTRL_UE_CC_UPDATE_VC0_15,  "CC_Update for VC[0:15]" },
  { MACCTRL_UE_CC_UPDATE_VC16_31, "CC_Update for VC[16:31]" },
  { 0, NULL }
};

static const value_string reg_flags_vals[] = {
  { 1, "Register" },
  { 2, "Deregister" },
  { 3, "Ack" },
  { 4, "Nack" },
  { 0, NULL }
};

static const uint8_t dst_addr[] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x01};
static const address macctrl_dst_address = ADDRESS_INIT(AT_ETHER, 6, dst_addr);

/* Ultra Ethernet Credit-Based Flow Control, CC_Update (UE 1.1 Table 5-22): the
 * credits consumed counters (S_VC_CC) of 16 virtual channels, 20 bits each.
 * This is not the Class Based Flow Control of opcode 0x0101.
 */
static void
dissect_macctrl_ue(tvbuff_t *tvb, packet_info *pinfo, proto_tree *macctrl_tree, int offset)
{
  proto_item *ti;
  proto_tree *cc_tree;
  uint32_t    msg_type;
  unsigned    first_vc;
  unsigned    bit_offset;

  ti = proto_tree_add_item_ret_uint(macctrl_tree, hf_macctrl_ue_msg_type, tvb, offset, 1, ENC_BIG_ENDIAN, &msg_type);
  offset += 1;

  switch (msg_type) {

    case MACCTRL_UE_CC_UPDATE_VC0_15:
    case MACCTRL_UE_CC_UPDATE_VC16_31:
      first_vc = (msg_type == MACCTRL_UE_CC_UPDATE_VC0_15) ? 0 : MACCTRL_UE_CC_UPDATE_COUNTERS;
      col_append_fstr(pinfo->cinfo, COL_INFO, ": UE %s", val_to_str_const(msg_type, ue_msg_type_vals, "Unknown"));

      cc_tree = proto_tree_add_subtree(macctrl_tree, tvb, offset,
                                       MACCTRL_UE_CC_UPDATE_COUNTERS * MACCTRL_UE_CC_BITS / 8,
                                       ett_macctrl_ue_cc, NULL, "Credits Consumed");
      bit_offset = offset * 8;
      for (unsigned i = 0; i < MACCTRL_UE_CC_UPDATE_COUNTERS; i++) {
        uint32_t s_vc_cc = tvb_get_bits32(tvb, bit_offset, MACCTRL_UE_CC_BITS, ENC_BIG_ENDIAN);

        proto_tree_add_uint_format(cc_tree, hf_macctrl_ue_s_vc_cc, tvb, bit_offset / 8, 3, s_vc_cc,
                                   "S_VC_CC[%u]: %u", first_vc + i, s_vc_cc);
        bit_offset += MACCTRL_UE_CC_BITS;
      }
      break;

    default:
      expert_add_info(pinfo, ti, &ei_macctrl_ue_msg_type);
      break;
  }
}

static int
dissect_macctrl(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
  proto_item *ti, *opcode_item;
  proto_tree *macctrl_tree = NULL;
  proto_tree *pause_times_tree = NULL;
  uint16_t    opcode;
  uint16_t    pause_time;
  uint32_t    oui;
  int i;
  int offset = 0;

  col_set_str(pinfo->cinfo, COL_PROTOCOL, "MAC CTRL");
  col_clear(pinfo->cinfo, COL_INFO);

  opcode = tvb_get_ntohs(tvb, 0);

  ti = proto_tree_add_item(tree, proto_macctrl, tvb, 0, -1, ENC_NA);
  macctrl_tree = proto_item_add_subtree(ti, ett_macctrl);

  opcode_item = proto_tree_add_uint(macctrl_tree, hf_macctrl_opcode, tvb, offset, 2, opcode);
  offset += 2;
  if ((opcode >= MACCTRL_GATE) && (opcode <= MACCTRL_REGISTER_ACK)) {
    proto_tree_add_item(macctrl_tree, hf_macctrl_timestamp, tvb, offset, 4, ENC_BIG_ENDIAN);
    offset += 4;
  }
  col_set_str(pinfo->cinfo, COL_INFO, val_to_str_const(opcode, opcode_vals, "Unknown"));

  switch (opcode) {

    case MACCTRL_PAUSE:
      if (!addresses_equal(&pinfo->dst, &macctrl_dst_address)) {
        expert_add_info(pinfo, opcode_item, &ei_macctrl_dst_address);
      }

      pause_time = tvb_get_ntohs(tvb, offset);
      col_append_fstr(pinfo->cinfo, COL_INFO, ": pause_time: %u quanta",
                      pause_time);
      proto_tree_add_uint(macctrl_tree, hf_macctrl_pause_time, tvb, offset, 2,
                          pause_time);
      break;

    case MACCTRL_GATE:
      break;

    case MACCTRL_REPORT:
      break;

    case MACCTRL_REGISTER_REQ:
      /* Flags */
      proto_tree_add_item(macctrl_tree, hf_reg_flags, tvb,
                          offset, 1, ENC_BIG_ENDIAN);
      offset++;

      /* Pending Grants */
      proto_tree_add_item(macctrl_tree, hf_reg_req_grants, tvb,
                          offset, 1, ENC_BIG_ENDIAN);
      break;

    case MACCTRL_REGISTER:

      /* Assigned Port */
      proto_tree_add_item(macctrl_tree, hf_reg_port, tvb,
                          offset, 2, ENC_BIG_ENDIAN);
      offset += 2;

      /* Flags */
      proto_tree_add_item(macctrl_tree, hf_reg_flags, tvb,
                          offset, 1, ENC_BIG_ENDIAN);
      offset++;

      /* Synch Time */
      proto_tree_add_item(macctrl_tree, hf_reg_time, tvb,
                          offset, 2, ENC_BIG_ENDIAN);
      offset += 2;

      /* Echoed Pending Grants */
      proto_tree_add_item(macctrl_tree, hf_reg_grants, tvb,
                          offset, 1, ENC_BIG_ENDIAN);
      break;

    case MACCTRL_REGISTER_ACK:

      /* Flags */
      proto_tree_add_item(macctrl_tree, hf_reg_flags, tvb,
                          offset, 1, ENC_BIG_ENDIAN);
      offset++;

      /* Echoed Assigned Port */
      proto_tree_add_item(macctrl_tree, hf_reg_ack_port, tvb,
                          offset, 2, ENC_BIG_ENDIAN);
      offset += 2;

      /* Echoed Synch Time */
      proto_tree_add_item(macctrl_tree, hf_reg_ack_time, tvb,
                          offset, 2, ENC_BIG_ENDIAN);
      break;

    case MACCTRL_CLASS_BASED_FLOW_CNTRL_PAUSE:
      if (!addresses_equal(&pinfo->dst, &macctrl_dst_address)) {
        expert_add_info(pinfo, opcode_item, &ei_macctrl_dst_address);
      }

      ti = proto_tree_add_bitmask(macctrl_tree, tvb, offset, hf_macctrl_cbfc_enbv,
                             ett_macctrl_cbfc_enbv, macctrl_cbfc_enbv_list, ENC_BIG_ENDIAN);
      if (tvb_get_uint8(tvb, offset) != 0) {
        expert_add_info(pinfo, ti, &ei_macctrl_cbfc_enbv);
      }
      offset += 2;

      pause_times_tree = proto_tree_add_subtree(macctrl_tree, tvb, offset, 8*2, ett_macctrl_cbfc_pause_times, NULL, "CBFC Class Pause Times");

      for (i=0; i<8; i++) {
        proto_tree_add_item(pause_times_tree, *macctrl_cbfc_pause_times_list[i], tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
      }
      break;

    case MACCTRL_EXTENSION:
      /* IEEE Std 802.3 Annex 31C: an OUI or CID, then what its owner defines */
      proto_tree_add_item_ret_uint(macctrl_tree, hf_macctrl_ext_oui, tvb, offset, 3, ENC_BIG_ENDIAN, &oui);
      offset += 3;

      if (oui == MACCTRL_CID_UEC) {
        dissect_macctrl_ue(tvb, pinfo, macctrl_tree, offset);
      } else {
        proto_tree_add_item(macctrl_tree, hf_macctrl_ext_data, tvb, offset, -1, ENC_NA);
      }
      break;

    default:
      expert_add_info(pinfo, opcode_item, &ei_macctrl_opcode);
     break;
  }
  return tvb_captured_length(tvb);
}

void
proto_register_macctrl(void)
{
  static hf_register_info hf[] = {
    { &hf_macctrl_opcode,
      { "Opcode", "macc.opcode", FT_UINT16, BASE_HEX,
        VALS(opcode_vals), 0x0, "MAC Control Opcode", HFILL}},

    { &hf_macctrl_timestamp,
      { "Timestamp", "macc.timestamp", FT_UINT32, BASE_DEC,
        NULL, 0x0, "MAC Control Timestamp", HFILL }},

    { &hf_macctrl_pause_time,
      { "pause_time", "macc.pause_time", FT_UINT16, BASE_DEC,
        NULL, 0x0, "MAC control PAUSE frame pause_time", HFILL }},

    { &hf_macctrl_cbfc_enbv,
      { "CBFC Class Enable Vector", "macc.cbfc.enbv", FT_UINT16, BASE_HEX,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c0,
      { "C0", "macc.cbfc.enbv.c0", FT_BOOLEAN, 16,
        NULL, 0x0001, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c1,
      { "C1", "macc.cbfc.enbv.c1", FT_BOOLEAN, 16,
        NULL, 0x0002, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c2,
      { "C2", "macc.cbfc.enbv.c2", FT_BOOLEAN, 16,
        NULL, 0x0004, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c3,
      { "C3", "macc.cbfc.enbv.c3", FT_BOOLEAN, 16,
        NULL, 0x0008, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c4,
      { "C4", "macc.cbfc.enbv.c4", FT_BOOLEAN, 16,
        NULL, 0x0010, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c5,
      { "C5", "macc.cbfc.enbv.c5", FT_BOOLEAN, 16,
        NULL, 0x0020, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c6,
      { "C6", "macc.cbfc.enbv.c6", FT_BOOLEAN, 16,
        NULL, 0x0040, NULL, HFILL }},

    { &hf_macctrl_cbfc_enbv_c7,
      { "C7", "macc.cbfc.enbv.c7", FT_BOOLEAN, 16,
        NULL, 0x0080, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c0,
      { "C0", "macc.cbfc.pause_time.c0", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c1,
      { "C1", "macc.cbfc.pause_time.c1", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c2,
      { "C2", "macc.cbfc.pause_time.c2", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c3,
      { "C3", "macc.cbfc.pause_time.c3", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c4,
      { "C4", "macc.cbfc.pause_time.c4", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c5,
      { "C5", "macc.cbfc.pause_time.c5", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c6,
      { "C6", "macc.cbfc.pause_time.c6", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_cbfc_pause_time_c7,
      { "C7", "macc.cbfc.pause_time.c7", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_ext_oui,
      { "Organization", "macc.ext.oui", FT_UINT24, BASE_OUI,
        NULL, 0x0, "OUI or CID of the organization that defines the rest of the frame", HFILL }},

    { &hf_macctrl_ext_data,
      { "Organization Specific Data", "macc.ext.data", FT_BYTES, BASE_NONE,
        NULL, 0x0, NULL, HFILL }},

    { &hf_macctrl_ue_msg_type,
      { "UE Message Type", "macc.ue.msg_type", FT_UINT8, BASE_HEX,
        VALS(ue_msg_type_vals), 0x0, "Ultra Ethernet message type", HFILL }},

    { &hf_macctrl_ue_s_vc_cc,
      { "S_VC_CC", "macc.ue.s_vc_cc", FT_UINT32, BASE_DEC,
        NULL, 0x0, "Credits consumed counter of a virtual channel at the sender", HFILL }},

    { &hf_reg_flags,
      { "Flags", "macc.reg.flags", FT_UINT8, BASE_HEX,
        VALS(reg_flags_vals), 0x0, NULL, HFILL }},

    { &hf_reg_req_grants,
      { "Pending Grants", "macc.regreq.grants", FT_UINT8, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_reg_grants,
      { "Echoed Pending Grants", "macc.reg.grants", FT_UINT8, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_reg_port,
      { "Assigned Port (LLID)", "macc.reg.assignedport", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_reg_ack_port,
      { "Echoed Assigned Port (LLID)", "macc.regack.assignedport", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_reg_time,
      { "Sync Time", "macc.reg.synctime", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }},

    { &hf_reg_ack_time,
      { "Echoed Sync Time", "macc.regack.synctime", FT_UINT16, BASE_DEC,
        NULL, 0x0, NULL, HFILL }}
  };

  static int *ett[] = {
        &ett_macctrl,
        &ett_macctrl_cbfc_enbv,
        &ett_macctrl_cbfc_pause_times,
        &ett_macctrl_ue_cc
  };

  static ei_register_info ei[] = {
      { &ei_macctrl_opcode, { "macc.opcode.unknown", PI_PROTOCOL, PI_WARN, "Unknown opcode", EXPFILL }},
      { &ei_macctrl_cbfc_enbv, { "macc.cbfc.enbv.not_zero", PI_PROTOCOL, PI_WARN, "8 MSbs of ENBV must be 0", EXPFILL }},
      { &ei_macctrl_dst_address, { "macc.dst_address_invalid", PI_PROTOCOL, PI_WARN, "Destination address must be 01-80-C2-00-00-01", EXPFILL }},
      { &ei_macctrl_ue_msg_type, { "macc.ue.msg_type.reserved", PI_PROTOCOL, PI_WARN, "Reserved UE message type", EXPFILL }},
  };

  expert_module_t* expert_macctrl;

  proto_macctrl = proto_register_protocol("MAC Control", "MACC", "macc");
  proto_register_field_array(proto_macctrl, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_macctrl = expert_register_protocol(proto_macctrl);
  expert_register_field_array(expert_macctrl, ei, array_length(ei));

  macctrl_handle = register_dissector("macc", dissect_macctrl, proto_macctrl);
}

void
proto_reg_handoff_macctrl(void)
{
  dissector_add_uint("ethertype", ETHERTYPE_MAC_CONTROL, macctrl_handle);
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
