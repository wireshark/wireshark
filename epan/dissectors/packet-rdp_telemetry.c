/* packet-rdp_telemetry.c
 * RDP Telemetry Virtual Channel Extension [MS-RDPET]
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-rdpet/
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/expert.h>
#include <epan/packet.h>
#include <epan/unit_strings.h>

void proto_register_rdp_telemetry(void);

#define RDP_TELEMETRY_PDU      0x01
#define RDP_TELEMETRY_PDU_SIZE 18

static int proto_rdp_telemetry;
static int hf_telemetry_id;
static int hf_telemetry_length;
static int hf_telemetry_prompt;
static int hf_telemetry_prompt_done;
static int hf_telemetry_graphics_opened;
static int hf_telemetry_first_graphics;
static int hf_telemetry_data;
static int ett_telemetry;
static expert_field ei_telemetry_length;
static expert_field ei_telemetry_unknown_id;

/* [MS-RDPET] 2.2.1 RDP_TELEMETRY_PDU */
static int
dissect_rdp_telemetry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *parent_tree, void *data _U_)
{
    uint32_t id, length, first_graphics;
    unsigned reported = tvb_reported_length(tvb);
    proto_item *item = proto_tree_add_item(proto_tree_get_root(parent_tree), proto_rdp_telemetry, tvb, 0, -1, ENC_NA);
    proto_tree *tree = proto_item_add_subtree(item, ett_telemetry);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "RDPET");
    if (reported < 2) {
        expert_add_info_format(pinfo, item, &ei_telemetry_length, "Telemetry header requires 2 bytes, found %u", reported);
        return tvb_captured_length(tvb);
    }

    proto_item *id_item = proto_tree_add_item_ret_uint(tree, hf_telemetry_id, tvb, 0, 1, ENC_NA, &id);
    proto_item *len_item = proto_tree_add_item_ret_uint(tree, hf_telemetry_length, tvb, 1, 1, ENC_NA, &length);
    if (id != RDP_TELEMETRY_PDU) {
        expert_add_info_format(pinfo, id_item, &ei_telemetry_unknown_id, "Unknown Telemetry PDU ID 0x%02x", id);
        proto_tree_add_item(tree, hf_telemetry_data, tvb, 2, -1, ENC_NA);
        return tvb_captured_length(tvb);
    }
    if (length != RDP_TELEMETRY_PDU_SIZE || reported != length) {
        expert_add_info_format(pinfo, len_item, &ei_telemetry_length,
                               "Telemetry PDU requires %u bytes, declared %u, received %u",
                               RDP_TELEMETRY_PDU_SIZE, length, reported);
        return tvb_captured_length(tvb);
    }

    /* All four times are relative to the start of the connection. */
    proto_tree_add_item(tree, hf_telemetry_prompt, tvb, 2, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(tree, hf_telemetry_prompt_done, tvb, 6, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(tree, hf_telemetry_graphics_opened, tvb, 10, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item_ret_uint(tree, hf_telemetry_first_graphics, tvb, 14, 4, ENC_LITTLE_ENDIAN, &first_graphics);
    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "First graphics after %u ms", first_graphics);
    return tvb_captured_length(tvb);
}

void
proto_register_rdp_telemetry(void)
{
    static hf_register_info hf[] = {
        { &hf_telemetry_id,
          { "PDU ID", "rdp_telemetry.id",
            FT_UINT8, BASE_HEX, NULL, 0x0, NULL, HFILL } },
        { &hf_telemetry_length,
          { "PDU Length", "rdp_telemetry.length",
            FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_telemetry_prompt,
          { "Credentials Prompt Shown", "rdp_telemetry.prompt",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds), 0x0,
            "Time since connection start, or zero if no prompt was shown", HFILL } },
        { &hf_telemetry_prompt_done,
          { "Credentials Provided", "rdp_telemetry.prompt_done",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds), 0x0,
            "Time since connection start, or zero if no prompt was shown", HFILL } },
        { &hf_telemetry_graphics_opened,
          { "Graphics Channel Opened", "rdp_telemetry.graphics_opened",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds), 0x0,
            "Time since connection start", HFILL } },
        { &hf_telemetry_first_graphics,
          { "First Graphics Message Received", "rdp_telemetry.first_graphics",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds), 0x0,
            "Time since connection start", HFILL } },
        { &hf_telemetry_data,
          { "Data", "rdp_telemetry.data",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
    };
    static int *ett[] = {
        &ett_telemetry
    };
    static ei_register_info ei[] = {
        { &ei_telemetry_length,
          { "rdp_telemetry.invalid_length", PI_MALFORMED, PI_ERROR, "Invalid Telemetry PDU length", EXPFILL } },
        { &ei_telemetry_unknown_id,
          { "rdp_telemetry.unknown_id", PI_UNDECODED, PI_WARN, "Unknown Telemetry PDU ID", EXPFILL } },
    };

    proto_rdp_telemetry = proto_register_protocol("RDP Telemetry Virtual Channel Extension", "RDPET", "rdp_telemetry");
    proto_register_field_array(proto_rdp_telemetry, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_module_t *expert_telemetry = expert_register_protocol(proto_rdp_telemetry);
    expert_register_field_array(expert_telemetry, ei, array_length(ei));

    register_dissector("rdp_telemetry", dissect_rdp_telemetry, proto_rdp_telemetry);
}
