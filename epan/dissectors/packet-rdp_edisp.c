/* packet-rdp_edisp.c
 * RDP Display Control Virtual Channel Extension [MS-RDPEDISP]
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-rdpedisp/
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

void proto_register_rdp_edisp(void);

#define DISPLAYCONTROL_PDU_TYPE_MONITOR_LAYOUT 0x00000002
#define DISPLAYCONTROL_PDU_TYPE_CAPS           0x00000005
#define MONITOR_LAYOUT_SIZE                    40

static int proto_rdp_edisp;

static int hf_edisp_type;
static int hf_edisp_length;
static int hf_edisp_max_monitors;
static int hf_edisp_area_factor_a;
static int hf_edisp_area_factor_b;
static int hf_edisp_layout_size;
static int hf_edisp_num_monitors;
static int hf_edisp_flags;
static int hf_edisp_primary;
static int hf_edisp_left;
static int hf_edisp_top;
static int hf_edisp_width;
static int hf_edisp_height;
static int hf_edisp_physical_width;
static int hf_edisp_physical_height;
static int hf_edisp_orientation;
static int hf_edisp_desktop_scale;
static int hf_edisp_device_scale;
static int hf_edisp_data;

static int ett_edisp;
static int ett_edisp_monitor;
static int ett_edisp_flags;

static expert_field ei_edisp_length;
static expert_field ei_edisp_layout_size;
static expert_field ei_edisp_num_monitors;

static const value_string edisp_type_vals[] = {
    { DISPLAYCONTROL_PDU_TYPE_MONITOR_LAYOUT, "Monitor Layout" },
    { DISPLAYCONTROL_PDU_TYPE_CAPS,           "Capabilities" },
    { 0, NULL }
};

static const value_string edisp_orientation_vals[] = {
    {   0, "Landscape" },
    {  90, "Portrait" },
    { 180, "Landscape (flipped)" },
    { 270, "Portrait (flipped)" },
    { 0, NULL }
};

/* [MS-RDPEDISP] 2.2.2.2.1 DISPLAYCONTROL_MONITOR_LAYOUT */
static void
dissect_edisp_monitor(tvbuff_t *tvb, proto_tree *tree, unsigned offset, unsigned number)
{
    static int * const flags[] = {
        &hf_edisp_primary,
        NULL
    };
    proto_item *item;
    int32_t left, top;
    uint32_t width, height;
    proto_tree *monitor = proto_tree_add_subtree_format(tree, tvb, offset, MONITOR_LAYOUT_SIZE,
                                                       ett_edisp_monitor, &item, "Monitor %u", number);

    proto_tree_add_bitmask(monitor, tvb, offset, hf_edisp_flags, ett_edisp_flags, flags, ENC_LITTLE_ENDIAN);
    proto_tree_add_item_ret_int(monitor, hf_edisp_left, tvb, offset + 4, 4, ENC_LITTLE_ENDIAN, &left);
    proto_tree_add_item_ret_int(monitor, hf_edisp_top, tvb, offset + 8, 4, ENC_LITTLE_ENDIAN, &top);
    proto_tree_add_item_ret_uint(monitor, hf_edisp_width, tvb, offset + 12, 4, ENC_LITTLE_ENDIAN, &width);
    proto_tree_add_item_ret_uint(monitor, hf_edisp_height, tvb, offset + 16, 4, ENC_LITTLE_ENDIAN, &height);
    proto_item_append_text(item, ": %u x %u at (%d, %d)", width, height, left, top);
    proto_tree_add_item(monitor, hf_edisp_physical_width, tvb, offset + 20, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(monitor, hf_edisp_physical_height, tvb, offset + 24, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(monitor, hf_edisp_orientation, tvb, offset + 28, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(monitor, hf_edisp_desktop_scale, tvb, offset + 32, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(monitor, hf_edisp_device_scale, tvb, offset + 36, 4, ENC_LITTLE_ENDIAN);
}

static int
dissect_rdp_edisp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *parent_tree, void *data _U_)
{
    uint32_t type, length;
    unsigned reported = tvb_reported_length(tvb);
    proto_item *item = proto_tree_add_item(proto_tree_get_root(parent_tree), proto_rdp_edisp, tvb, 0, -1, ENC_NA);
    proto_tree *tree = proto_item_add_subtree(item, ett_edisp);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "RDPEDISP");
    if (reported < 8) {
        expert_add_info_format(pinfo, item, &ei_edisp_length, "Display Control header requires 8 bytes, found %u", reported);
        return tvb_captured_length(tvb);
    }

    proto_tree_add_item_ret_uint(tree, hf_edisp_type, tvb, 0, 4, ENC_LITTLE_ENDIAN, &type);
    proto_item *len_item = proto_tree_add_item_ret_uint(tree, hf_edisp_length, tvb, 4, 4, ENC_LITTLE_ENDIAN, &length);
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", val_to_str_const(type, edisp_type_vals, "Unknown Display Control PDU"));

    /* DRDYNVC delivers a complete message. Length includes the common header. */
    if (length != reported) {
        expert_add_info_format(pinfo, len_item, &ei_edisp_length, "PDU length %u does not match message length %u", length, reported);
        return tvb_captured_length(tvb);
    }

    switch (type) {
    case DISPLAYCONTROL_PDU_TYPE_CAPS:
        if (length != 20) {
            expert_add_info_format(pinfo, len_item, &ei_edisp_length, "Capabilities PDU length is %u, expected 20", length);
            break;
        }
        proto_tree_add_item(tree, hf_edisp_max_monitors, tvb, 8, 4, ENC_LITTLE_ENDIAN);
        proto_tree_add_item(tree, hf_edisp_area_factor_a, tvb, 12, 4, ENC_LITTLE_ENDIAN);
        proto_tree_add_item(tree, hf_edisp_area_factor_b, tvb, 16, 4, ENC_LITTLE_ENDIAN);
        break;

    case DISPLAYCONTROL_PDU_TYPE_MONITOR_LAYOUT: {
        uint32_t size, count;
        if (length < 16) {
            expert_add_info_format(pinfo, len_item, &ei_edisp_length, "Monitor Layout PDU length is %u, expected at least 16", length);
            break;
        }
        proto_item *size_item = proto_tree_add_item_ret_uint(tree, hf_edisp_layout_size, tvb, 8, 4, ENC_LITTLE_ENDIAN, &size);
        proto_item *count_item = proto_tree_add_item_ret_uint(tree, hf_edisp_num_monitors, tvb, 12, 4, ENC_LITTLE_ENDIAN, &count);
        if (size != MONITOR_LAYOUT_SIZE) {
            expert_add_info_format(pinfo, size_item, &ei_edisp_layout_size, "Monitor layout size is %u, expected %u", size, MONITOR_LAYOUT_SIZE);
            break;
        }

        /* Check the array against the payload without multiplying an untrusted count. */
        if ((length - 16) % MONITOR_LAYOUT_SIZE != 0 || count != (length - 16) / MONITOR_LAYOUT_SIZE) {
            expert_add_info_format(pinfo, count_item, &ei_edisp_num_monitors,
                                   "Monitor count %u does not match %u bytes of monitor data", count, length - 16);
            break;
        }
        for (unsigned i = 0; i < count; i++) {
            dissect_edisp_monitor(tvb, tree, 16 + i * MONITOR_LAYOUT_SIZE, i + 1);
        }
        break;
    }

    default:
        proto_tree_add_item(tree, hf_edisp_data, tvb, 8, -1, ENC_NA);
        break;
    }
    return tvb_captured_length(tvb);
}

void
proto_register_rdp_edisp(void)
{
    static hf_register_info hf[] = {
        { &hf_edisp_type,
          { "PDU Type", "rdp_edisp.type",
            FT_UINT32, BASE_HEX, VALS(edisp_type_vals), 0x0, NULL, HFILL } },
        { &hf_edisp_length,
          { "PDU Length", "rdp_edisp.length",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_max_monitors,
          { "Maximum Number of Monitors", "rdp_edisp.max_monitors",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_area_factor_a,
          { "Maximum Monitor Area Factor A", "rdp_edisp.area_factor_a",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_area_factor_b,
          { "Maximum Monitor Area Factor B", "rdp_edisp.area_factor_b",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_layout_size,
          { "Monitor Layout Size", "rdp_edisp.layout_size",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_num_monitors,
          { "Number of Monitors", "rdp_edisp.num_monitors",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_flags,
          { "Monitor Flags", "rdp_edisp.monitor.flags",
            FT_UINT32, BASE_HEX, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_primary,
          { "Primary Monitor", "rdp_edisp.monitor.primary",
            FT_BOOLEAN, 32, NULL, 0x00000001, NULL, HFILL } },
        { &hf_edisp_left,
          { "Left", "rdp_edisp.monitor.left",
            FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_top,
          { "Top", "rdp_edisp.monitor.top",
            FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_width,
          { "Width (pixels)", "rdp_edisp.monitor.width",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_height,
          { "Height (pixels)", "rdp_edisp.monitor.height",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_edisp_physical_width,
          { "Physical Width", "rdp_edisp.monitor.physical_width",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_millimeters), 0x0, NULL, HFILL } },
        { &hf_edisp_physical_height,
          { "Physical Height", "rdp_edisp.monitor.physical_height",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_millimeters), 0x0, NULL, HFILL } },
        { &hf_edisp_orientation,
          { "Orientation", "rdp_edisp.monitor.orientation",
            FT_UINT32, BASE_DEC, VALS(edisp_orientation_vals), 0x0, NULL, HFILL } },
        { &hf_edisp_desktop_scale,
          { "Desktop Scale Factor", "rdp_edisp.monitor.desktop_scale",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_percent), 0x0, NULL, HFILL } },
        { &hf_edisp_device_scale,
          { "Device Scale Factor", "rdp_edisp.monitor.device_scale",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_percent), 0x0, NULL, HFILL } },
        { &hf_edisp_data,
          { "Data", "rdp_edisp.data",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
    };
    static int *ett[] = {
        &ett_edisp,
        &ett_edisp_monitor,
        &ett_edisp_flags
    };
    static ei_register_info ei[] = {
        { &ei_edisp_length,
          { "rdp_edisp.invalid_length", PI_MALFORMED, PI_ERROR, "Invalid Display Control PDU length", EXPFILL } },
        { &ei_edisp_layout_size,
          { "rdp_edisp.invalid_layout_size", PI_MALFORMED, PI_ERROR, "Invalid monitor layout size", EXPFILL } },
        { &ei_edisp_num_monitors,
          { "rdp_edisp.invalid_num_monitors", PI_MALFORMED, PI_ERROR, "Invalid monitor count", EXPFILL } },
    };

    proto_rdp_edisp = proto_register_protocol("RDP Display Control Virtual Channel Extension", "RDPEDISP", "rdp_edisp");
    proto_register_field_array(proto_rdp_edisp, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_module_t *expert_edisp = expert_register_protocol(proto_rdp_edisp);
    expert_register_field_array(expert_edisp, ei, array_length(ei));

    register_dissector("rdp_edisp", dissect_rdp_edisp, proto_rdp_edisp);
}
