/* packet-dect-nr-ota.c
 * Routines for DECT NR+ Over the Air Software Update (OTA) dissection
 * ETSI TS 103 874-4 V2.1.1
 * Copyright 2026 DSR Corporation, http://dsr-wireless.com/
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * The OTA profile uses CVG EndPoint 0x8007 (TS 103 874-4, Annex A.1) for:
 *   - the OTA management messages (clause 6), carried as CVG SDUs;
 *   - the OTA Control Element (Annex A.2), carried as a CDC Data Item
 *     in the CDD Configuration Data Content PDU (TS 103 636-5, Annex C),
 *     through the "dect_nr.cdd_ep" dissector table.
 * All multi-octet fields are big-endian (clause 4.4).
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>

#define OTA_EP 0x8007

void proto_register_dect_nr_ota(void);
void proto_reg_handoff_dect_nr_ota(void);

static int proto_dect_nr_ota;

/* Messages, clause 6 */
static int hf_ota_msg_id;
static int hf_ota_version;
static int hf_ota_process_id;
static int hf_ota_image_id;
static int hf_ota_length;
static int hf_ota_offset;
static int hf_ota_error_cause;
static int hf_ota_data;

/* OTA File header, clause 4.2 */
static int hf_ota_file_hdr;
static int hf_ota_file_version;
static int hf_ota_file_length;
static int hf_ota_file_image_id;
static int hf_ota_file_vendor_id_type;
static int hf_ota_file_vendor_ep;
static int hf_ota_file_vendor_uuid;
static int hf_ota_file_vendor_eui64;
static int hf_ota_file_vendor_id;

/* OTA Control Element, Annex A.2 */
static int hf_ota_ctrl;
static int hf_ota_ctrl_process_id;
static int hf_ota_ctrl_image_id;
static int hf_ota_ctrl_length;
static int hf_ota_ctrl_action;
static int hf_ota_ctrl_delay_unit;
static int hf_ota_ctrl_delay;
static int hf_ota_ctrl_ext;
static int hf_ota_ctrl_ext_ep;
static int hf_ota_ctrl_ext_reserved;
static int hf_ota_ctrl_vendor_ep;
static int hf_ota_ctrl_unknown;

static int ett_dect_nr_ota;
static int ett_dect_nr_ota_file_hdr;
static int ett_dect_nr_ota_ctrl;
static int ett_dect_nr_ota_ctrl_ext;

static expert_field ei_ota_unknown_msg;
static expert_field ei_ota_short;
static expert_field ei_ota_trailing_data;

static dissector_handle_t ota_msg_handle;
static dissector_handle_t ota_ctrl_handle;

enum {
    OTA_MSG_IMAGE_AVAILABLE = 0, /* 6.2 */
    OTA_MSG_START_TRANSFER  = 1, /* 6.3 */
    OTA_MSG_FIRST_BLOCK     = 2, /* 6.4 */
    OTA_MSG_BLOCK_FAILURE   = 3, /* 6.5 */
    OTA_MSG_BLOCK_REQUEST   = 4, /* 6.6 */
    OTA_MSG_BLOCK_TRANSFER  = 5, /* 6.7 */
    OTA_MSG_BLOCK_COMPLETED = 6, /* 6.8 */
};

static const value_string ota_msg_id_vals[] = {
    { OTA_MSG_IMAGE_AVAILABLE, "Software Image Available" },
    { OTA_MSG_START_TRANSFER,  "Start Transfer" },
    { OTA_MSG_FIRST_BLOCK,     "First Block Transfer" },
    { OTA_MSG_BLOCK_FAILURE,   "Block Transfer Failure" },
    { OTA_MSG_BLOCK_REQUEST,   "Block Request" },
    { OTA_MSG_BLOCK_TRANSFER,  "Block Transfer" },
    { OTA_MSG_BLOCK_COMPLETED, "Block Transfer Completed" },
    { 0, NULL }
};

/* Table 6.5-2 */
static const value_string ota_error_cause_vals[] = {
    { 0, "FT side high load detected" },
    { 1, "General error; Process is aborted" },
    { 0, NULL }
};

/* Table 4.2-2 */
static const value_string ota_vendor_id_type_vals[] = {
    { 0, "Reserved" },
    { 1, "EndPoint (EP)" },
    { 2, "UUID" },
    { 3, "EUI-64" },
    { 0, NULL }
};

/* Table A.2-1 */
static const value_string ota_action_vals[] = {
    { 0, "No action allowed" },
    { 1, "Software Image distribution allowed" },
    { 2, "Software Image distribution and processing allowed" },
    { 3, "Software Image distribution and processing allowed after process delay" },
    { 0, NULL }
};

static const value_string ota_delay_unit_vals[] = {
    { 0, "Reserved" },
    { 1, "Minutes" },
    { 2, "Hours" },
    { 3, "Days" },
    { 0, NULL }
};

/*
 * Table A.2-2. Bit 0 is the bit transmitted first (clause 4.4), that is the
 * MSB of the octet. The spec does not say this explicitly for this field.
 */
#define OTA_EXT_ENDPOINT 0x80
#define OTA_EXT_RESERVED 0x7F

/* Fixed part length of each message, clause 6 */
static unsigned
ota_msg_min_len(uint32_t msg_id)
{
    switch (msg_id) {
    case OTA_MSG_IMAGE_AVAILABLE:
    case OTA_MSG_BLOCK_COMPLETED:
        return 3;
    case OTA_MSG_START_TRANSFER:
        return 5;
    case OTA_MSG_BLOCK_FAILURE:
        return 6;
    case OTA_MSG_FIRST_BLOCK:
    case OTA_MSG_BLOCK_REQUEST:
    case OTA_MSG_BLOCK_TRANSFER:
        return 9;
    default:
        return 2;
    }
}

/* 4.2 OTA File header, at the start of the software image (First Block Transfer) */
static unsigned
dissect_ota_file_header(tvbuff_t *tvb, unsigned offset, packet_info *pinfo, proto_tree *tree)
{
    unsigned start = offset;
    uint32_t vid_type;
    unsigned vid_len;

    if (tvb_reported_length_remaining(tvb, offset) < 8)
        return offset;

    proto_item *ti = proto_tree_add_item(tree, hf_ota_file_hdr, tvb, offset, -1, ENC_NA);
    proto_tree *hdr_tree = proto_item_add_subtree(ti, ett_dect_nr_ota_file_hdr);

    proto_tree_add_item(hdr_tree, hf_ota_file_version, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset += 1;
    proto_tree_add_item(hdr_tree, hf_ota_file_length, tvb, offset, 4, ENC_BIG_ENDIAN);
    offset += 4;
    proto_tree_add_item(hdr_tree, hf_ota_file_image_id, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
    proto_tree_add_item_ret_uint(hdr_tree, hf_ota_file_vendor_id_type, tvb, offset, 1, ENC_BIG_ENDIAN, &vid_type);
    offset += 1;

    switch (vid_type) {
    case 1:
        vid_len = 2;
        break;
    case 2:
        vid_len = 16;
        break;
    case 3:
        vid_len = 8;
        break;
    default:
        /* Reserved type: the Vendor ID length is unknown, so the image start is unknown too. */
        proto_item_set_len(ti, offset - start);
        return offset;
    }

    if ((unsigned)tvb_reported_length_remaining(tvb, offset) < vid_len) {
        proto_tree_add_expert_remaining(hdr_tree, pinfo, &ei_ota_short, tvb, offset);
        proto_item_set_len(ti, tvb_reported_length(tvb) - start);
        return tvb_reported_length(tvb);
    }

    switch (vid_type) {
    case 1:
        proto_tree_add_item(hdr_tree, hf_ota_file_vendor_ep, tvb, offset, 2, ENC_BIG_ENDIAN);
        break;
    case 2:
        proto_tree_add_item(hdr_tree, hf_ota_file_vendor_uuid, tvb, offset, 16, ENC_BIG_ENDIAN);
        break;
    case 3:
        proto_tree_add_item(hdr_tree, hf_ota_file_vendor_eui64, tvb, offset, 8, ENC_BIG_ENDIAN);
        break;
    default:
        proto_tree_add_item(hdr_tree, hf_ota_file_vendor_id, tvb, offset, vid_len, ENC_NA);
        break;
    }
    offset += vid_len;

    proto_item_set_len(ti, offset - start);
    return offset;
}

/* Clause 6: OTA management messages */
static int
dissect_ota_msg(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    unsigned offset = 0;
    unsigned len = tvb_reported_length(tvb);
    uint32_t msg_id, proc_id = 0, image_id = 0, value = 0;
    const char *msg_str;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "OTA");
    col_clear(pinfo->cinfo, COL_INFO);

    proto_item *ti = proto_tree_add_item(tree, proto_dect_nr_ota, tvb, 0, -1, ENC_NA);
    proto_tree *ota_tree = proto_item_add_subtree(ti, ett_dect_nr_ota);

    proto_item *id_ti = proto_tree_add_item_ret_uint(ota_tree, hf_ota_msg_id, tvb, offset, 1, ENC_BIG_ENDIAN, &msg_id);
    offset += 1;

    msg_str = val_to_str_const(msg_id, ota_msg_id_vals, "Unknown");
    proto_item_append_text(ti, ", %s", msg_str);
    col_add_str(pinfo->cinfo, COL_INFO, msg_str);

    if (try_val_to_str(msg_id, ota_msg_id_vals) == NULL) {
        expert_add_info(pinfo, id_ti, &ei_ota_unknown_msg);
        proto_tree_add_item(ota_tree, hf_ota_data, tvb, offset, -1, ENC_NA);
        return tvb_captured_length(tvb);
    }

    if (len < ota_msg_min_len(msg_id)) {
        proto_tree_add_expert_remaining(ota_tree, pinfo, &ei_ota_short, tvb, 0);
        return tvb_captured_length(tvb);
    }

    proto_tree_add_item(ota_tree, hf_ota_version, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset += 1;
    proto_tree_add_item_ret_uint(ota_tree, hf_ota_process_id, tvb, offset, 1, ENC_BIG_ENDIAN, &proc_id);
    offset += 1;
    col_append_fstr(pinfo->cinfo, COL_INFO, ", Process %u", proc_id);

    if (msg_id != OTA_MSG_IMAGE_AVAILABLE && msg_id != OTA_MSG_BLOCK_COMPLETED) {
        proto_tree_add_item_ret_uint(ota_tree, hf_ota_image_id, tvb, offset, 2, ENC_BIG_ENDIAN, &image_id);
        offset += 2;
        col_append_fstr(pinfo->cinfo, COL_INFO, ", Image 0x%04x", image_id);
    }

    switch (msg_id) {
    case OTA_MSG_FIRST_BLOCK:
        proto_tree_add_item_ret_uint(ota_tree, hf_ota_length, tvb, offset, 4, ENC_BIG_ENDIAN, &value);
        offset += 4;
        col_append_fstr(pinfo->cinfo, COL_INFO, ", Length %u, %u data bytes", value, len - offset);
        /* The first block starts at image offset 0, so it begins with the OTA File header. */
        offset = dissect_ota_file_header(tvb, offset, pinfo, ota_tree);
        if (offset < len)
            proto_tree_add_item(ota_tree, hf_ota_data, tvb, offset, -1, ENC_NA);
        offset = len;
        break;

    case OTA_MSG_BLOCK_FAILURE:
        proto_tree_add_item_ret_uint(ota_tree, hf_ota_error_cause, tvb, offset, 1, ENC_BIG_ENDIAN, &value);
        offset += 1;
        col_append_fstr(pinfo->cinfo, COL_INFO, ", %s",
                        val_to_str_const(value, ota_error_cause_vals, "Reserved"));
        break;

    case OTA_MSG_BLOCK_REQUEST:
        proto_tree_add_item_ret_uint(ota_tree, hf_ota_offset, tvb, offset, 4, ENC_BIG_ENDIAN, &value);
        offset += 4;
        col_append_fstr(pinfo->cinfo, COL_INFO, ", Offset %u", value);
        break;

    case OTA_MSG_BLOCK_TRANSFER:
        proto_tree_add_item_ret_uint(ota_tree, hf_ota_offset, tvb, offset, 4, ENC_BIG_ENDIAN, &value);
        offset += 4;
        col_append_fstr(pinfo->cinfo, COL_INFO, ", Offset %u, %u data bytes", value, len - offset);
        if (offset < len)
            proto_tree_add_item(ota_tree, hf_ota_data, tvb, offset, -1, ENC_NA);
        offset = len;
        break;

    default:
        break;
    }

    if (offset < len)
        proto_tree_add_expert_remaining(ota_tree, pinfo, &ei_ota_trailing_data, tvb, offset);

    return tvb_captured_length(tvb);
}

/* Annex A.2: OTA Control Element, payload of the CDC Data Item with EP 0x8007 */
static int
dissect_ota_ctrl(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    unsigned offset = 0;
    unsigned len = tvb_reported_length(tvb);
    uint32_t proc_id, action, ext;

    static int * const ext_fields[] = {
        &hf_ota_ctrl_ext_ep,
        &hf_ota_ctrl_ext_reserved,
        NULL
    };

    proto_item *ti = proto_tree_add_item(tree, hf_ota_ctrl, tvb, 0, -1, ENC_NA);
    proto_tree *ctrl_tree = proto_item_add_subtree(ti, ett_dect_nr_ota_ctrl);

    if (len < 10) {
        proto_tree_add_expert_remaining(ctrl_tree, pinfo, &ei_ota_short, tvb, 0);
        return tvb_captured_length(tvb);
    }

    proto_tree_add_item_ret_uint(ctrl_tree, hf_ota_ctrl_process_id, tvb, offset, 1, ENC_BIG_ENDIAN, &proc_id);
    offset += 1;
    proto_tree_add_item(ctrl_tree, hf_ota_ctrl_image_id, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
    proto_tree_add_item(ctrl_tree, hf_ota_ctrl_length, tvb, offset, 4, ENC_BIG_ENDIAN);
    offset += 4;
    proto_tree_add_item_ret_uint(ctrl_tree, hf_ota_ctrl_action, tvb, offset, 1, ENC_BIG_ENDIAN, &action);
    offset += 1;
    proto_tree_add_item(ctrl_tree, hf_ota_ctrl_delay_unit, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(ctrl_tree, hf_ota_ctrl_delay, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset += 1;
    ext = tvb_get_uint8(tvb, offset);
    proto_tree_add_bitmask(ctrl_tree, tvb, offset, hf_ota_ctrl_ext, ett_dect_nr_ota_ctrl_ext, ext_fields, ENC_BIG_ENDIAN);
    offset += 1;

    proto_item_append_text(ti, ", Process %u, %s", proc_id,
                           val_to_str_const(action, ota_action_vals, "Reserved"));

    /* Extensions follow in bit order. */
    if (ext & OTA_EXT_ENDPOINT) {
        if (len - offset < 2) {
            proto_tree_add_expert_remaining(ctrl_tree, pinfo, &ei_ota_short, tvb, offset);
            return tvb_captured_length(tvb);
        }
        proto_tree_add_item(ctrl_tree, hf_ota_ctrl_vendor_ep, tvb, offset, 2, ENC_BIG_ENDIAN);
        offset += 2;
    }

    /* A.1: unsupported content is ignored. */
    if (offset < len)
        proto_tree_add_item(ctrl_tree, hf_ota_ctrl_unknown, tvb, offset, -1, ENC_NA);

    return tvb_captured_length(tvb);
}

void
proto_register_dect_nr_ota(void)
{
    static hf_register_info hf[] = {
        /* Messages */
        { &hf_ota_msg_id,
            { "Message ID", "dect_nr_ota.msg_id", FT_UINT8, BASE_DEC,
              VALS(ota_msg_id_vals), 0x0, NULL, HFILL }
        },
        { &hf_ota_version,
            { "Version", "dect_nr_ota.version", FT_UINT8, BASE_DEC,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_process_id,
            { "OTA Process ID", "dect_nr_ota.process_id", FT_UINT8, BASE_DEC,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_image_id,
            { "OTA Software Image ID", "dect_nr_ota.image_id", FT_UINT16, BASE_HEX,
              NULL, 0x0, "CRC-16 of the software image file", HFILL }
        },
        { &hf_ota_length,
            { "Length", "dect_nr_ota.length", FT_UINT32, BASE_DEC,
              NULL, 0x0, "Size of the target Software Image in bytes", HFILL }
        },
        { &hf_ota_offset,
            { "Offset", "dect_nr_ota.offset", FT_UINT32, BASE_DEC,
              NULL, 0x0, "Offset from the beginning of the target Software Image", HFILL }
        },
        { &hf_ota_error_cause,
            { "Error Cause", "dect_nr_ota.error_cause", FT_UINT8, BASE_HEX,
              VALS(ota_error_cause_vals), 0x0, NULL, HFILL }
        },
        { &hf_ota_data,
            { "Software Image Data Block", "dect_nr_ota.data", FT_BYTES, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
        /* OTA File header */
        { &hf_ota_file_hdr,
            { "OTA File Header", "dect_nr_ota.file", FT_NONE, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_file_version,
            { "Version", "dect_nr_ota.file.version", FT_UINT8, BASE_DEC,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_file_length,
            { "Length", "dect_nr_ota.file.length", FT_UINT32, BASE_DEC,
              NULL, 0x0, "Software Image size in bytes", HFILL }
        },
        { &hf_ota_file_image_id,
            { "OTA Software Image ID", "dect_nr_ota.file.image_id", FT_UINT16, BASE_HEX,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_file_vendor_id_type,
            { "Vendor ID Type", "dect_nr_ota.file.vendor_id_type", FT_UINT8, BASE_HEX,
              VALS(ota_vendor_id_type_vals), 0x0, NULL, HFILL }
        },
        { &hf_ota_file_vendor_ep,
            { "Vendor ID (EP)", "dect_nr_ota.file.vendor_ep", FT_UINT16, BASE_HEX,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_file_vendor_uuid,
            { "Vendor ID (UUID)", "dect_nr_ota.file.vendor_uuid", FT_GUID, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_file_vendor_eui64,
            { "Vendor ID (EUI-64)", "dect_nr_ota.file.vendor_eui64", FT_EUI64, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_file_vendor_id,
            { "Vendor ID", "dect_nr_ota.file.vendor_id", FT_BYTES, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
        /* OTA Control Element */
        { &hf_ota_ctrl,
            { "OTA Control Element", "dect_nr_ota.ctrl", FT_NONE, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_ctrl_process_id,
            { "OTA Process ID", "dect_nr_ota.ctrl.process_id", FT_UINT8, BASE_DEC,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_ctrl_image_id,
            { "OTA Software Image ID", "dect_nr_ota.ctrl.image_id", FT_UINT16, BASE_HEX,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_ctrl_length,
            { "Length", "dect_nr_ota.ctrl.length", FT_UINT32, BASE_DEC,
              NULL, 0x0, "Expected size of the target Software Image in bytes", HFILL }
        },
        { &hf_ota_ctrl_action,
            { "Action", "dect_nr_ota.ctrl.action", FT_UINT8, BASE_DEC,
              VALS(ota_action_vals), 0x0, NULL, HFILL }
        },
        { &hf_ota_ctrl_delay_unit,
            { "Delay Unit", "dect_nr_ota.ctrl.delay_unit", FT_UINT8, BASE_DEC,
              VALS(ota_delay_unit_vals), 0xC0, NULL, HFILL }
        },
        { &hf_ota_ctrl_delay,
            { "Process Delay", "dect_nr_ota.ctrl.delay", FT_UINT8, BASE_DEC,
              NULL, 0x3F, NULL, HFILL }
        },
        { &hf_ota_ctrl_ext,
            { "OTA Extensions", "dect_nr_ota.ctrl.ext", FT_UINT8, BASE_HEX,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_ctrl_ext_ep,
            { "EndPoint", "dect_nr_ota.ctrl.ext.ep", FT_BOOLEAN, 8,
              NULL, OTA_EXT_ENDPOINT, NULL, HFILL }
        },
        { &hf_ota_ctrl_ext_reserved,
            { "Reserved", "dect_nr_ota.ctrl.ext.reserved", FT_UINT8, BASE_DEC,
              NULL, OTA_EXT_RESERVED, NULL, HFILL }
        },
        { &hf_ota_ctrl_vendor_ep,
            { "Vendor EndPoint", "dect_nr_ota.ctrl.vendor_ep", FT_UINT16, BASE_HEX,
              NULL, 0x0, NULL, HFILL }
        },
        { &hf_ota_ctrl_unknown,
            { "Unknown Extension Data", "dect_nr_ota.ctrl.unknown", FT_BYTES, BASE_NONE,
              NULL, 0x0, NULL, HFILL }
        },
    };

    static int *ett[] = {
        &ett_dect_nr_ota,
        &ett_dect_nr_ota_file_hdr,
        &ett_dect_nr_ota_ctrl,
        &ett_dect_nr_ota_ctrl_ext,
    };

    static ei_register_info ei[] = {
        { &ei_ota_unknown_msg,
            { "dect_nr_ota.unknown_msg", PI_PROTOCOL, PI_WARN,
              "Unknown OTA Message ID", EXPFILL }
        },
        { &ei_ota_short,
            { "dect_nr_ota.short", PI_MALFORMED, PI_ERROR,
              "Message is too short", EXPFILL }
        },
        { &ei_ota_trailing_data,
            { "dect_nr_ota.trailing_data", PI_PROTOCOL, PI_WARN,
              "Unexpected data after the end of the message", EXPFILL }
        },
    };

    proto_dect_nr_ota = proto_register_protocol("DECT NR+ Over the Air Software Update",
                                                "DECT NR+ OTA", "dect_nr_ota");
    proto_register_field_array(proto_dect_nr_ota, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    expert_module_t *expert = expert_register_protocol(proto_dect_nr_ota);
    expert_register_field_array(expert, ei, array_length(ei));

    ota_msg_handle = register_dissector("dect_nr_ota", dissect_ota_msg, proto_dect_nr_ota);
    ota_ctrl_handle = register_dissector("dect_nr_ota.ctrl", dissect_ota_ctrl, proto_dect_nr_ota);
}

void
proto_reg_handoff_dect_nr_ota(void)
{
    dissector_add_uint("dect_nr.ep_mux", OTA_EP, ota_msg_handle);
    dissector_add_uint("dect_nr.cdd_ep", OTA_EP, ota_ctrl_handle);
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
