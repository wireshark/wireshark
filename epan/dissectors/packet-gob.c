/* packet-gob.c
 * Routines for displaying gob streams.
 * gob stream encoding and decoding is described in the Go gob module
 * documentation at: https://pkg.go.dev/encoding/gob/
 *
 * Martin Dubuc <martind1111@gmail.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 */

#include "config.h"
#include <epan/etypes.h>
#include <epan/expert.h>
#include <epan/packet.h>
#include <epan/tfs.h>
#include <epan/dissectors/packet-tcp.h>

#include <string.h>

#include "gob_decode.h"

static int proto_gob;

static dissector_handle_t gob_handle;

static int hf_gob_data_length;
static int hf_gob_type_length;
static int hf_gob_type_id;
static int hf_gob_container_type;
static int hf_gob_common_type;
static int hf_gob_base_type_offset;
static int hf_gob_type_name;
static int hf_gob_interface_name;
static int hf_gob_interface_fragment_length;
static int hf_gob_interface_id;
static int hf_gob_interface_data_length;
static int hf_gob_trailing_type_id;
static int hf_gob_data_type;
static int hf_gob_data_offset;
static int hf_gob_bool;
static int hf_gob_int;
static int hf_gob_uint;
static int hf_gob_float;
static int hf_gob_complex_real;
static int hf_gob_complex_imaginary;
static int hf_gob_byte_slice;
static int hf_gob_string;
static int hf_gob_complex;
static int hf_gob_array_offset;
static int hf_gob_array_elem_type;
static int hf_gob_array_size;
static int hf_gob_slice_elem_type;
static int hf_gob_slice_size;
static int hf_gob_struct_container_type;
static int hf_gob_struct_field_count;
static int hf_gob_struct_field_offset;
static int hf_gob_struct_type_offset;
static int hf_gob_struct_field_type;
static int hf_gob_struct_field_name;
static int hf_gob_struct_field_trailing_type;
static int hf_gob_struct_field_end;
static int hf_gob_struct_field_value;
static int hf_gob_map_key_type;
static int hf_gob_map_offset;
static int hf_gob_map_key;
static int hf_gob_map_value_type;
static int hf_gob_map_value;
static int hf_gob_map_size;

static int ett_gob;
static int ett_gob_type_specification;
static int ett_gob_data_item;
static int ett_gob_type_name;
static int ett_gob_array;
static int ett_gob_struct_fields;
static int ett_gob_struct_field;
static int ett_gob_struct_value;
static int ett_gob_complex;
static int ett_gob_map_key;
static int ett_gob_map_value;

static expert_field ei_gob_decode_failure;
static expert_field ei_gob_boolean_invalid;
static expert_field ei_gob_container_id_invalid;
static expert_field ei_gob_map_key_not_present;
static expert_field ei_gob_struct_unknown_default_value;
static expert_field ei_gob_type_length_not_present;
static expert_field ei_gob_type_length_mismatch;
static expert_field ei_gob_invalid_type_length;
static expert_field ei_gob_type_id_not_present;
static expert_field ei_gob_container_type_not_present;
static expert_field ei_gob_invalid_common_type;
static expert_field ei_gob_common_type_not_present;
static expert_field ei_gob_type_name_offset_not_present;
static expert_field ei_gob_invalid_type_name_offset;
static expert_field ei_gob_type_name_not_present;
static expert_field ei_gob_offset_type_id_not_present;
static expert_field ei_gob_trailing_type_id_not_present;
static expert_field ei_gob_invalid_trailing_type_id;
static expert_field ei_gob_end_type_not_present;
static expert_field ei_gob_interface_name_not_present;
static expert_field ei_gob_interface_data_fragment_length_not_present;
static expert_field ei_gob_interface_type_id_not_present;
static expert_field ei_gob_interface_type_length_not_present;
static expert_field ei_gob_interface_offset_not_present;
static expert_field ei_gob_boolean_not_present;
static expert_field ei_gob_int_not_present;
static expert_field ei_gob_uint_not_present;
static expert_field ei_gob_float_not_present;
static expert_field ei_gob_byte_slice_length_not_present;
static expert_field ei_gob_invalid_byte_slice_length;
static expert_field ei_gob_string_not_present;
static expert_field ei_gob_complex_not_present;
static expert_field ei_gob_offset_predefined_type_not_present;
static expert_field ei_gob_struct_container_type_not_present;
static expert_field ei_gob_struct_invalid_container_type;
static expert_field ei_gob_struct_field_count_not_present;
static expert_field ei_gob_struct_field_name_not_present;
static expert_field ei_gob_struct_field_offset_not_present;
static expert_field ei_gob_struct_field_type_id_not_present;
static expert_field ei_gob_struct_end_field_offset_not_present;
static expert_field ei_gob_struct_data_field_offset_not_present;
static expert_field ei_gob_struct_data_invalid_field_offset;
static expert_field ei_gob_struct_field_definition_not_present;
static expert_field ei_gob_struct_data_end_field_offset_not_present;
static expert_field ei_gob_struct_data_invalid_end_field_offset;
static expert_field ei_gob_array_type_id_not_present;
static expert_field ei_gob_array_offset_not_present;
static expert_field ei_gob_array_size_not_present;
static expert_field ei_gob_array_type_definition_not_present;
static expert_field ei_gob_array_offset_length_not_present;
static expert_field ei_gob_array_length_not_present;
static expert_field ei_gob_array_type_mismatch;
static expert_field ei_gob_array_length_mismatch;
static expert_field ei_gob_slice_offset_not_present;
static expert_field ei_gob_slice_type_id_not_present;
static expert_field ei_gob_slice_data_offset_not_present;
static expert_field ei_gob_slice_size_not_present;
static expert_field ei_gob_map_offset_not_present;
static expert_field ei_gob_map_key_type_id_not_present;
static expert_field ei_gob_map_value_type_id_not_present;
static expert_field ei_gob_map_data_offset_not_present;
static expert_field ei_gob_map_data_size_not_present;
static expert_field ei_gob_map_data_key_not_present;
static expert_field ei_gob_map_data_invalid_key_type;
static expert_field ei_gob_data_length_not_present;
static expert_field ei_gob_data_type_id_not_present;
static expert_field ei_gob_data_type_id_mismatch;
static expert_field ei_gob_type_definition_not_present;

#define CONTAINER_TYPE_ARRAY  1
#define CONTAINER_TYPE_SLICE  2
#define CONTAINER_TYPE_STRUCT 3
#define CONTAINER_TYPE_MAP    4

static const value_string container_type_names[] = {
    { CONTAINER_TYPE_ARRAY, "array" },
    { CONTAINER_TYPE_SLICE, "slice" },
    { CONTAINER_TYPE_STRUCT, "struct" },
    { CONTAINER_TYPE_MAP, "map" },
    { 0, NULL }
};

static const bool DATA_OFFSET = true;
static const bool NO_DATA_OFFSET = false;

typedef struct _gob_proto_data_t {
    bool container_present;
} gob_proto_data_t;

static bool dissect_gob_heur(tvbuff_t *tvb, packet_info *pinfo,
                             proto_tree *tree, void *data);
static unsigned gob_get_message_length(packet_info *pinfo _U_, tvbuff_t *tvb,
                                       int offset, void *data _U_);
static int dissect_gob_stream(tvbuff_t *tvb, packet_info *pinfo,
                              proto_tree *tree, void *user_data _U_);
static int dissect_gob(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                       void *data);
static void display_gob_data(gob_decoder_t *decoder, gob_data_t *data,
                             tvbuff_t *tvb, packet_info *pinfo,
                             wmem_stack_t *stack, bool data_offset_present);
static void display_gob_type_definitions(gob_decoder_t *decoder,
                                         tvbuff_t *tvb,
                                         packet_info *pinfo,
                                         proto_tree *tree);
static void display_gob_type_definitions_and_data_item(gob_decoder_t *decoder,
                                                       gob_data_t *data,
                                                       tvbuff_t *tvb,
                                                       packet_info *pinfo,
                                                       proto_tree *tree);

static bool
dissect_gob_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                 void *data) {
    conversation_t *conversation = find_or_create_conversation(pinfo);

    bool container_present = false;

    if (!gob_validate(tvb, pinfo->pool, &container_present)) {
        return false;
    }

    int result = dissect_gob(tvb, pinfo, tree, data);

    if (result != 0) {
        if (container_present) {
            conversation_set_dissector(conversation, gob_handle);
        }
    }

    return result != 0;
}

/**
 * Determine PDU length of gob serialized data.
 *
 * @param tvb The tv buffer
 * @param offset Offset into the tv buffer where the gob stream starts
 *
 * @return The gob serialized data length or 0 if we do not yet have the
 *         full gob serialized data in the tv buffer
 */
static unsigned
gob_get_message_length(packet_info *pinfo _U_, tvbuff_t *tvb, int offset,
                       void *data _U_) {
    int status = gob_get_stream_length(tvb, offset);

    if (status < 0) {
        return 0;
    }

    return status;
}

/* This method dissects fully reassembled gob streams. */
static int
dissect_gob_stream(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *user_data _U_) {
    char *type_name = NULL;
    gob_decoder_t decoder;

    int status = gob_decoder_init(&decoder, tvb, pinfo->pool);

    if (status < 0) {
        // Failed decoding.
        return 0;
    }

    gob_data_t *data = gob_decode(&decoder);

    col_append_sep_str(pinfo->cinfo, COL_PROTOCOL, "/", "Gob");

    col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, "Gob");

    gob_type_encoding_t *type_encoding =
        gob_decoder_type_encoding(&decoder, decoder.type_id, 0);

    if (type_encoding != NULL) {
        type_name =
            (char *)tvb_get_string_enc(decoder.allocator, tvb,
                                       (unsigned)type_encoding->name_offset,
                                       (unsigned)type_encoding->name_length,
                                       ENC_UTF_8);
    }

    if (type_name && strlen(type_name) > 0) {
        col_append_sep_str(pinfo->cinfo, COL_INFO, NULL, type_name);
    }

    display_gob_type_definitions_and_data_item(&decoder, data, tvb, pinfo, tree);

    if (decoder.status != GOB_STATUS_OK) {
        // Add expert info if there is an error while decoding gob stream.
        proto_item *ti =
            proto_tree_add_item(tree, proto_gob, tvb, 0,
                                (int)(decoder.cursor.offset), ENC_NA);

        switch (decoder.status) {
        case GOB_STATUS_TYPE_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_type_length_not_present);
            break;
        case GOB_STATUS_TYPE_LENGTH_MISMATCH:
            expert_add_info(pinfo, ti, &ei_gob_type_length_mismatch);
            break;
        case GOB_STATUS_INVALID_TYPE_LENGTH:
            expert_add_info(pinfo, ti, &ei_gob_invalid_type_length);
            break;
        case GOB_STATUS_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_type_id_not_present);
            break;
        case GOB_STATUS_CONTAINER_TYPE_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_container_type_not_present);
            break;
        case GOB_STATUS_INVALID_COMMON_TYPE:
            expert_add_info(pinfo, ti, &ei_gob_invalid_common_type);
            break;
        case GOB_STATUS_COMMON_TYPE_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_common_type_not_present);
            break;
        case GOB_STATUS_TYPE_NAME_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_type_name_offset_not_present);
            break;
        case GOB_STATUS_INVALID_TYPE_NAME_OFFSET:
            expert_add_info(pinfo, ti, &ei_gob_invalid_type_name_offset);
            break;
        case GOB_STATUS_TYPE_NAME_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_type_name_not_present);
            break;
        case GOB_STATUS_OFFSET_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_offset_type_id_not_present);
            break;
        case GOB_STATUS_TRAILING_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_trailing_type_id_not_present);
            break;
        case GOB_STATUS_INVALID_TRAILING_TYPE_ID:
            expert_add_info(pinfo, ti, &ei_gob_invalid_trailing_type_id);
            break;
        case GOB_STATUS_END_TYPE_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_end_type_not_present);
            break;
        case GOB_STATUS_INTERFACE_NAME_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_interface_name_not_present);
            break;
        case GOB_STATUS_INTERFACE_DATA_FRAGMENT_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_interface_data_fragment_length_not_present);
            break;
        case GOB_STATUS_INTERFACE_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_interface_type_id_not_present);
            break;
        case GOB_STATUS_INTERFACE_TYPE_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_interface_type_length_not_present);
            break;
        case GOB_STATUS_INTERFACE_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_interface_offset_not_present);
            break;
        case GOB_STATUS_BOOL_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_boolean_not_present);
            break;
        case GOB_STATUS_INT_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_int_not_present);
            break;
        case GOB_STATUS_UINT_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_uint_not_present);
            break;
        case GOB_STATUS_FLOAT_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_float_not_present);
            break;
        case GOB_STATUS_BYTE_SLICE_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_byte_slice_length_not_present);
            break;
        case GOB_STATUS_INVALID_BYTE_SLICE_LENGTH:
            expert_add_info(pinfo, ti, &ei_gob_invalid_byte_slice_length);
            break;
        case GOB_STATUS_STRING_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_string_not_present);
            break;
        case GOB_STATUS_COMPLEX_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_complex_not_present);
            break;
        case GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_offset_predefined_type_not_present);
            break;
        case GOB_STATUS_STRUCT_CONTAINER_TYPE_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_container_type_not_present);
            break;
        case GOB_STATUS_STRUCT_INVALID_CONTAINER_TYPE:
            expert_add_info(pinfo, ti, &ei_gob_struct_invalid_container_type);
            break;
        case GOB_STATUS_STRUCT_FIELD_COUNT_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_struct_field_count_not_present);
            break;
        case GOB_STATUS_STRUCT_FIELD_NAME_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_field_name_not_present);
            break;
        case GOB_STATUS_STRUCT_FIELD_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_field_offset_not_present);
            break;
        case GOB_STATUS_STRUCT_FIELD_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_field_type_id_not_present);
            break;
        case GOB_STATUS_STRUCT_END_FIELD_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_end_field_offset_not_present);
            break;
        case GOB_STATUS_STRUCT_DATA_FIELD_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_data_field_offset_not_present);
            break;
        case GOB_STATUS_STRUCT_DATA_INVALID_FIELD_OFFSET:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_data_invalid_field_offset);
            break;
        case GOB_STATUS_STRUCT_FIELD_DEFINITION_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_field_definition_not_present);
            break;
        case GOB_STATUS_STRUCT_DATA_END_FIELD_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_data_end_field_offset_not_present);
            break;
        case GOB_STATUS_STRUCT_DATA_INVALID_END_FIELD_OFFSET:
            expert_add_info(pinfo, ti,
                            &ei_gob_struct_data_invalid_end_field_offset);
            break;
        case GOB_STATUS_ARRAY_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_array_type_id_not_present);
            break;
        case GOB_STATUS_ARRAY_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_array_offset_not_present);
            break;
        case GOB_STATUS_ARRAY_SIZE_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_array_size_not_present);
            break;
        case GOB_STATUS_ARRAY_TYPE_DEFINITION_NOT_PRESENT:
            expert_add_info(pinfo, ti,
                            &ei_gob_array_type_definition_not_present);
            break;
        case GOB_STATUS_ARRAY_OFFSET_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_array_offset_length_not_present);
            break;
        case GOB_STATUS_ARRAY_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_array_length_not_present);
            break;
        case GOB_STATUS_ARRAY_TYPE_MISMATCH:
            expert_add_info(pinfo, ti, &ei_gob_array_type_mismatch);
            break;
        case GOB_STATUS_ARRAY_LENGTH_MISMATCH:
            expert_add_info(pinfo, ti, &ei_gob_array_length_mismatch);
            break;
        case GOB_STATUS_SLICE_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_slice_offset_not_present);
            break;
        case GOB_STATUS_SLICE_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_slice_type_id_not_present);
            break;
        case GOB_STATUS_SLICE_DATA_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_slice_data_offset_not_present);
            break;
        case GOB_STATUS_SLICE_SIZE_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_slice_size_not_present);
            break;
        case GOB_STATUS_MAP_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_map_offset_not_present);
            break;
        case GOB_STATUS_MAP_KEY_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_map_key_type_id_not_present);
            break;
        case GOB_STATUS_MAP_VALUE_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_map_value_type_id_not_present);
            break;
        case GOB_STATUS_MAP_DATA_OFFSET_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_map_data_offset_not_present);
            break;
        case GOB_STATUS_MAP_DATA_SIZE_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_map_data_size_not_present);
            break;
        case GOB_STATUS_MAP_DATA_KEY_NOT_PRESENT:
        case GOB_STATUS_MAP_DATA_KEY_STRING_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_map_data_key_not_present);
            break;
        case GOB_STATUS_MAP_DATA_INVALID_KEY_TYPE:
            expert_add_info(pinfo, ti, &ei_gob_map_data_invalid_key_type);
            break;
        case GOB_STATUS_DATA_TYPE_ID_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_data_type_id_not_present);
            break;
        case GOB_STATUS_DATA_LENGTH_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_data_length_not_present);
            break;
        case GOB_STATUS_DATA_TYPE_ID_MISMATCH:
            expert_add_info(pinfo, ti, &ei_gob_data_type_id_mismatch);
            break;
        case GOB_STATUS_TYPE_DEFINITION_NOT_PRESENT:
            expert_add_info(pinfo, ti, &ei_gob_type_definition_not_present);
            break;
        default:
            expert_add_info(pinfo, ti, &ei_gob_decode_failure);
            break;
        }
    }

    return (int)(decoder.data_offset + decoder.data_length);
}

/* Dissect gob stream */
static int
dissect_gob(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    tcp_dissect_pdus(tvb, pinfo, tree, true, 1,
                     gob_get_message_length, dissect_gob_stream, data);

    return tvb_captured_length(tvb);
}

/* Display the protocol tree for the data item of the gob stream. */
static void
// NOLINTNEXTLINE(misc-no-recursion)
display_gob_data(gob_decoder_t *decoder, gob_data_t *data, tvbuff_t *tvb,
                 packet_info *pinfo, wmem_stack_t *stack, bool data_offset_present) {
    if (!data) {
        return;
    }

    proto_tree *gob_tree = (proto_tree *)wmem_stack_peek(stack);
    gob_type_encoding_t *type_encoding =
        gob_decoder_type_encoding(decoder, data->type_id, 0);
    size_t offset = 0;

    if (type_encoding->name_offset == 0 && data_offset_present) {
        uint64_t data_offset;

        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)data->offset,
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset),
                                         &data_offset);

        proto_tree_add_uint64(gob_tree, hf_gob_data_offset, tvb,
                              (int)data->offset, read, data_offset);

        offset++;
    }

    if (gob_data_is_boolean(data)) {
        uint64_t value = gob_data_boolean_value(data);
        proto_item *ti = proto_tree_add_boolean(gob_tree, hf_gob_bool, tvb,
                                                (int)(data->offset + offset),
                                                1, value);

        if (gob_data_is_default(data)) {
            // This is a default value.
            proto_item_set_generated(ti);
        }

        uint8_t b = tvb_get_uint8(tvb, (unsigned)(data->offset + offset));

        if (b != 0 && b != 1) {
            expert_add_info(pinfo, ti, &ei_gob_boolean_invalid);
        }
    }
    else if (gob_data_is_integer(data)) {
        int64_t value = gob_data_integer_value(data);
        proto_item *ti = proto_tree_add_int64(gob_tree, hf_gob_int, tvb,
                                              (int)(data->offset + offset),
                                              (int)(data->length - offset),
                                              value);

        if (gob_data_is_default(data)) {
            // This is a default value.
            proto_item_set_generated(ti);
        }
    }
    else if (gob_data_is_unsigned_integer(data)) {
        int64_t value = gob_data_unsigned_integer_value(data);
        proto_item *ti = proto_tree_add_uint64(gob_tree, hf_gob_uint, tvb,
                                               (int)(data->offset + offset),
                                               (int)(data->length - offset),
                                               value);

        if (gob_data_is_default(data)) {
            // This is a default value.
            proto_item_set_generated(ti);
        }
    }
    else if (gob_data_is_float(data)) {
        double value = gob_data_float_value(data);
        proto_item *ti = proto_tree_add_double(gob_tree, hf_gob_float, tvb,
                                               (int)(data->offset + offset),
                                               (int)(data->length - offset),
                                               value);

        if (gob_data_is_default(data)) {
            // This is a default value.
            proto_item_set_generated(ti);
        }
    }
    else if (gob_data_is_complex(data)) {
        double real = gob_data_complex_real_value(data);
        double imaginary = gob_data_complex_imaginary_value(data);
        proto_tree *gob_complex_tree =
            proto_tree_add_subtree(gob_tree, tvb, (int)(data->offset + offset),
                                   (int)(data->length - offset), ett_gob_complex,
                                   NULL, "complex");
        proto_item *ti = proto_tree_add_double(gob_complex_tree,
                                               hf_gob_complex_real, tvb,
                                               (int)(data->offset + offset),
                                               (int)(data->length - offset),
                                               real);

        if (gob_data_is_default(data)) {
            // This is a default value.
            proto_item_set_generated(ti);
        }

        ti = proto_tree_add_double(gob_complex_tree, hf_gob_complex_imaginary,
                                   tvb, (int)(data->offset + offset),
                                   (int)(data->length - offset), imaginary);

        if (gob_data_is_default(data)) {
            // This is a default value.
            proto_item_set_generated(ti);
        }
    }
    else if (gob_data_is_string(data)) {
        // gob string starts with the string length, encoded as a gob unsigned
        // integer.
        // We know the offset and length of the string, but a gob string starts
        // with the string length (gob unsigned integer) followed by the
        // string bytes. We know the length of both these values, but we do not
        // know the length of the string length (because it is a variable length
        // gob unsigned integer. In the following code, we read the string
        // length that is found at beginning of the data object, after the
        // offset if present. What is important here is not so much the string
        // length, but how many bytes it occupies. This will allow us to figure
        // out where to start showing the string bytes. The string length length
        // is stored in the "read" variable, The start of the string is at
        // offset data->offset + offset + read. str_len is not used later on
        // because it is same as data->length - offset - read.
        uint64_t str_len;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &str_len);

        if (read >  0) {
            const char *str =
                (char *)tvb_get_string_enc(pinfo->pool, tvb,
                                           (int)(data->offset + offset + read),
                                           (unsigned)str_len,
                                           ENC_UTF_8);
            proto_item *ti = proto_tree_add_string(gob_tree, hf_gob_string, tvb,
                                                   (int)(data->offset + offset),
                                                   (int)(data->length - offset),
                                                   str);

            if (gob_data_is_default(data)) {
                // This is a default value.
                proto_item_set_generated(ti);
            }
        }
    }
    else if (gob_data_is_byte_slice(data)) {
        // gob byte slice starts with the byte slice length, encoded as a gob
        // unsigned integer.
        // We know the offset and length of the byte slice, but a gob byte
        // slice starts with the byte slice length (gob unsigned integer)
        // followed by the byte slice bytes. We know the length of both these
        // values, but we do not know the length of the byte slice length
        // (because it is a variable length gob unsigned integer. In the
        // following code, we read the byte slice length that is found at
        // beginning of the data object, after the offset if present. What is
        // important here is not so much the byte slice length, but how many
        // bytes it occupies. This will allow us to figure out where to start
        // showing the byte slice bytes. The byte slice length length
        // is stored in the "read" variable, The start of the byte slice is at
        // offset data->offset + offset + read. slice_size is not used later on
        // because it is same as data->length - offset - read.
        uint64_t slice_size;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &slice_size);

        if (read > 0) {
            char *hex_str =
                tvb_bytes_to_str(decoder->allocator, tvb,
                                 (int)(data->offset + offset + read),
                                 (unsigned)slice_size);

            proto_item *ti = proto_tree_add_string(gob_tree, hf_gob_byte_slice,
                                                   tvb,
                                                   (int)(data->offset + offset),
                                                   (int)(data->length - offset),
                                                   hex_str);

            if (gob_data_is_default(data)) {
                // This is a default value.
                proto_item_set_generated(ti);
            }
        }
    }
    else if (gob_data_is_map(data)) {
        // Display array/slice size.
        uint64_t container_size;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &container_size);

        proto_tree_add_int64(gob_tree, hf_gob_map_size, tvb,
                             (int)(data->offset + offset), read,
                             container_size);

        for (gob_data_iterator_t *iter = gob_data_iter(data); iter != NULL;
             iter = gob_data_iter_next(iter)) {
            const gob_data_t *key = gob_data_iter_key(iter);

            if (!key) {
                break;
            }

            proto_item *ti = NULL;

            if (gob_data_is_struct(key) || gob_data_is_map(key) ||
                gob_data_is_array(key) || gob_data_is_slice(key)) {
                proto_tree *gob_map_key_tree =
                    proto_tree_add_subtree(gob_tree, tvb, (int)key->offset,
                                           (int)key->length, ett_gob_map_key,
                                           NULL, "Key");
                wmem_stack_push(stack, gob_map_key_tree);
                increment_dissection_depth(pinfo);
                display_gob_data(decoder, (gob_data_t*)key, tvb,
                                 pinfo, stack, NO_DATA_OFFSET);
                decrement_dissection_depth(pinfo);
                wmem_stack_pop(stack);
            }
            else { // Key is primitive type
                const char *key_str = gob_data_string_value(key);

                ti = proto_tree_add_string(gob_tree, hf_gob_map_key, tvb,
                                           (int)key->offset, (int)key->length,
                                           key_str);
            }

            gob_data_t *value = gob_data_map_get(data, key);

            if (!value) {
                // We fail retrieving the value for the key.
                expert_add_info(pinfo, ti, &ei_gob_map_key_not_present);
                return;
            }

            proto_tree *gob_map_value_tree =
                proto_tree_add_subtree(gob_tree, tvb, (int)value->offset,
                                       (int)value->length, ett_gob_map_value,
                                       NULL, "Value");

            wmem_stack_push(stack, gob_map_value_tree);
            increment_dissection_depth(pinfo);
            display_gob_data(decoder, value, tvb, pinfo, stack, NO_DATA_OFFSET);
            decrement_dissection_depth(pinfo);
            wmem_stack_pop(stack);
        }
    }
    else if (gob_data_is_struct(data)) { // Struct
        proto_tree *fields_header =
            proto_tree_add_subtree(gob_tree, tvb, (int)data->offset,
                                   (int)data->length, ett_gob_struct_fields,
                                   NULL, "Fields");
        size_t field_count = gob_data_struct_field_count(data);

        // Struct starts with field offset.
        uint64_t field_offset;
        uint64_t next_field_offset = 0;
        bool end_offset_present = false;

        for (size_t i = 0; i < field_count; ) {
            if (offset > data->length) {
                break;
            }

            int read =
                tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                             (int)(tvb_captured_length(tvb) -
                                                   data->offset - offset),
                                             &field_offset);

            if (next_field_offset + field_offset > field_count) {
                // Something is wrong in the decoding.
                proto_tree *gob_struct_field_tree =
                    proto_tree_add_subtree_format(fields_header, tvb,
                                                  (int)data->offset,
                                                  (int)data->length,
                                                  ett_gob_struct_field,
                                                  NULL, "Field #%zu", i);

                proto_item *ti =
                    proto_tree_add_item(gob_struct_field_tree,
                                        hf_gob_struct_field_value, tvb,
                                        (int)data->offset, (int)data->length,
                                        ENC_ASCII);

                expert_add_info_format(
                    pinfo, ti, &ei_gob_decode_failure,
                    "Failed to decode field #%zu: Wrong offset %" PRIu64
                    " at offset %zu",
                    i, field_offset, data->offset + offset);

                return;
            }

            // Display all default fields up to field next_field_offset.
            i += field_offset;

            size_t j = i - field_offset + 1;

            if (field_offset == 0) {
                // If this is the last struct field present in the data,
                // then force display of default values for all
                // remaining fields.
                i = field_count;
            }

            for ( ; j < i; j++) {
                const char *def_field_name =
                    gob_decoder_struct_field_name(decoder, data->type_id, j);
                const char *def_type_name =
                    gob_decoder_struct_field_type(decoder, data->type_id, j);
                proto_tree *gob_struct_field_tree;

                gob_data_t *value = gob_data_struct_get(data, j);

                if (!value) {
                    // Failed to determine default field data.
                    gob_struct_field_tree =
                        proto_tree_add_subtree_format(fields_header, tvb,
                                                      (int)data->offset,
                                                      (int)data->length,
                                                      ett_gob_struct_field,
                                                      NULL, "Field #%zu", j);

                   proto_item *ti =
                        proto_tree_add_item(gob_struct_field_tree,
                                            hf_gob_struct_field_value, tvb,
                                            (int)data->offset,
                                            (int)data->length,
                                            ENC_ASCII);

                    proto_item_set_generated(ti);

                    expert_add_info(
                        pinfo, ti, &ei_gob_struct_unknown_default_value);

                    return;
                }


                if (def_field_name) {
                    if (def_type_name && strlen(def_type_name) > 0) {
                        gob_struct_field_tree =
                            proto_tree_add_subtree_format(fields_header, tvb,
                                                          (int)value->offset,
                                                          (int)value->length,
                                                          ett_gob_struct_field,
                                                          NULL,
                                                          "Field #%zu (%s: %s)",
                                                          j, def_field_name,
                                                          def_type_name);
                    }
                    else {
                        gob_struct_field_tree =
                            proto_tree_add_subtree_format(fields_header, tvb,
                                                          (int)value->offset,
                                                          (int)value->length,
                                                          ett_gob_struct_field,
                                                          NULL,
                                                          "Field #%zu (%s)", j,
                                                          def_field_name);
                    }
                }
                else {
                    gob_struct_field_tree =
                        proto_tree_add_subtree_format(fields_header, tvb,
                                                      (int)value->offset,
                                                      (int)value->length,
                                                      ett_gob_struct_field,
                                                      NULL,
                                                      "Field #%zu", j);
                }

                wmem_stack_push(stack, gob_struct_field_tree);
                increment_dissection_depth(pinfo);
                display_gob_data(decoder, value, tvb, pinfo, stack, NO_DATA_OFFSET);
                decrement_dissection_depth(pinfo);
                wmem_stack_pop(stack);
            }

            if (field_offset == 0) {
                // End of struct
                end_offset_present = true;
                break;
            }

            const char *field_name =
                gob_decoder_struct_field_name(decoder, data->type_id, i);
            const char *type_name =
                gob_decoder_struct_field_type(decoder, data->type_id, i);

            proto_item *ti = proto_tree_add_uint64(fields_header,
                                                   hf_gob_struct_field_offset,
                                                   tvb,
                                                   (int)(data->offset + offset),
                                                   read, field_offset);

            proto_item_append_text(ti, " (Next Field #%zu)", i);

            gob_data_t *value = gob_data_struct_get(data, i);

            if (!value) {
                // Failed to display field value.
                ws_warning("Failed to decode field #%" PRIu64 " value\n",
                           next_field_offset);
                return;
            }

            offset = value->offset - data->offset;

            proto_tree *gob_struct_field_tree;

            gob_struct_field_tree =
                proto_tree_add_subtree_format(fields_header, tvb,
                                              (int)value->offset,
                                              (int)value->length,
                                              ett_gob_struct_field,
                                              NULL, "Field #%zu", i);

            if (field_name) {
                if (type_name && strlen(type_name) > 0) {
                    proto_item_append_text(gob_struct_field_tree, " (%s: %s)", field_name, type_name);
                }
                else {
                    proto_item_append_text(gob_struct_field_tree, " (%s)", field_name);
                }
            }

            wmem_stack_push(stack, gob_struct_field_tree);
            increment_dissection_depth(pinfo);
            display_gob_data(decoder, value, tvb, pinfo, stack, NO_DATA_OFFSET);
            decrement_dissection_depth(pinfo);
            wmem_stack_pop(stack);

            // Skip value.
            offset += value->length;
        }

        // Display end of struct
        gob_data_t *end_offset = NULL;

        if (end_offset_present) {
            end_offset = gob_data_struct_get(data, field_count);
        }

        if (end_offset) {
             uint64_t end_field_offset =
                 gob_data_unsigned_integer_value(end_offset);

             if (end_field_offset == 0) {
                 proto_item *ti =
                     proto_tree_add_uint64(fields_header,
                                           hf_gob_struct_field_offset,
                                           tvb, (int)end_offset->offset,
                                           (int)end_offset->length,
                                           end_field_offset);

                proto_item_append_text(ti, " (End)");
             }
        }
    }
    else if (gob_data_is_array(data) || gob_data_is_slice(data)) {
        size_t arr_index;
        gob_data_t *value;
        proto_tree *gob_sub_tree;
        const char *base_type_name;
        int hf_id;

        if (gob_data_is_array(data)) {
            base_type_name = "Array";
            hf_id = hf_gob_array_size;
        }
        else {
            base_type_name = "Slice";
            hf_id = hf_gob_slice_size;
        }

        gob_sub_tree =
            proto_tree_add_subtree(gob_tree, tvb, (int)(data->offset + offset),
                                   (int)data->length, ett_gob_array, NULL,
                                   base_type_name);

        // Display array/slice size.
        uint64_t container_size;
        int read =
            tvb_get_gob_unsigned_integer(tvb, (int)(data->offset + offset),
                                         (int)(tvb_captured_length(tvb) -
                                               data->offset - offset),
                                         &container_size);

        proto_tree_add_int64(gob_sub_tree, hf_id, tvb,
                             (int)(data->offset + offset), read,
                             container_size);

        wmem_stack_push(stack, gob_sub_tree);
        increment_dissection_depth(pinfo);
        if  (gob_data_is_array(data)) {
            gob_data_array_foreach(data, arr_index, value) {
                display_gob_data(decoder, value, tvb, pinfo, stack,
                                 NO_DATA_OFFSET);
            }
        }
        else {
            gob_data_slice_foreach(data, arr_index, value) {
                display_gob_data(decoder, value, tvb, pinfo, stack,
                                 NO_DATA_OFFSET);
            }
        }
        decrement_dissection_depth(pinfo);
        wmem_stack_pop(stack);
    }
}

/* Display the protocol tree for the type specification of the gob stream. */
static void
display_gob_type_definitions(gob_decoder_t *decoder,
                             tvbuff_t *tvb,
                             packet_info *pinfo _U_,
                             proto_tree *tree) {
    proto_tree *type_specification_header = NULL;

    for (void *iter = gob_decoder_type_definition_iter(decoder); iter != NULL;
         iter = gob_decoder_type_definition_iter_next(iter)) {
        int64_t type_id = gob_decoder_type_definition_iter_value(iter);

        gob_type_encoding_t *type_encoding =
            gob_decoder_type_encoding(decoder, type_id, 0);

        const char *type_name;

        if (type_encoding->name_length == 0) {
            int64_t base_type_id;
            if (type_encoding->container_id == GOB_CONTAINER_TYPE_NULL) {
                base_type_id = type_encoding->id;
            }
            else {
                base_type_id =
                    gob_decoder_base_type_from_container_type(
                        type_encoding->container_id);
            }
            type_name = gob_decoder_type_name(decoder, base_type_id, NULL);
        }
        else {
            type_name =
                (const char *)tvb_get_string_enc(
                    decoder->allocator, tvb,
                    (int)type_encoding->name_offset,
                    (int)type_encoding->name_length, ENC_UTF_8);
        }

        if (!type_specification_header) {
            // Display the type specification header.
            type_specification_header =
                proto_tree_add_subtree(tree, tvb, 0, (int)decoder->data_offset,
                                       ett_gob_type_specification, NULL,
                                       "Type specification");
        }

        proto_tree *sub_tree =
            proto_tree_add_subtree(type_specification_header, tvb,
                                   (int)type_encoding->offset,
                                   (int)type_encoding->length,
                                   ett_gob_type_name,
                                   NULL, (const char*)type_name);

        // Display type length.
        if (type_encoding->interface_name_length == 0) {
            size_t length = type_encoding->length - type_encoding->id_offset +
                type_encoding->offset;
            size_t type_length_length =
                type_encoding->id_offset - type_encoding->offset;

            proto_tree_add_uint64(sub_tree, hf_gob_type_length, tvb,
                                  (int)type_encoding->offset,
                                  (int)type_length_length,
                                  length);
        }

        // Display interface name, if present.
        if (type_encoding->interface_name_length > 0) {
            const char *interface_name =
                (const char *)tvb_get_string_enc(
                    decoder->allocator, tvb,
                    (int)type_encoding->interface_name_offset,
                    (int)(type_encoding->interface_name_length -
                          type_encoding->interface_name_offset +
                          type_encoding->interface_name_length_offset),
                    ENC_UTF_8);

            proto_tree_add_string(
                sub_tree, hf_gob_interface_name, tvb,
                (int)type_encoding->interface_name_length_offset,
                (int)type_encoding->interface_name_length,
                (const char *)interface_name);
        }

        // Display type identifier.
        size_t id_length;
        if (type_encoding->container_id_offset > 0) {
            id_length = type_encoding->container_id_offset -
                type_encoding->id_offset;
        }
        else {
            // If container type is not present, this is a predefined type,
            // which length is always 1.
            id_length = 1;
        }

        proto_tree_add_int64(sub_tree, hf_gob_type_id, tvb,
                             (int)type_encoding->id_offset,
                             (int)id_length, type_encoding->id);

        if (type_encoding->container_id != 0) {
            // Display container type.
            proto_item *ti =
                proto_tree_add_uint(sub_tree, hf_gob_container_type, tvb,
                                    (int)type_encoding->container_id_offset, 1,
                                    (uint32_t)type_encoding->container_id);

            if (type_encoding->container_id > 4) {
                expert_add_info(pinfo, ti, &ei_gob_container_id_invalid);
            }

            // Display commonType.
            size_t common_type_offset = type_encoding->container_id_offset + 1;
            proto_tree_add_item(sub_tree, hf_gob_common_type, tvb,
                                (int)common_type_offset, 1, ENC_BIG_ENDIAN);

            // Display type name offset.
            size_t offset_offset = type_encoding->container_id_offset + 2;
            uint8_t offset;
            proto_tree_add_item_ret_uint8(sub_tree, hf_gob_base_type_offset,
                                          tvb, (int)offset_offset, 1,
                                          ENC_BIG_ENDIAN, &offset);

            bool name_present = false;

            // Display type name.
            if (offset == 1) {
                name_present = true;
                proto_tree_add_string(sub_tree, hf_gob_type_name, tvb,
                                      (int)type_encoding->name_length_offset,
                                      (int)(type_encoding->name_length +
                                            type_encoding->name_offset -
                                            type_encoding->name_length_offset),
                                      (const char *)type_name);
            }

            // Display trailing type identifier offset.
            if (offset == 1) {
                offset_offset =
                    type_encoding->name_offset + type_encoding->name_length;
                proto_tree_add_item_ret_uint8(sub_tree, hf_gob_base_type_offset,
                                              tvb, (int)offset_offset, 1,
                                              ENC_BIG_ENDIAN, &offset);
            }

            // Display trailing type identifier.
            if (offset == 1 || (offset == 2 && !name_present)) {
                proto_tree_add_int64(sub_tree, hf_gob_trailing_type_id, tvb,
                                     (int)type_encoding->trailing_id_offset,
                                     (int)(type_encoding->end_type_offset -
                                           type_encoding->trailing_id_offset),
                                     type_encoding->trailing_id);
            }

            // Display end base type.
            proto_tree_add_item(sub_tree, hf_gob_base_type_offset, tvb,
                                (int)type_encoding->end_type_offset, 1,
                                ENC_BIG_ENDIAN);
        }

        uint64_t data_type =
            gob_decoder_base_type_from_container_type(
                type_encoding->container_id);

        if (data_type == GOB_TYPE_STRUCT) {
            proto_tree_add_item(sub_tree, hf_gob_struct_container_type,
                                tvb, (int)(type_encoding->end_type_offset + 1),
                                1, ENC_BIG_ENDIAN);

            gob_type_encoding_t *field_type =
                gob_decoder_type_encoding(decoder, type_id, 1);
            size_t field_offset = field_type->offset;

            proto_tree_add_uint64(sub_tree, hf_gob_struct_field_count, tvb,
                                  (int)type_encoding->field_count_offset,
                                  (int)(field_offset -
                                        type_encoding->field_count_offset),
                                  type_encoding->field_count);

        }

        proto_tree *fields_header = NULL;

        if (data_type == GOB_TYPE_STRUCT) {
            gob_type_encoding_t *first_field =
                gob_decoder_type_encoding(decoder, type_id, 1);
            gob_type_encoding_t *last_field =
                gob_decoder_type_encoding(decoder, type_id,
                                          type_encoding->field_count);

            fields_header = proto_tree_add_subtree(sub_tree, tvb,
                                                   (int)first_field->offset,
                                                   (int)(last_field->offset +
                                                         last_field->length -
                                                         first_field->offset),
                                                   ett_gob_struct_fields, NULL,
                                                   "Fields");
        }

        size_t i;
        for (i = 1; ; i++) {
            gob_type_encoding_t *field_type =
                gob_decoder_type_encoding(decoder, type_id, i);

            if (!field_type) {
                break;
            }

            const char *field_type_name =
                gob_decoder_type_name(decoder, (int)field_type->id, field_type);

            if ((data_type == GOB_TYPE_ARRAY ||
                 data_type == GOB_TYPE_SLICE) && i == 1) {
                int hf_gob_id;

                proto_tree_add_item(sub_tree, hf_gob_array_offset,
                                    tvb, (int)field_type->offset, 1,
                                    ENC_BIG_ENDIAN);

                if (data_type == GOB_TYPE_ARRAY) {
                    hf_gob_id = hf_gob_array_elem_type;
                }
                else {
                    hf_gob_id = hf_gob_slice_elem_type;
                }

                proto_tree_add_string_format_value(
                    sub_tree, hf_gob_id, tvb,
                    (int)field_type->id_offset,
                    (int)(field_type->length -
                          (field_type->id_offset - field_type->offset)),
                    field_type_name,
                    "%s (%" PRId64 ")", field_type_name,
                    field_type->id);
            }

            if (data_type == GOB_TYPE_ARRAY && i == 2) {
                proto_tree_add_item(sub_tree, hf_gob_array_offset,
                                    tvb, (int)field_type->offset, 1,
                                    ENC_BIG_ENDIAN);

                proto_tree_add_int64(sub_tree, hf_gob_array_size, tvb,
                                     (int)field_type->id_offset,
                                     (int)(field_type->length -
                                           (field_type->id_offset -
                                            field_type->offset)),
                                     field_type->id);
            }

            if (data_type == GOB_TYPE_STRUCT) {
                proto_tree *field_header =
                    proto_tree_add_subtree_format(fields_header,
                                                  tvb, (int)field_type->offset,
                                                  (int)field_type->length,
                                                  ett_gob_struct_field,
                                                  NULL, "Field #%zu", i);

                uint8_t offset =
                    tvb_get_uint8(tvb, (unsigned)field_type->offset);

                proto_tree_add_uint(field_header,
                                    hf_gob_struct_type_offset,
                                    tvb, (int)field_type->offset, 1,
                                    offset);

                const uint8_t *field_name =
                    tvb_get_string_enc(decoder->allocator, tvb,
                                       (int)field_type->name_offset,
                                       (int)field_type->name_length, ENC_UTF_8);

                proto_tree_add_string(field_header, hf_gob_struct_field_name, tvb,
                                      (int)field_type->name_length_offset,
                                      (int)(field_type->name_length +
                                            field_type->name_offset -
                                            field_type->name_length_offset),
                                      (const char *)field_name);

                proto_tree_add_item(field_header, hf_gob_struct_type_offset,
                                    tvb,
                                    (int)(field_type->name_offset +
                                          field_type->name_length),
                                    1, ENC_BIG_ENDIAN);

                proto_tree_add_string_format_value(
                    field_header,
                    hf_gob_struct_field_trailing_type,
                    tvb,
                    (int)field_type->trailing_id_offset,
                    (int)(field_type->end_type_offset -
                          field_type->trailing_id_offset),
                    field_type_name,
                    "%s (%" PRId64 ")", field_type_name, field_type->id);

                if (field_type->end_type_offset > 0) {
                    proto_tree_add_item(field_header,
                                        hf_gob_struct_type_offset,
                                        tvb, (int)field_type->end_type_offset,
                                        1, ENC_BIG_ENDIAN);
                }
            }

            if (data_type == GOB_TYPE_MAP) {
                int hf_gob_id;

                if (i == 1) {
                    hf_gob_id = hf_gob_map_key_type;
                }
                else {
                    hf_gob_id = hf_gob_map_value_type;
                }

                proto_tree_add_item(sub_tree, hf_gob_map_offset, tvb,
                                    (int)field_type->offset, 1, ENC_BIG_ENDIAN);

                proto_tree_add_string_format_value(
                    sub_tree, hf_gob_id, tvb,
                    (int)field_type->id_offset,
                    (int)(field_type->length -
                          (field_type->id_offset - field_type->offset)),
                    field_type_name,
                    "%s (%" PRId64 ")", field_type_name, field_type->id);
            }
        }

        if (data_type == GOB_TYPE_STRUCT || data_type == GOB_TYPE_MAP ||
            data_type == GOB_TYPE_ARRAY || data_type == GOB_TYPE_SLICE) {
            // Display end of supplemental type information offset.
            gob_type_encoding_t *field_type =
                gob_decoder_type_encoding(decoder, type_id, i - 1);
            int hf_id;

            if (data_type == GOB_TYPE_STRUCT) {
                hf_id = hf_gob_struct_type_offset;
            }
            else if (data_type == GOB_TYPE_MAP) {
                hf_id = hf_gob_map_offset;
            }
            else {
                hf_id = hf_gob_array_offset;
            }

            if (field_type &&
                (type_encoding->offset + type_encoding->length >=
                 field_type->offset + field_type->length)) {
                proto_tree *t =
                    data_type == GOB_TYPE_STRUCT ?
                    fields_header : sub_tree;

                proto_tree_add_item(t, hf_id, tvb,
                                    (int)(field_type->offset +
                                          field_type->length),
                                    1, ENC_BIG_ENDIAN);
            }

            // Display end of struct/map/array offset.
            if (field_type &&
                (type_encoding->offset + type_encoding->length >=
                field_type->offset + field_type->length + 1)) {
                proto_tree_add_item(sub_tree, hf_id, tvb,
                                    (int)(field_type->offset +
                                          field_type->length + 1),
                                    1, ENC_BIG_ENDIAN);
            }
        }

        if (type_encoding->interface_fragment_length_offset > 0) {
            proto_tree_add_uint64(
                sub_tree, hf_gob_interface_fragment_length, tvb,
                (int)type_encoding->interface_fragment_length_offset,
                (int)(type_encoding->interface_id_offset -
                      type_encoding->interface_fragment_length_offset),
                type_encoding->interface_fragment_length);
        }

        if (type_encoding->interface_data_length_offset > 0 &&
            type_encoding->interface_id > 0) {
            proto_tree_add_int64(
                sub_tree, hf_gob_interface_id, tvb,
                (int)type_encoding->interface_id_offset,
                (int)(type_encoding->interface_data_length_offset -
                      type_encoding->interface_id_offset),
                type_encoding->interface_id);
        }

        if (type_encoding->interface_data_length_offset > 0) {
            proto_tree_add_uint64(
                sub_tree, hf_gob_interface_data_length, tvb,
                (int)type_encoding->interface_data_length_offset,
                (int)type_encoding->interface_data_length_length,
                type_encoding->interface_data_length);
        }

        if (type_encoding->container_id == GOB_CONTAINER_TYPE_NULL) {
            // Only possible if a predefined type is used as an interface.
            if (type_encoding->name_offset > 0) {
                uint64_t field_offset;
                int read =
                    tvb_get_gob_unsigned_integer(
                        tvb,
                        (int)type_encoding->name_offset,
                        (int)(tvb_captured_length(tvb) -
                              type_encoding->name_offset),
                        &field_offset);

                proto_tree_add_uint64(sub_tree, hf_gob_data_offset, tvb,
                                      (int)type_encoding->name_offset, read,
                                      field_offset);
            }
        }
    }
}

static void
display_gob_type_definitions_and_data_item(gob_decoder_t *decoder,
                                           gob_data_t *data, tvbuff_t *tvb,
                                           packet_info *pinfo,
                                           proto_tree *tree) {
    proto_tree *gob_tree = NULL;
    proto_item *ti = NULL;
    size_t data_length = decoder->data_offset + decoder->data_length;

    if (tree) {
        ti = proto_tree_add_item(tree, proto_gob, tvb, 0, (int)data_length, ENC_NA);
        gob_tree = proto_item_add_subtree(ti, ett_gob);
        display_gob_type_definitions(decoder, tvb, pinfo, gob_tree);

        gob_type_encoding_t *type_encoding =
            gob_decoder_type_encoding(decoder, decoder->type_id, 0);

        if (type_encoding) {
            if (type_encoding->name_offset != 0) {
                const uint8_t *type_name =
                    tvb_get_string_enc(decoder->allocator, tvb,
                                       (int)type_encoding->name_offset,
                                       (int)type_encoding->name_length,
                                       ENC_UTF_8);

                proto_item_append_text(ti, ": %s", type_name);
            }
        }

        proto_tree *data_item_header_tree = NULL;

        if (type_encoding) {
            // Display the data item header.
            data_item_header_tree =
                proto_tree_add_subtree(gob_tree, tvb, (int)decoder->data_offset,
                                       (int)decoder->data_length,
                                       ett_gob_data_item, NULL, "Data item");

            // Display the data length.
            proto_tree_add_uint64(data_item_header_tree, hf_gob_data_length,
                                  tvb, (int)decoder->data_offset,
                                  (int)decoder->encoded_data_length_length,
                                  decoder->encoded_data_length);

            // Display the type information.
            const uint8_t *type_name_str;
            if (type_encoding->name_offset > 0) {
                type_name_str =
                    tvb_get_string_enc(decoder->allocator, tvb,
                                       (int)type_encoding->name_offset,
                                       (int)type_encoding->name_length,
                                       ENC_UTF_8);
            }
            else {
                type_name_str =
                    (uint8_t *)gob_decoder_type_name(decoder, decoder->type_id,
                                                     NULL);
            }
            int64_t encoded_type_id;
            size_t type_id_offset = decoder->data_offset +
                decoder->encoded_data_length_length;
            int read =
                tvb_get_gob_integer(tvb, (int)type_id_offset,
                                    (int)(tvb_captured_length(tvb) -
                                          type_id_offset),
                                    &encoded_type_id);

            proto_item *type_id_ti =
                proto_tree_add_int64(data_item_header_tree,
                                     hf_gob_data_type, tvb,
                                     (int)type_id_offset, read,
                                     encoded_type_id);

            if (type_name_str) {
                proto_item_append_text(type_id_ti, " (%s)", type_name_str);
            }
        }

        wmem_stack_t *stack = wmem_stack_new(pinfo->pool);
        wmem_stack_push(stack, data_item_header_tree);
        increment_dissection_depth(pinfo);
        display_gob_data(decoder, data, tvb, pinfo, stack, DATA_OFFSET);
        decrement_dissection_depth(pinfo);
        wmem_stack_pop(stack);
    }
}

/* Register gob */
void
proto_register_gob(void)
{
    static hf_register_info hf[] = {
        { &hf_gob_data_length,
            { "Data Length", "gob.data.length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_type_length,
            { "Type Length", "gob.type.length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_type_id,
            { "Type Identifier", "gob.type.id",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_container_type,
            { "Container Type", "gob.container_type",
              FT_UINT8, BASE_DEC,
              VALS(container_type_names), 0x0,
              NULL, HFILL }
        },
        { &hf_gob_common_type,
            { "commonType", "gob.commonType",
              FT_UINT8, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_base_type_offset,
            { "Type Header Offset", "gob.base_type.offset",
              FT_UINT8, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_type_name,
            { "Type Name", "gob.type.name",
              FT_STRING, BASE_NONE,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_name,
            { "Interface Name", "gob.interface.name",
              FT_STRING, BASE_NONE,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_fragment_length,
            { "Interface Fragment Length", "gob.interface.fragment_length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_id,
            { "Interface Identifier", "gob.interface.id",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_interface_data_length,
            { "Interface Data Length", "gob.interface.data_length",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_trailing_type_id,
            { "Trailing Type Identifier", "gob.trailing_type_id",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_data_type,
            { "Type", "gob.type",
              FT_INT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_data_offset,
            { "Data Offset", "gob.data.offset",
              FT_UINT64, BASE_DEC,
              NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_gob_bool,
            { "Boolean", "gob.bool",
              FT_BOOLEAN, 8, NULL, 0x01,
              "Gob boolean", HFILL }
        },
        { &hf_gob_int,
            { "Integer", "gob.int",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "Gob integer", HFILL }
        },
        { &hf_gob_uint,
            { "Unsigned integer", "gob.uint",
              FT_UINT64, BASE_DEC, NULL, 0x00,
              "Gob unsigned integer", HFILL }
        },
        { &hf_gob_float,
            { "Float", "gob.float",
              FT_DOUBLE, BASE_NONE, NULL, 0x00,
              "Gob float", HFILL }
        },
        { &hf_gob_complex_real,
            { "Real value", "gob.value.complex.real",
              FT_DOUBLE, BASE_NONE, NULL, 0x00,
              "Gob complex real value", HFILL }
        },
        { &hf_gob_complex_imaginary,
            { "Imaginary value", "gob.value.complex.imaginary",
              FT_DOUBLE, BASE_NONE, NULL, 0x00,
              "Gob complex imaginary value", HFILL }
        },
        { &hf_gob_byte_slice,
            { "Byte slice", "gob.value.byte_slice",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob byte slice", HFILL }
        },
        { &hf_gob_string,
            { "String", "gob.string",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob string", HFILL }
        },
        { &hf_gob_slice_elem_type,
            { "Slice Element Type", "gob.slice.elem.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob Slice Element Type", HFILL }
        },
        { &hf_gob_slice_size,
            { "Slice Size", "gob.slice.size",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "Gob Slice Size", HFILL }
        },
        { &hf_gob_complex,
            { "Complex value", "gob.value.complex",
              FT_NONE, BASE_NONE, NULL, 0x00,
              "Gob complex value", HFILL }
        },
        { &hf_gob_array_offset,
            { "Array Header Offset", "gob.array.offset",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "Gob Array Offset", HFILL }
        },
        { &hf_gob_array_elem_type,
            { "Array Element Type", "gob.array.elem.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob Array Element Type", HFILL }
        },
        { &hf_gob_array_size,
            { "Array Size", "gob.array.size",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "Gob Array Size", HFILL }
        },
        { &hf_gob_struct_container_type,
            { "struct Container Type", "gob.struct.container_type",
              FT_UINT8, BASE_DEC,
              VALS(container_type_names), 0x0,
              NULL, HFILL }
        },
        { &hf_gob_struct_field_count,
            { "Field Count", "gob.struct.field.count",
              FT_UINT64, BASE_DEC, NULL, 0x00,
              "Gob struct Field Count", HFILL }
        },
        { &hf_gob_struct_type_offset,
            { "Struct Header Offset", "gob.struct.type.offset",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "Gob struct Offset", HFILL }
        },
        { &hf_gob_struct_field_offset,
            { "Struct Field Offset", "gob.struct.field.offset",
              FT_UINT64, BASE_DEC, NULL, 0x00,
              "Gob struct Field Offset", HFILL }
        },
        { &hf_gob_struct_field_type,
            { "Type", "gob.struct.field.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob struct Field Type", HFILL }
        },
        { &hf_gob_struct_field_name,
            { "Name", "gob.struct.field.name",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob struct Field Name", HFILL }
        },
        { &hf_gob_struct_field_trailing_type,
            { "Trailing Type", "gob.struct.field.trailing_type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob struct Field Trailing Type", HFILL }
        },
        { &hf_gob_struct_field_end,
            { "Field End", "gob.struct.field.end",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "Gob struct Field End", HFILL }
        },
        { &hf_gob_struct_field_value,
            { "Value", "gob.struct.field.value",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob struct Field Value", HFILL }
        },
        { &hf_gob_map_offset,
            { "Map Header Offset", "gob.map.offset",
              FT_UINT8, BASE_DEC, NULL, 0x00,
              "Gob map Offset", HFILL }
        },
        { &hf_gob_map_key_type,
            { "Key Type", "gob.map.key.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob map Key Type", HFILL }
        },
        { &hf_gob_map_key,
            { "Key", "gob.map.key",
              FT_STRING, BASE_NONE, NULL, 0x00,
              NULL, HFILL }
        },
        { &hf_gob_map_value_type,
            { "Value Type", "gob.map.value.type",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob map Value Type", HFILL }
        },
        { &hf_gob_map_value,
            { "Value", "gob.map.value",
              FT_STRING, BASE_NONE, NULL, 0x00,
              "Gob map Value", HFILL }
        },
        { &hf_gob_map_size,
            { "Map Size", "gob.map.size",
              FT_INT64, BASE_DEC, NULL, 0x00,
              "Gob map Size", HFILL }
        },
    };

    /* Setup protocol subtree array */
    static int *ett[] = {
        &ett_gob,
        &ett_gob_type_specification,
        &ett_gob_data_item,
        &ett_gob_type_name,
        &ett_gob_array,
        &ett_gob_struct_fields,
        &ett_gob_struct_field,
        &ett_gob_struct_value,
        &ett_gob_complex,
        &ett_gob_map_key,
        &ett_gob_map_value
    };

    static ei_register_info ei[] = {
        {
            &ei_gob_decode_failure,
            { "gob.decode_failure", PI_MALFORMED, PI_ERROR,
              "Decode failure", EXPFILL }
        },
        {
            &ei_gob_container_id_invalid,
            { "gob.container_id_invalid", PI_MALFORMED, PI_ERROR,
              "Invalid container identifier", EXPFILL }
        },
        {
            &ei_gob_boolean_invalid,
            { "gob.boolean_invalid", PI_MALFORMED, PI_ERROR,
              "Invalid boolean value", EXPFILL }
        },
        {
            &ei_gob_map_key_not_present,
            { "gob.map_key_not_present", PI_MALFORMED, PI_ERROR,
              "Map key not present", EXPFILL }
        },
        {
            &ei_gob_struct_unknown_default_value,
            { "gob.struct_unknown_default_value", PI_MALFORMED, PI_ERROR,
              "Unknown default struct field value", EXPFILL }
        },
        {
            &ei_gob_type_length_not_present,
            { "gob.type_length_not_present", PI_MALFORMED, PI_ERROR,
              "Type length not present", EXPFILL }
        },
        {
            &ei_gob_type_length_mismatch,
            { "gob.type_length_mismatch", PI_MALFORMED, PI_ERROR,
              "Type length mismatch", EXPFILL }
        },
        {
            &ei_gob_invalid_type_length,
            { "gob.invalid_type_length", PI_MALFORMED, PI_ERROR,
              "Invalid type length", EXPFILL }
        },
        {
            &ei_gob_type_id_not_present,
            { "gob.type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Type identifier not present", EXPFILL }
        },
        {
            &ei_gob_container_type_not_present,
            { "gob.container_type_not_present", PI_MALFORMED, PI_ERROR,
              "Container type not present", EXPFILL }
        },
        {
            &ei_gob_invalid_common_type,
            { "gob.invalid_common_type", PI_MALFORMED, PI_ERROR,
              "Invalid commonType", EXPFILL }
        },
        {
            &ei_gob_common_type_not_present,
            { "gob.common_type_not_present", PI_MALFORMED, PI_ERROR,
              "Common type not present", EXPFILL }
        },
        {
            &ei_gob_type_name_offset_not_present,
            { "gob.type_name_offset_not_present", PI_MALFORMED, PI_ERROR,
              "Type name offset not present", EXPFILL }
        },
        {
            &ei_gob_invalid_type_name_offset,
            { "gob.invalid_type_name_offset", PI_MALFORMED, PI_ERROR,
              "Invalid type name offset (should be 0x01 or 0x02)", EXPFILL }
        },
        {
            &ei_gob_type_name_not_present,
            { "gob.type_name_not_present", PI_MALFORMED, PI_ERROR,
              "Type name not present", EXPFILL }
        },
        {
            &ei_gob_offset_type_id_not_present,
            { "gob.offset_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Offset for trailing type identifier not present", EXPFILL }
        },
        {
            &ei_gob_trailing_type_id_not_present,
            { "gob.trailing_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Trailing type identifier not present", EXPFILL }
        },
        {
            &ei_gob_invalid_trailing_type_id,
            { "gob.invalid_trailing_type_id", PI_MALFORMED, PI_ERROR,
              "Invalid trailing type identifier", EXPFILL }
        },
        {
            &ei_gob_end_type_not_present,
            { "gob.end_type_not_present", PI_MALFORMED, PI_ERROR,
              "End type not present", EXPFILL }
        },
        {
            &ei_gob_interface_name_not_present,
            { "gob.interface_name_not_present", PI_MALFORMED, PI_ERROR,
              "Interface name not present", EXPFILL }
        },
        {
            &ei_gob_interface_data_fragment_length_not_present,
            { "gob.interface_data_fragment_length_not_present", PI_MALFORMED,
              PI_ERROR,
              "Interface data fragment length not present", EXPFILL }
        },
        {
            &ei_gob_interface_type_id_not_present,
            { "gob.interface_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Interface type identifier not present", EXPFILL }
        },
        {
            &ei_gob_interface_type_length_not_present,
            { "gob.interface_type_length_not_present", PI_MALFORMED, PI_ERROR,
              "Interface type length not present", EXPFILL }
        },
        {
            &ei_gob_interface_offset_not_present,
            { "gob.interface_offset_not_present", PI_MALFORMED, PI_ERROR,
              "Interface offset not present", EXPFILL }
        },
        {
            &ei_gob_boolean_not_present,
            { "gob.boolean_not_present", PI_MALFORMED, PI_ERROR,
              "Boolean value not present", EXPFILL }
        },
        {
            &ei_gob_int_not_present,
            { "gob.integer_not_present", PI_MALFORMED, PI_ERROR,
              "Integer value not present", EXPFILL }
        },
        {
            &ei_gob_uint_not_present,
            { "gob.unsigned_integer_not_present", PI_MALFORMED, PI_ERROR,
              "Unsigned integer value not present", EXPFILL }
        },
        {
            &ei_gob_float_not_present,
            { "gob.float_not_present", PI_MALFORMED, PI_ERROR,
              "Float value not present", EXPFILL }
        },
        {
            &ei_gob_byte_slice_length_not_present,
            { "gob.byte_slice_length_not_present", PI_MALFORMED, PI_ERROR,
              "Byte slice length not present", EXPFILL }
        },
        {
            &ei_gob_invalid_byte_slice_length,
            { "gob.invalid_byte_slice_length", PI_MALFORMED, PI_ERROR,
              "Invalid byte slice length", EXPFILL }
        },
        {
            &ei_gob_string_not_present,
            { "gob.string_not_present", PI_MALFORMED, PI_ERROR,
              "String value not present", EXPFILL }
        },
        {
            &ei_gob_complex_not_present,
            { "gob.complex_not_present", PI_MALFORMED, PI_ERROR,
              "Complex value not present", EXPFILL }
        },
        {
            &ei_gob_offset_predefined_type_not_present,
            { "gob.offset_predefined_type_not_present", PI_MALFORMED, PI_ERROR,
              "Offset predefined type not present", EXPFILL }
        },
        {
            &ei_gob_struct_container_type_not_present,
            { "gob.struct_container_type_not_present", PI_MALFORMED, PI_ERROR,
              "struct container type not present", EXPFILL }
        },
        {
            &ei_gob_struct_invalid_container_type,
            { "gob.struct_invalid_container_type", PI_MALFORMED, PI_ERROR,
              "Invalid struct container type", EXPFILL }
        },
        {
            &ei_gob_struct_field_count_not_present,
            { "gob.struct_field_count_not_present", PI_MALFORMED, PI_ERROR,
              "struct field count not present", EXPFILL }
        },
        {
            &ei_gob_struct_field_name_not_present,
            { "gob.struct_field_name_not_present", PI_MALFORMED, PI_ERROR,
              "struct field name not present", EXPFILL }
        },
        {
            &ei_gob_struct_field_offset_not_present,
            { "gob.struct_field_offset_not_present", PI_MALFORMED, PI_ERROR,
              "struct field offset not present", EXPFILL }
        },
        {
            &ei_gob_struct_field_type_id_not_present,
            { "gob.struct_field_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "struct field type identifier not present", EXPFILL }
        },
        {
            &ei_gob_struct_end_field_offset_not_present,
            { "gob.struct_end_field_offset_not_present", PI_MALFORMED, PI_ERROR,
              "struct end field offset not present", EXPFILL }
        },
        {
            &ei_gob_struct_data_field_offset_not_present,
            { "gob.struct_data_field_offset_not_present", PI_MALFORMED, PI_ERROR,
              "struct data field offset not present", EXPFILL }
        },
        {
            &ei_gob_struct_data_invalid_field_offset,
            { "gob.struct_data_invalid_field_offset", PI_MALFORMED, PI_ERROR,
              "struct data invalid field offset", EXPFILL }
        },
        {
            &ei_gob_struct_field_definition_not_present,
            { "gob.struct_field_definition_not_present", PI_MALFORMED, PI_ERROR,
              "struct field definition not present", EXPFILL }
        },
        {
            &ei_gob_struct_data_end_field_offset_not_present,
            { "gob.struct_data_end_field_offset_not_present", PI_MALFORMED, PI_ERROR,
              "struct data end field offset not present", EXPFILL }
        },
        {
            &ei_gob_struct_data_invalid_end_field_offset,
            { "gob.struct_data_invalid_end_field_offset", PI_MALFORMED, PI_ERROR,
              "struct data invalid end field offset", EXPFILL }
        },
        {
            &ei_gob_array_type_id_not_present,
            { "gob.array_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Array type identifier not present", EXPFILL }
        },
        {
            &ei_gob_array_offset_not_present,
            { "gob.array_offset_not_present", PI_MALFORMED, PI_ERROR,
              "Array offset not present", EXPFILL }
        },
        {
            &ei_gob_array_size_not_present,
            { "gob.array_size_not_present", PI_MALFORMED, PI_ERROR,
              "Array size not present", EXPFILL }
        },
        {
            &ei_gob_array_type_definition_not_present,
            { "gob.array_type_definition_not_present", PI_MALFORMED, PI_ERROR,
              "Array type definition not present", EXPFILL }
        },
        {
            &ei_gob_array_offset_length_not_present,
            { "gob.array_offset_length_not_present", PI_MALFORMED, PI_ERROR,
              "Array offset length not present", EXPFILL }
        },
        {
            &ei_gob_array_length_not_present,
            { "gob.array_length_not_present", PI_MALFORMED, PI_ERROR,
              "Array length not present", EXPFILL }
        },
        {
            &ei_gob_array_type_mismatch,
            { "gob.array_type_mismatch", PI_MALFORMED, PI_ERROR,
              "Array type mismatch", EXPFILL }
        },
        {
            &ei_gob_array_length_mismatch,
            { "gob.array_length_mismatch", PI_MALFORMED, PI_ERROR,
              "Array length mismatch", EXPFILL }
        },
        {
            &ei_gob_slice_offset_not_present,
            { "gob.slice_offset_not_present", PI_MALFORMED, PI_ERROR,
              "Slice offset not present", EXPFILL }
        },
        {
            &ei_gob_slice_type_id_not_present,
            { "gob.slice_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Slice type identifier not present", EXPFILL }
        },
        {
            &ei_gob_slice_data_offset_not_present,
            { "gob.slice_data_offset_not_present", PI_MALFORMED, PI_ERROR,
              "Slice data offset not present", EXPFILL }
        },
        {
            &ei_gob_slice_size_not_present,
            { "gob.slice_size_not_present", PI_MALFORMED, PI_ERROR,
              "Slice size not present", EXPFILL }
        },
        {
            &ei_gob_map_offset_not_present,
            { "gob.map_offset_not_present", PI_MALFORMED, PI_ERROR,
              "map offset not present", EXPFILL }
        },
        {
            &ei_gob_map_key_type_id_not_present,
            { "gob.map_key_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "map key type identifier not present", EXPFILL }
        },
        {
            &ei_gob_map_value_type_id_not_present,
            { "gob.map_value_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "map value type identifier not present", EXPFILL }
        },
        {
            &ei_gob_map_data_offset_not_present,
            { "gob.map_data_offset_not_present", PI_MALFORMED, PI_ERROR,
              "map data offset not present", EXPFILL }
        },
        {
            &ei_gob_map_data_size_not_present,
            { "gob.map_data_size_not_present", PI_MALFORMED, PI_ERROR,
              "map data size not present", EXPFILL }
        },
        {
            &ei_gob_map_data_key_not_present,
            { "gob.map_data_key_not_present", PI_MALFORMED, PI_ERROR,
              "map data key not present", EXPFILL }
        },
        {
            &ei_gob_map_data_invalid_key_type,
            { "gob.map_data_invalid_key_type", PI_MALFORMED, PI_ERROR,
              "map data invalid key type", EXPFILL }
        },
        {
            &ei_gob_data_length_not_present,
            { "gob.data_length_not_present", PI_MALFORMED, PI_ERROR,
              "Data length not present", EXPFILL }
        },
        {
            &ei_gob_data_type_id_not_present,
            { "gob.data_type_id_not_present", PI_MALFORMED, PI_ERROR,
              "Data type identifier not present", EXPFILL }
        },
        {
            &ei_gob_data_type_id_mismatch,
            { "gob.data_type_id_mismatch", PI_MALFORMED, PI_ERROR,
              "Data type identifier mismatch", EXPFILL }
        },
        {
            &ei_gob_type_definition_not_present,
            { "gob.type_definition_not_present", PI_MALFORMED, PI_ERROR,
              "Type definition not present", EXPFILL }
        }
    };

    proto_gob = proto_register_protocol (
        "Go binary serialization", /* name        */
        "Gob",                     /* short_name  */
        "gob"                      /* filter_name */
        );

    /* Register the protocol name and description. */
    gob_handle = register_dissector("gob", dissect_gob, proto_gob);

    /* Required function calls to register the header fields and subtrees used. */
    proto_register_field_array(proto_gob, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_module_t *expert_gob = expert_register_protocol(proto_gob);
    expert_register_field_array(expert_gob, ei, array_length(ei));
}

void
proto_reg_handoff_gob(void)
{
    heur_dissector_add("tcp", dissect_gob_heur, "Gob over TCP", "gob_tcp",
                       proto_gob, HEURISTIC_ENABLE);
    heur_dissector_add("udp", dissect_gob_heur, "Gob over UDP", "gob_udp",
                       proto_gob, HEURISTIC_ENABLE);
    dissector_add_for_decode_as("tcp.port", gob_handle);
    dissector_add_for_decode_as("udp.port", gob_handle);
}
