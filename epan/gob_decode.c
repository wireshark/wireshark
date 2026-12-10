/* gob_decode.c
 * Routines to decode Go gob serialized streams. The code structure and API
 * was inspired by an old Google project named libgob, which can be found at:
 * https://code.google.com/archive/p/libgob
 * The format of the messages comply with the gob wire protocol described at
 * https://pkg.go.dev/encoding/gob/
 *
 * Martin Dubuc <martind1111@gmail.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#include <epan/packet.h>
#include <epan/tvbuff.h>

#include "gob_decode.h"

static const char *TYPE_NAME_STR_BOOL = "boolean";
static const char *TYPE_NAME_STR_INT = "integer";
static const char *TYPE_NAME_STR_UINT = "unsigned integer";
static const char *TYPE_NAME_STR_FLOAT = "float";
static const char *TYPE_NAME_STR_BYTE_SLICE = "byte slice";
static const char *TYPE_NAME_STR_STRING = "string";
static const char *TYPE_NAME_STR_COMPLEX = "complex";
static const char *TYPE_NAME_STR_ARRAY = "array";
static const char *TYPE_NAME_STR_SLICE = "slice";
static const char *TYPE_NAME_STR_STRUCT = "struct";
static const char *TYPE_NAME_STR_MAP = "map";

static wmem_map_t *base_types = NULL;

static uint64_t gob_bytes_to_uint64(const gob_data_cursor_t *cursor,
                                    const size_t buffer_length,
                                    bool is_big_endian);
static int gob_decode_unsigned_long_long(gob_data_cursor_t *cursor,
                                         uint64_t *ull);
static int gob_decode_unsigned_long_long_expected_value(
    gob_data_cursor_t *cursor, uint64_t expected_value);
static int gob_decode_int(gob_data_cursor_t *cursor, int64_t *i);
static int gob_decode_string(gob_data_cursor_t *cursor, size_t *str_offset);
static int gob_decode_complex_number(gob_data_cursor_t *cursor, double *real,
                                     double *imaginary);
static int gob_decode_float(gob_data_cursor_t *cursor, double *d);
static int gob_decode_end_type(gob_data_cursor_t *cursor);
static bool is_predefined_type(int64_t type_id);
static bool is_primitive_type(int64_t type_id);
static bool is_data_item(gob_data_cursor_t *cursor);
static int gob_decode_type_fields(gob_decoder_t *decoder,
                                  wmem_map_t *type_definition);
static int gob_decode_type_array(gob_decoder_t *decoder,
                                 wmem_map_t *type_definition);
static int gob_decode_type_slice(gob_decoder_t *decoder,
                                 wmem_map_t *type_definition);
static int gob_decode_type_map(gob_decoder_t *decoder,
                               wmem_map_t *type_definition);
static int gob_decode_type_definition(gob_decoder_t *decoder,
                                      wmem_map_t **type_definition);
static int gob_decode_inline_type(gob_decoder_t *decoder,
                                  wmem_map_t **type_definition);
static int gob_decode_type_definition_common(gob_decoder_t *decoder,
                                             wmem_map_t **type_definition);
static size_t get_last_type_index(wmem_map_t *type_definitions,
                                  int64_t type_id);
static gob_data_t *get_gob_data(gob_decoder_t *decoder,
                                gob_type_encoding_t *type_encoding);
static gob_data_t *get_default_data(gob_decoder_t *decoder, int64_t type_id);
static int64_t get_interface_type_id(int64_t type_id, int64_t parent_type_id,
                                     size_t instance_id);
static gob_type_encoding_t *gob_decode_interface(gob_decoder_t *decoder,
                                                 int64_t field_type_id,
                                                 int64_t parent_type_id,
                                                 size_t instance_id);
static void decode_data_from_type_definition(gob_decoder_t *decoder,
                                             int64_t type_id,
                                             const char *type_name,
                                             gob_data_t **root);
static void decode_data(gob_decoder_t *decoder, gob_data_t **root);
static void add_base_type(int64_t type_id);
static void init_base_types(void);
static const char *get_base_type_name(int64_t type_id);
static const char *get_type_name(gob_decoder_t *decoder, int64_t type_id);

static uint64_t
gob_bytes_to_uint64(const gob_data_cursor_t *cursor,
                    const size_t buffer_length,
                    bool is_big_endian) {
    uint64_t result = 0;

    if (is_big_endian) {
        for (int i = 0; i < (int)buffer_length; i++) {
            result = (result << 8) |
                tvb_get_uint8(cursor->tvb, (unsigned)(cursor->offset + i));
        }
    }
    else {
        for (int i = (int)buffer_length - 1; i >= 0; i--) {
            result = (result << 8) |
                tvb_get_uint8(cursor->tvb, (unsigned)(cursor->offset + i));
        }
    }

    return result;
}

// Reverse the bits in the 8-byte integer representation. For instance,
// 0x1122334455667788 is converted to 0x1122334455667788. This makes it
// possible for double value to be compressed because the low order zero.
// values will end up in the most significant portion in memory.
// Note that this function is endianess-agnostic.
static uint64_t
gob_reverse_uint64(uint64_t ull) {
    ull = ((ull >> 8) & UINT64_C(0x00FF00FF00FF00FF)) |
          ((ull & UINT64_C(0x00FF00FF00FF00FF)) << 8);

    ull = ((ull >> 16) & UINT64_C(0x0000FFFF0000FFFF)) |
          ((ull & UINT64_C(0x0000FFFF0000FFFF)) << 16);

    ull = (ull >> 32) | (ull << 32);

    return ull;
}

/**
 * Decode a gob-encoded unsigned long from current offset in the tv buffer.
 * @param cursor The data cursor containing the tv buffer, the current
 *               offset in the tv buffer from which to decode the
 *               unsigned long and the remaining length
 * @param ull [out] Pointer to the decoded unsigned long
 * @return Number of bytes of the decoded unsigned long or -1 if
 *         we failed to decode an unsigned long
 */
static int
gob_decode_unsigned_long_long(gob_data_cursor_t *cursor, uint64_t *ull) {
    // Read first byte to determine the number of bytes used to encode the
    // integer.
    if (cursor->remaining_length == 0) {
        return -1;
    }

    uint8_t b = tvb_get_uint8(cursor->tvb, (unsigned)cursor->offset);
    if (b < 128) {
        *ull = b;
        cursor->offset++;
        cursor->remaining_length--;
        return 1;
    }

    if ((b & 0xf0) != 0xf0) {
        return -1;
    }

    int bytes_to_read = (0xff - b) + 1;

    if (cursor->remaining_length - 1 < (size_t)bytes_to_read) {
        return -1;
    }

    cursor->offset++;
    cursor->remaining_length--;

    *ull = gob_bytes_to_uint64(cursor, bytes_to_read, true);

    cursor->offset += bytes_to_read;
    cursor->remaining_length -= bytes_to_read;

    return bytes_to_read + 1;
}

int
tvb_get_gob_unsigned_integer(tvbuff_t *tvb, int offset, int length,
                             uint64_t *value) {
     gob_data_cursor_t cursor;
     uint64_t ull;

     cursor.tvb = tvb;
     cursor.offset = offset;
     cursor.remaining_length = length;

     int read = gob_decode_unsigned_long_long(&cursor, &ull);

     if (read > 0) {
         *value = ull;
     }

     return read;
}

int
tvb_get_gob_integer(tvbuff_t *tvb, int offset, int length, int64_t *value) {
     gob_data_cursor_t cursor;
     int64_t int_value;

     cursor.tvb = tvb;
     cursor.offset = offset;
     cursor.remaining_length = length;

     int read = gob_decode_int(&cursor, &int_value);

     if (read > 0) {
         *value = int_value;
     }

     return read;
}

/*
 * Read the next unsigned long long and verify that it matches
 * the expected value. Return -1 if it does not. Otherwise, return the number
 * of bytes read.
 */
static int
gob_decode_unsigned_long_long_expected_value(
    gob_data_cursor_t *cursor,
    uint64_t expected_value) {
    uint64_t ull;

    int read = gob_decode_unsigned_long_long(cursor, &ull);

    if (read <  0) {
        return -1;
    }

    if (ull != expected_value) {
        return -1;
    }

    return read;
}

/**
 * Decode a gob-encoded integer from current offset in the tv buffer.
 * @param cursor The data cursor containing the tv buffer, the current
 *               offset in the tv buffer from which to decode the
 *               integer and the remaining length
 * @param i [out] Pointer to the decoded integer
 * @return Number of bytes of the decoded integer or -1 if
 *         we failed to decode an integer
 */
static int
gob_decode_int(gob_data_cursor_t *cursor, int64_t *i) {
    uint64_t ull;

    int read = gob_decode_unsigned_long_long(cursor, &ull);

    if (read < 0) {
        return read;
    }

    *i = (int64_t)ull;

    int64_t neg = *i & 1;

    *i >>= 1;

    if (neg)
       *i = ~*i;

    return read;
}

/**
 * Decode a gob-encoded string from current offset in the tv buffer.
 * @param cursor The data cursor containing the tv buffer, the current
 *               offset in the tv buffer from which to decode the
 *               string and the remaining length
 * @param str_offset [out] Pointer to the start of the decoded string
 *                         (first byte in the string after the string length)
 * @return Number of bytes of the decoded string or -1 if
 *         we failed to decode a string
 */
static int
gob_decode_string(gob_data_cursor_t *cursor, size_t *str_offset) {
    uint64_t str_len;

    // Read the tring length.
    int read = gob_decode_unsigned_long_long(cursor, &str_len);

    if (read < 0) {
        return -1;
    }

    if (str_len > cursor->remaining_length) {
        return -1;
    }

    *str_offset = cursor->offset;

    cursor->offset += str_len;
    cursor->remaining_length -= str_len;

    return (int)(read + str_len);
}

/**
 * Decode a gob-encoded complex number from current offset in the tv buffer.
 * @param cursor The data cursor containing the tv buffer, the current
 *               offset in the tv buffer from which to decode the
 *               complex number and the remaining length
 * @param real [out] Pointer to the real portion of the decoded complex number
 * @param imaginary [out] Pointer to the imaginary portion of the decoded
 *                        complex number
 * @return Number of bytes of the decoded complex number or -1 if
 *         we failed to decode a complex number
 */
static int
gob_decode_complex_number(gob_data_cursor_t *cursor, double *real,
                          double *imaginary) {
    uint64_t ull;
    int real_read;
    int imaginary_read;

    real_read = gob_decode_unsigned_long_long(cursor, &ull);

    if (real_read < 0) {
        return real_read;
    }

    uint64_t flipped = gob_reverse_uint64(ull);

    memcpy(real, &flipped, sizeof(uint64_t));

    imaginary_read = gob_decode_unsigned_long_long(cursor, &ull);

    if (imaginary_read < 0) {
        return imaginary_read;
    }

    flipped = gob_reverse_uint64(ull);

    memcpy(imaginary, &flipped, sizeof(uint64_t));

    return real_read + imaginary_read;
}

/**
 * Decode a gob-encoded float from current offset in the tv buffer.
 * @param cursor The data cursor containing the tv buffer, the current
 *               offset in the tv buffer from which to decode the
 *               float and the remaining length
 * @param d [out] Pointer to the decoded float
 * @return Number of bytes of the decoded float or -1 if
 *         we failed to decode a float
 */
static int
gob_decode_float(gob_data_cursor_t *cursor, double *d) {
    uint64_t ull;
    int read;

    read = gob_decode_unsigned_long_long(cursor, &ull);

    if (read < 0) {
        return read;
    }

    uint64_t flipped = gob_reverse_uint64(ull);

    memcpy(d, &flipped, sizeof(uint64_t));

    return read;
}

/**
 * Decode the marker that indicates the end of a type section from current
 * offset in the tv buffer. The marker is expected to be 0 value.
 * @param cursor The data cursor containing the tv buffer, the current
 *               offset in the tv buffer from which to decode the
 *               end marker and the remaining length
 * @return Number of bytes of the decoded end marker or -1 if
 *         we failed to decode a marker or if the value at current
 *         offset is not 0 (the value of the expected end marker)
 */
static int
gob_decode_end_type(gob_data_cursor_t *cursor) {
    if (cursor->remaining_length == 0) {
        return -1;
    }

    if (tvb_get_uint8(cursor->tvb, (unsigned)cursor->offset) != 0) {
        return -1;
    }

    cursor->offset++;
    cursor->remaining_length--;

    return 1;
}

gob_data_type_t
gob_decoder_base_type_from_container_type(uint64_t container_id) {
    gob_data_type_t data_type = GOB_TYPE_NULL;

    switch (container_id) {
    case GOB_CONTAINER_TYPE_ARRAY:
        data_type = GOB_TYPE_ARRAY;
        break;
    case GOB_CONTAINER_TYPE_SLICE:
        data_type = GOB_TYPE_SLICE;
        break;
    case GOB_CONTAINER_TYPE_STRUCT:
        data_type = GOB_TYPE_STRUCT;
        break;
    case GOB_CONTAINER_TYPE_MAP:
        data_type = GOB_TYPE_MAP;
        break;
    default:
        break;
    }

    return data_type;
}

static bool
is_predefined_type(int64_t type_id) {
    return type_id > 0 && type_id <= GOB_LAST_PREDEFINED_TYPE;
}

/**
 * Determine if type is one of the primitve type (single value that cannot be
 * broken down into smaller, independent component types, as opposed to
 * collections or layout structures).
 *
 * @param type_id The type identifier
 *
 * @return true if the specified type is primitive, false otherwise.
 */
static bool
is_primitive_type(int64_t type_id) {
    switch (type_id) {
    case GOB_TYPE_BOOL:
    case GOB_TYPE_INT:
    case GOB_TYPE_UINT:
    case GOB_TYPE_FLOAT:
    case GOB_TYPE_BYTE_SLICE:
    case GOB_TYPE_STRING:
    case GOB_TYPE_COMPLEX:
        return true;
    }

    return false;
}

/**
 * Determine if the fragment where the cursor points to is a type specification
 * fragment or a data fragment. Each fragment starts with a gob unsigned
 * integer which represents the fragment length followd by a gob integer which
 * represents the type identifier. Data fragments have a positive type
 * identifier whereas type specifcation fragments have a negative type
 * identifier.
 */
static bool
is_data_item(gob_data_cursor_t *cursor) {
    gob_data_cursor_t temp;
    uint64_t ull;
    int read;
    int64_t type_id;

    memcpy(&temp, cursor, sizeof(gob_data_cursor_t));

    // Read fragment length. We ignore this value because it has no
    // bearing whether or not this fragment is a data fragment.
    read = gob_decode_unsigned_long_long(&temp, &ull);

    if (read < 0) {
        return false;
    }

    // Read type identifier.
    read = gob_decode_int(&temp, &type_id);

    if (read < 0) {
        return false;
    }

    if (type_id > 0) {
        // The type identifier is positive: This is a data fragment.
        return true;
    }

    // The type identifier is not positive. This is a type specification
    // fragment.
    return false;
}

/**
 * Decode the various fields present in a gob struct. Store them in the
 * specified type definition.
 */
static int
gob_decode_type_fields(gob_decoder_t *decoder, wmem_map_t *type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    size_t type_index = 0;
    int read;
    int64_t type_id;
    uint64_t ull;
    uint64_t field_count;
    uint64_t field_delta;
    gob_data_type_t data_type;

    // Read container type. We expect it to be equal to GOB_TYPE_ARRAY.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        ws_warning("struct container type not present");
        decoder->status = GOB_STATUS_STRUCT_CONTAINER_TYPE_NOT_PRESENT;
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    data_type = gob_decoder_base_type_from_container_type(ull);

    if (data_type != GOB_TYPE_ARRAY) {
        ws_warning("struct invalid container type %" PRIu64, ull);
        decoder->status = GOB_STATUS_STRUCT_INVALID_CONTAINER_TYPE;
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    gob_type_encoding_t *type_encoding =
        wmem_map_lookup(type_definition, GINT_TO_POINTER(0));

    // Read field count.
    if (type_encoding) {
        type_encoding->field_count_offset = decoder->cursor.offset;
    }

    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_count);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_STRUCT_FIELD_COUNT_NOT_PRESENT;
        ws_warning("struct field count not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    if (type_encoding) {
        type_encoding->field_count = field_count;
    }

    for (int i = 0; i < (int)field_count; i++) {
        // Read field delta.
        size_t offset = decoder->cursor.offset;

        read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - decoder->block_offset >
             decoder->block_length)) {
            decoder->status = GOB_STATUS_STRUCT_FIELD_OFFSET_NOT_PRESENT;
            ws_warning("struct field offset not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }

        if (field_delta != 1) {
            return -1;
        }

        size_t name_offset;
        size_t name_length_offset = decoder->cursor.offset;

        read = gob_decode_string(&decoder->cursor, &name_offset);

        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - decoder->block_offset >
             decoder->block_length)) {
            decoder->status = GOB_STATUS_STRUCT_FIELD_NAME_NOT_PRESENT;
            ws_warning("struct field name not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }

        size_t field_delta_offset = decoder->cursor.offset;

        // Read field delta for type identifier.
        read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - decoder->block_offset >
             decoder->block_length)) {
            decoder->status = GOB_STATUS_STRUCT_FIELD_OFFSET_NOT_PRESENT;
            ws_warning("struct field offset for field %d not present", i);
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }

        type_index += field_delta;

        // Read field type id.
        size_t trailing_id_offset = decoder->cursor.offset;

        read = gob_decode_int(&decoder->cursor, &type_id);

        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - decoder->block_offset >
             decoder->block_length)) {
            decoder->status = GOB_STATUS_STRUCT_FIELD_TYPE_ID_NOT_PRESENT;
            ws_warning("struct field type identifier for field %zu not present",
                       type_index);
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }

        // Read end of field marker (0).
        size_t end_type_offset = decoder->cursor.offset;
        read = gob_decode_end_type(&decoder->cursor);

        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - decoder->block_offset >
             decoder->block_length)) {
            decoder->status = GOB_STATUS_STRUCT_END_FIELD_OFFSET_NOT_PRESENT;
            ws_warning("struct end of field %zu not present", type_index);
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }

        gob_type_encoding_t *field_type =
            wmem_new0(decoder->allocator, gob_type_encoding_t);

        field_type->offset = offset;
        field_type->length = decoder->cursor.offset - offset;
        field_type->id = type_id;
        field_type->name_length_offset = name_length_offset;
        field_type->name_offset = name_offset;
        field_type->name_length = field_delta_offset - name_offset;
        field_type->trailing_id = type_id;
        field_type->trailing_id_offset = trailing_id_offset;
        field_type->end_type_offset = end_type_offset;

        wmem_map_insert(type_definition, GINT_TO_POINTER(type_index),
                        field_type);
    }

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

/**
 * Decode array type information. Store it in the specified type definition.
 */
static int
gob_decode_type_array(gob_decoder_t *decoder, wmem_map_t *type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    uint64_t field_delta;
    size_t type_index = 0;
    int read;
    int64_t type_id;

    size_t offset = decoder->cursor.offset;

    // Read field delta.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_ARRAY_OFFSET_NOT_PRESENT;
        ws_warning("Array offset not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    type_index += field_delta;

    // Read type id.
    size_t type_id_offset = decoder->cursor.offset;

    read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_ARRAY_TYPE_ID_NOT_PRESENT;
        ws_warning("Array type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    gob_type_encoding_t *field_type =
        (gob_type_encoding_t *)wmem_new0(decoder->allocator,
                                         gob_type_encoding_t);

    field_type->offset = offset;
    field_type->length = decoder->cursor.offset - offset;
    field_type->id = type_id;
    field_type->id_offset = type_id_offset;

    wmem_map_insert(type_definition, GINT_TO_POINTER(type_index),
                    field_type);

    // Read field delta.
    offset = decoder->cursor.offset;

    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_ARRAY_OFFSET_NOT_PRESENT;
        ws_warning("Array offset not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    type_index += field_delta;

    // Read type id. This is actually the array size.
    type_id_offset = decoder->cursor.offset;

    read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_ARRAY_SIZE_NOT_PRESENT;
        ws_warning("Array size not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    field_type =
        (gob_type_encoding_t*)wmem_new0(decoder->allocator,
                                        gob_type_encoding_t);

    field_type->offset = offset;
    field_type->length = decoder->cursor.offset - offset;
    field_type->id = type_id;
    field_type->id_offset = type_id_offset;

    wmem_map_insert(type_definition, GINT_TO_POINTER(type_index),
                    field_type);

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

static int
gob_decode_type_slice(gob_decoder_t *decoder, wmem_map_t *type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    size_t type_index = 0;
    int read;
    int64_t type_id;
    uint64_t field_delta;
    size_t offset = decoder->cursor.offset;

    // Read field delta.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_SLICE_OFFSET_NOT_PRESENT;
        ws_warning("Slice offset not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    type_index += field_delta;

    // Read type id.
    size_t type_id_offset = decoder->cursor.offset;

    read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_SLICE_TYPE_ID_NOT_PRESENT;
        ws_warning("Slice type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    gob_type_encoding_t *field_type =
        (gob_type_encoding_t *)wmem_new0(decoder->allocator,
                                         gob_type_encoding_t);

    field_type->offset = offset;
    field_type->length = decoder->cursor.offset - offset;
    field_type->id = type_id;
    field_type->id_offset = type_id_offset;

    wmem_map_insert(type_definition, GINT_TO_POINTER(type_index),
                    field_type);

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

static int
gob_decode_type_map(gob_decoder_t *decoder, wmem_map_t *type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    size_t type_index = 0;
    uint64_t field_delta;
    int read;
    int64_t type_id;
    size_t offset = decoder->cursor.offset;

    // Read field delta.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_MAP_OFFSET_NOT_PRESENT;
        ws_warning("Map offset not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    type_index += field_delta;

    // Read type id.
    size_t id_offset = decoder->cursor.offset;

    read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_MAP_KEY_TYPE_ID_NOT_PRESENT;
        ws_warning("Map key type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    gob_type_encoding_t *field_type =
        (gob_type_encoding_t *)wmem_new0(decoder->allocator,
                                         gob_type_encoding_t);

    field_type->offset = offset;
    field_type->length = decoder->cursor.offset - offset;
    field_type->id = type_id;
    field_type->id_offset = id_offset;

    wmem_map_insert(type_definition, GINT_TO_POINTER(type_index),
                    field_type);

    // Read field delta.
    offset = decoder->cursor.offset;

    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_MAP_OFFSET_NOT_PRESENT;
        ws_warning("Map offset not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    type_index += field_delta;

    // Read type id.
    id_offset = decoder->cursor.offset;

    read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - decoder->block_offset >
         decoder->block_length)) {
        decoder->status = GOB_STATUS_MAP_VALUE_TYPE_ID_NOT_PRESENT;
        ws_warning("Map value type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    field_type = (gob_type_encoding_t *)wmem_new0(decoder->allocator,
                                                  gob_type_encoding_t);

    field_type->offset = offset;
    field_type->length = decoder->cursor.offset - offset;
    field_type->id = type_id;
    field_type->id_offset = id_offset;

    wmem_map_insert(type_definition, GINT_TO_POINTER(type_index), field_type);

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

/**
 * Extract the type definition found at the present buffer position.
 */
static int
gob_decode_type_definition(gob_decoder_t *decoder,
                           wmem_map_t **type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    int read;
    uint64_t length;
    size_t offset = decoder->cursor.offset;

    // Read type length.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &length);

    if (read < 0) {
        decoder->status = GOB_STATUS_TYPE_LENGTH_NOT_PRESENT;
        ws_warning("Type length not present");
        return -1;
    }

    if (length + read > decoder->cursor.remaining_length) {
        decoder->status = GOB_STATUS_INVALID_TYPE_LENGTH;
        ws_warning("Invalid type length %" PRIu64, length);
        return -1;
    }

    decoder->block_offset = decoder->cursor.offset;
    decoder->block_length = length;

    read = gob_decode_type_definition_common(decoder, type_definition);

    if (read < 0) {
        return read;
    }

    if ((uint64_t)read != length) {
        decoder->status = GOB_STATUS_TYPE_LENGTH_MISMATCH;
        ws_warning("Invalid type length: Read %" PRIu64 " instead of %" PRIu64,
                   (uint64_t)read, length);
        return -1;
    }

    // Update type offset and length.
    gob_type_encoding_t *type_encoding =
        wmem_map_lookup(*type_definition, GINT_TO_POINTER(0));

    if (!type_encoding) {
        decoder->status = GOB_STATUS_TYPE_UPDATE_FAILURE;
        ws_warning("Failed to update type offset and length");
        return -1;
    }

    type_encoding->encoded_length = length;
    type_encoding->offset = offset;
    type_encoding->length = decoder->cursor.offset - offset;

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

/**
 * Extract the inline type definition found at the present buffer position.
 * Inline type definition is a type definition that is found inside the data
 * block, present because it replaces a field defined as an interface.
 */
static int
gob_decode_inline_type(gob_decoder_t *decoder, wmem_map_t **type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    int read;
    size_t name_length_offset;
    size_t name_offset;
    size_t name_length;

    // Read string (interface type name).
    name_length_offset = decoder->cursor.offset;
    read = gob_decode_string(&decoder->cursor, &name_offset);

    if (read < 0 ||
        (decoder->cursor.offset >
         decoder->block_offset + decoder->block_length)) {
        decoder->status = GOB_STATUS_INTERFACE_NAME_NOT_PRESENT;
        ws_warning("Interface type name not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    name_length = read;

    read = gob_decode_type_definition_common(decoder, type_definition);

    if (read < 0 ||
        (decoder->cursor.offset >
         decoder->block_offset + decoder->block_length)) {
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return read;
    }

    gob_type_encoding_t *type_encoding =
        wmem_map_lookup(*type_definition, GINT_TO_POINTER(0));

    type_encoding->interface_name_length_offset = name_length_offset;
    type_encoding->interface_name_offset = name_offset;
    type_encoding->interface_name_length = name_length;

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

static int
gob_decode_type_definition_common(gob_decoder_t *decoder,
                                  wmem_map_t **type_definition) {
    size_t remaining_length = decoder->cursor.remaining_length;
    int64_t type_id;
    uint64_t container_type_id;
    uint64_t common_type;
    uint64_t field_delta;
    size_t type_index = 0;
    int64_t trailing_type_id;
    size_t offset = decoder->cursor.offset;

    // Read type id.
    int read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->block_length > 0 && (size_t)read > decoder->block_length)) {
        decoder->status = GOB_STATUS_TYPE_ID_NOT_PRESENT;
        ws_warning("Type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    if (is_predefined_type(type_id)) {
        // This is a base type. Nothing more to decode.
        *type_definition = wmem_map_new(decoder->allocator,
                                        g_direct_hash, g_direct_equal);

        gob_type_encoding_t *type_encoding =
            (gob_type_encoding_t*)wmem_new0(decoder->allocator,
                                            gob_type_encoding_t);

        type_encoding->id = type_id;
        type_encoding->id_offset = offset;
        type_encoding->trailing_id = type_id;

        wmem_map_insert(*type_definition, GINT_TO_POINTER(type_index),
                        type_encoding);

        return (int)(remaining_length - decoder->cursor.remaining_length);
    }

    // This is a container type, one of struct, array, map or slice.
    size_t container_id_offset = decoder->cursor.offset;

    // Read type delta.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &container_type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_CONTAINER_TYPE_NOT_PRESENT;
        ws_warning("Container type not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    // Read offset to commonType. Verify that byte is 1.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &common_type);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_COMMON_TYPE_NOT_PRESENT;
        ws_warning("commonType value not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    if (common_type != 1) {
        decoder->status = GOB_STATUS_INVALID_COMMON_TYPE;
        ws_warning("Invalid commonType value %" PRIu64 " for type identifier %"
                   PRIi64, common_type, type_id);
        return -1;
    }

    // Read field delta.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_TYPE_NAME_OFFSET_NOT_PRESENT;
        ws_warning("Type name offset not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    if (field_delta != 1 && field_delta != 2) {
        decoder->status = GOB_STATUS_INVALID_TYPE_NAME_OFFSET;
        ws_warning("Invalid type name offset value %" PRIu64, field_delta);
        return -1;
    }

    size_t name_length_offset = 0;
    size_t name_offset = 0;
    size_t field_delta_offset = 0;

    if (field_delta == 1) {
        // Read string (type name).
        name_length_offset = decoder->cursor.offset;

        read = gob_decode_string(&decoder->cursor, &name_offset);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_TYPE_NAME_NOT_PRESENT;
            ws_warning("Type name not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }

        field_delta_offset = decoder->cursor.offset;

        // Read field delta.
        read = gob_decode_unsigned_long_long(&decoder->cursor, &field_delta);

        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - offset > decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_TYPE_ID_NOT_PRESENT;
            ws_warning("Offset for type identifier not found");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return -1;
        }
    }

    size_t trailing_type_id_offset = decoder->cursor.offset;

    // Read type id.
    read = gob_decode_int(&decoder->cursor, &trailing_type_id);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_TRAILING_TYPE_ID_NOT_PRESENT;
        ws_warning("Trailing type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    if (trailing_type_id != -type_id) {
        decoder->status = GOB_STATUS_INVALID_TRAILING_TYPE_ID;
        ws_warning("Invalid trailing type identifier: %" PRIi64 " != %" PRIi64,
                   -type_id, trailing_type_id);
        return -1;
    }

    // Read end of metadata marker (0).
    size_t end_type_offset = decoder->cursor.offset;

    read = gob_decode_end_type(&decoder->cursor);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_END_TYPE_NOT_PRESENT;
        ws_warning("End type not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    *type_definition = wmem_map_new(decoder->allocator, g_direct_hash,
                                    g_direct_equal);

    gob_type_encoding_t *type_encoding =
        (gob_type_encoding_t*)wmem_new0(decoder->allocator,
                                        gob_type_encoding_t);

    type_encoding->id = type_id;
    type_encoding->id_offset = offset;
    type_encoding->container_id = container_type_id;
    type_encoding->container_id_offset = container_id_offset;
    if (name_offset != 0) {
        type_encoding->name_length_offset = name_length_offset;
        type_encoding->name_offset = name_offset;
        type_encoding->name_length = field_delta_offset - name_offset;
    }
    type_encoding->trailing_id = trailing_type_id;
    type_encoding->trailing_id_offset = trailing_type_id_offset;
    type_encoding->end_type_offset = end_type_offset;

    wmem_map_insert(*type_definition, GINT_TO_POINTER(type_index),
                    type_encoding);

    gob_data_type_t data_type =
        gob_decoder_base_type_from_container_type(container_type_id);

    switch (data_type) {
    case GOB_TYPE_ARRAY:
        read = gob_decode_type_array(decoder, *type_definition);
        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - offset > decoder->block_length)) {
            return -1;
        }
        break;
    case GOB_TYPE_STRUCT:
        read = gob_decode_type_fields(decoder, *type_definition);
        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - offset > decoder->block_length)) {
            return -1;
        }
        break;
    case GOB_TYPE_SLICE:
        read = gob_decode_type_slice(decoder, *type_definition);
        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - offset > decoder->block_length)) {
            return -1;
        }
        break;
    case GOB_TYPE_MAP:
        read = gob_decode_type_map(decoder, *type_definition);
        if (read < 0 ||
            (decoder->block_length > 0 &&
             decoder->cursor.offset - offset > decoder->block_length)) {
            return -1;
        }
        break;
    default:
        break;
    }

    // Read end of field marker (0).
    read = gob_decode_end_type(&decoder->cursor);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_END_TYPE_NOT_PRESENT;
        ws_warning("End type %zu (common 1st)", type_index);
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    // Read end of field marker (0).
    read = gob_decode_end_type(&decoder->cursor);

    if (read < 0 ||
        (decoder->block_length > 0 &&
         decoder->cursor.offset - offset > decoder->block_length)) {
        decoder->status = GOB_STATUS_END_TYPE_NOT_PRESENT;
        ws_warning("End type not present %zu (common 2nd)",
                   type_index);
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return -1;
    }

    return (int)(remaining_length - decoder->cursor.remaining_length);
}

/**
 * Determine the last type index associated with the specified type.
 */
static size_t
get_last_type_index(wmem_map_t *type_definitions, int64_t type_id) {
    wmem_map_t *type_definition =
        wmem_map_lookup(type_definitions, GINT_TO_POINTER(type_id));

    if (type_definition == NULL) {
        return 0;
    }

    for (int i = 1; ; i++) {
        gob_type_encoding_t *field_type =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(i));

        if (field_type == NULL) {
            return i - 1;
        }
    }

    return 0;
}

/**
 * Read from the specified buffer the value of the specified type and
 * return this value wrapped around the appropriate gob data representation.
 *
 * @param decoder The Gob decoder
 * @param type_encoding The type encoding associated with the Gob stream
 *
 * @return The Gob decoded representation
 *
 * Note: This function is potentially recursive, but the fact that we are
 * progressing the cursor in the decoder instance as we are traversing the
 * binary representation, this function can only be invoked a finite number of
 * times. When the cursor reaches the end of the binary stream, the decoding
 * stops.
 */
static gob_data_t *
// NOLINTNEXTLINE(misc-no-recursion)
get_gob_data(gob_decoder_t *decoder, gob_type_encoding_t *type_encoding) {
    int read;
    uint64_t ull;
    int64_t integer;
    uint64_t flipped;
    double f;
    double real;
    double imaginary;
    gob_data_t *data;
    size_t offset = decoder->cursor.offset;
    uint64_t slice_size;
    int64_t type_id = type_encoding->id;
    size_t name_offset;
    size_t name_length;
    const uint8_t *name;
    gob_data_t *child;

    if (type_id < 0) {
        type_id = -type_id;
    }

    switch (type_id) {
    case GOB_TYPE_BOOL:
        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);
        if (read < 0) {
            return NULL;
        }
        data = gob_data_boolean(decoder->allocator, ull);
        if (!data) {
            return NULL;
        }
        data->offset = offset;
        data->length = decoder->cursor.offset - offset;
        return data;
    case GOB_TYPE_INT:
        read = gob_decode_int(&decoder->cursor, &integer);
        if (read < 0) {
            return NULL;
        }
        data = gob_data_integer(decoder->allocator, integer);
        if (!data) {
            return NULL;
        }
        data->offset = offset;
        data->length = decoder->cursor.offset - offset;
        return data;
    case GOB_TYPE_UINT:
        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);
        if (read < 0) {
            return NULL;
        }
        data = gob_data_unsigned_integer(decoder->allocator, ull);
        if (!data) {
            return NULL;
        }
        data->offset = offset;
        data->length = decoder->cursor.offset - offset;
        return data;
    case GOB_TYPE_FLOAT:
        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);
        if (read < 0) {
            return NULL;
        }

        flipped = gob_reverse_uint64(ull);

        memcpy(&f, &flipped, sizeof(uint64_t));
        data = gob_data_float(decoder->allocator, f);
        if (!data) {
            return NULL;
        }
        data ->offset = offset;
        data->length = decoder->cursor.offset - offset;
        return data;
    case GOB_TYPE_BYTE_SLICE:
        // Read slice length.
        read = gob_decode_unsigned_long_long(&decoder->cursor, &slice_size);
        if (read < 0) {
            return NULL;
        }
        if (decoder->cursor.remaining_length < slice_size) {
            return NULL;
        }
        char *str = wmem_alloc(decoder->allocator, slice_size * 2 + 1);
        if (!str) {
            return NULL;
        }
        for (int i = 0; i < (int)slice_size; i++) {
            uint8_t b = tvb_get_uint8(decoder->cursor.tvb,
                                      (unsigned)decoder->cursor.offset);
            snprintf(&str[i * 2], 3, "%02x", b);
            decoder->cursor.offset++;
            decoder->cursor.remaining_length--;
        }
        str[slice_size * 2] = '\0';
        data = gob_data_byte_slice(decoder->allocator, str);
        wmem_free(decoder->allocator, str);
        if (!data) {
            return NULL;
        }
        data->offset = offset;
        data->length = decoder->cursor.offset - offset;
        return data;
    case GOB_TYPE_STRING:
        // Read string.
        read = gob_decode_string(&decoder->cursor, &name_offset);

        if (read < 0) {
            return NULL;
        }

        name_length = decoder->cursor.offset - name_offset;

        const uint8_t *name_str = tvb_get_string_enc(decoder->allocator,
                                                     decoder->cursor.tvb,
                                                     (int)name_offset,
                                                     (int)name_length,
                                                     ENC_UTF_8);

        if (!name_str) {
            return NULL;
        }

        data = gob_data_stringn(decoder->allocator, (const char *)name_str,
                                name_length);

        if (!data) {
            return NULL;
        }

        data->offset = offset;
        data->length = decoder->cursor.offset - offset;
        return data;
    case GOB_TYPE_COMPLEX:
        read = gob_decode_complex_number(&decoder->cursor, &real, &imaginary);

        if (read < 0) {
            return NULL;
        }

        gob_data_t *complex = gob_data_complex(decoder->allocator, real, imaginary);

        if (!complex) {
            return NULL;
        }

        complex->offset = offset;
        complex->length = decoder->cursor.offset - offset;
        return complex;
    default:
        name = tvb_get_string_enc(decoder->allocator,
                                  decoder->cursor.tvb,
                                  (int)type_encoding->name_offset,
                                  (int)type_encoding->name_length,
                                  ENC_UTF_8);

        if (!name) {
            return NULL;
        }

        child = NULL;
        decode_data_from_type_definition(decoder, type_id,
                                         (const char *)name, &child);
        if (decoder->status == GOB_STATUS_OK) {
            child->offset = offset;
            child->length = decoder->cursor.offset - offset;
        }
        return child;
    }

    return NULL;
}

/**
 * Determine the default gob value associated with the specific type.
 */
static gob_data_t *
get_default_data(gob_decoder_t *decoder, int64_t type_id) {
    gob_data_t *data = NULL;
    size_t offset = decoder->cursor.offset;

    switch (type_id) {
    case GOB_TYPE_BOOL:
        data = gob_data_boolean(decoder->allocator, false);
        break;
    case GOB_TYPE_INT:
    case GOB_TYPE_UINT:
        data = gob_data_integer(decoder->allocator, 0);
        break;
    case GOB_TYPE_FLOAT:
        data = gob_data_float(decoder->allocator, 0);
        break;
    case GOB_TYPE_BYTE_SLICE:
        data = gob_data_byte_slice(decoder->allocator, "");
        break;
    case GOB_TYPE_STRING:
        data = gob_data_string(decoder->allocator, "");
        break;
    case GOB_TYPE_COMPLEX:
        data = gob_data_complex(decoder->allocator, 0.0, 0.0);
        break;
    default:
        break;
    }

    if (data != NULL) {
        gob_data_set_default(data);
        data->offset = offset;
        data->length = 0;
    }

    return data;
}

static int64_t
get_interface_type_id(int64_t type_id, int64_t parent_type_id, size_t instance_id) {
    if (is_predefined_type(type_id)) {
        return (int64_t)parent_type_id << 24 | (int64_t)instance_id << 16 | type_id;
    }

    return type_id;
}

static gob_type_encoding_t *
gob_decode_interface(gob_decoder_t *decoder, int64_t field_type_id,
                     int64_t parent_type_id, size_t instance_id) {
    wmem_map_t *type_definition = NULL;

    if (field_type_id != GOB_TYPE_INTERFACE) {
        return NULL;
    }

    // Read inline type definition.
    size_t offset = decoder->cursor.offset;

    int read = gob_decode_inline_type(decoder, &type_definition);

    if (read < 0 ||
        (decoder->cursor.offset >
         decoder->block_offset + decoder->block_length)) {
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return NULL;
    }

    // Add inline type to type definitions.
    gob_type_encoding_t *type_encoding =
        wmem_map_lookup(type_definition, GINT_TO_POINTER(0));

    if (type_encoding == NULL) {
        return NULL;
    }

    int64_t implicit_type_id =
        get_interface_type_id(type_encoding->trailing_id,
                              parent_type_id, instance_id);

    if (wmem_map_lookup(decoder->type_definitions,
                        GINT_TO_POINTER(implicit_type_id)) != NULL) {
        // No need to add it. Already present.
    }
    else {
        type_encoding->offset = offset;

        wmem_map_insert(decoder->type_definitions,
                        GINT_TO_POINTER(implicit_type_id),
                        type_definition);
        wmem_list_append(decoder->type_definition_identifiers,
                         GINT_TO_POINTER(implicit_type_id));
    }

    if (!is_predefined_type(type_encoding->id)) {
        // Read data length. This is the length of the next data block.
        uint64_t data_length;

        type_encoding->interface_fragment_length_offset = decoder->cursor.offset;

        read = gob_decode_unsigned_long_long(&decoder->cursor, &data_length);

        if (read < 0) {
            decoder->status = GOB_STATUS_INTERFACE_DATA_FRAGMENT_LENGTH_NOT_PRESENT;
            ws_warning("Interface data fragment length not present");
            return NULL;
        }

        type_encoding->interface_fragment_length_length = read;
        type_encoding->interface_fragment_length = data_length;

        decoder->block_length = data_length;
        decoder->block_offset = decoder->cursor.offset;

        // Read interface type id.
        int64_t type_id;

        type_encoding->interface_id_offset = decoder->cursor.offset;

        read = gob_decode_int(&decoder->cursor, &type_id);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_INTERFACE_TYPE_ID_NOT_PRESENT;
            ws_warning("Interface type identifier not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return NULL;
        }

        type_encoding->interface_id = type_id;
    }

    // Read data length. This is data length of the data associated with
    // inline type definition.
    uint64_t ull;

    type_encoding->interface_data_length_offset = decoder->cursor.offset;

    read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);

    if (read < 0 ||
        (decoder->cursor.offset >
         decoder->block_offset + decoder->block_length)) {
        decoder->status = GOB_STATUS_INTERFACE_TYPE_LENGTH_NOT_PRESENT;
        ws_warning("Interface type length not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return NULL;
    }

    type_encoding->interface_data_length_length = read;
    type_encoding->interface_data_length = ull;

    if (type_encoding->offset != 0) {
        type_encoding->length = decoder->cursor.offset - offset;
    }

    if (is_predefined_type(type_encoding->id)) {
        // Read offset.
        size_t data_offset = decoder->cursor.offset;

        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_INTERFACE_OFFSET_NOT_PRESENT;
            ws_warning("Interface offset for predefined type not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return NULL;
        }

        type_encoding->name_offset = data_offset;
    }

    return type_encoding;
}

/**
 * Parse the data expressed as a byte stream at the current cursor using
 * specified type definition to interpret the bytes in the byte stream.
 */
static void
// NOLINTNEXTLINE(misc-no-recursion)
decode_data_from_type_definition(gob_decoder_t *decoder, int64_t type_id,
                                 const char *type_name, gob_data_t **root) {
    size_t type_index = 0;
    int read;
    uint64_t ull;
    int64_t int_value;
    double f;
    double real;
    double imaginary;
    bool failure = false;
    uint64_t flipped;
    char *str;
    size_t i;
    size_t offset = decoder->cursor.offset;
    size_t name_offset;

    if (*root != NULL) {
        (*root)->offset = offset;
    }

    switch (type_id) {
    case GOB_TYPE_BOOL:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for boolean value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_BOOL_NOT_PRESENT;
            ws_warning("Boolean value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        *root = gob_data_boolean(decoder->allocator, ull);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        return;
    case GOB_TYPE_INT:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for integer value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        read = gob_decode_int(&decoder->cursor, &int_value);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_INT_NOT_PRESENT;
            ws_warning("Integer value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        *root = gob_data_integer(decoder->allocator, int_value);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        return;
    case GOB_TYPE_UINT:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for unsigned integer value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_UINT_NOT_PRESENT;
            ws_warning("Unsigned integer value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        *root = gob_data_unsigned_integer(decoder->allocator, ull);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        return;
    case GOB_TYPE_FLOAT:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for float value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_FLOAT_NOT_PRESENT;
            ws_warning("Float value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        flipped = gob_reverse_uint64(ull);

        memcpy(&f, &flipped, sizeof(uint64_t));
        *root = gob_data_float(decoder->allocator, f);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        return;
    case GOB_TYPE_BYTE_SLICE:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for byte slice value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        // Read byte slice length.
        read = gob_decode_unsigned_long_long(&decoder->cursor, &ull);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_BYTE_SLICE_LENGTH_NOT_PRESENT;
            ws_warning("Byte slice length not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        if (decoder->cursor.remaining_length < ull) {
           decoder->status = GOB_STATUS_INVALID_BYTE_SLICE_LENGTH;
           ws_warning("Byte slice invalid length");
           return;
        }

        str = wmem_alloc(decoder->allocator, ull * 2 + 1);
        for (i = 0; i < (size_t)ull; i++) {
            uint8_t b = tvb_get_uint8(decoder->cursor.tvb,
                                      (unsigned)decoder->cursor.offset);
            snprintf(&str[i * 2], 3, "%02x", b);
            decoder->cursor.offset++;
            decoder->cursor.remaining_length--;
        }
        str[ull * 2] = '\0';
        *root = gob_data_byte_slice(decoder->allocator, str);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        wmem_free(decoder->allocator, str);
        return;
    case GOB_TYPE_STRING:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for string value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        read = gob_decode_string(&decoder->cursor, &name_offset);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_STRING_NOT_PRESENT;
            ws_warning("String value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        size_t name_length = read - (name_offset - offset);

        const uint8_t *name_str = tvb_get_string_enc(decoder->allocator,
                                                     decoder->cursor.tvb,
                                                     (int)name_offset,
                                                     (int)name_length,
                                                     ENC_UTF_8);

        *root = gob_data_string(decoder->allocator, (const char *)name_str);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        return;
    case GOB_TYPE_COMPLEX:
        read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT;
            ws_warning("Offset for complex number not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        read = gob_decode_complex_number(&decoder->cursor, &real, &imaginary);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_COMPLEX_NOT_PRESENT;
            ws_warning("Complex number value not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            return;
        }

        *root = gob_data_complex(decoder->allocator, real, imaginary);
        (*root)->offset = offset;
        (*root)->length = decoder->cursor.offset - offset;
        return;
    default:
        break;
    }

    wmem_map_t *type_definition =
        wmem_map_lookup(decoder->type_definitions, GINT_TO_POINTER(type_id));

    if (type_definition == NULL) {
        return;
    }

    gob_type_encoding_t *type_encoding =
        wmem_map_lookup(type_definition, GINT_TO_POINTER(0));

    if (type_encoding == NULL) {
        return;
    }

    int64_t container_type_id = (int64_t)type_encoding->trailing_id;

    bool unnamed_type = (type_encoding->name_offset == 0);

    gob_type_encoding_t *field_type;

    gob_data_type_t data_type =
        gob_decoder_base_type_from_container_type(type_encoding->container_id);

    gob_data_t *array;
    gob_data_t *slice;
    size_t last_type_index;

    switch (data_type) {
    case GOB_TYPE_ARRAY:
        array = gob_data_array(decoder->allocator, container_type_id);

        type_index = 1;

        field_type =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(type_index));

        if (field_type == NULL) {
            decoder->status = GOB_STATUS_ARRAY_TYPE_DEFINITION_NOT_PRESENT;
            ws_warning("Failed to retrieve array element type defined "
                       "for type %" PRIi64, type_id);
            break;
        }

        int64_t array_field_type_id = field_type->id;

        if (unnamed_type) {
            read =
                gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

            if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
                decoder->status = GOB_STATUS_ARRAY_OFFSET_LENGTH_NOT_PRESENT;
                ws_warning("Offset before array length not found or invalid");
                if (read > 0) {
                    decoder->cursor.offset -= read;
                }
                break;
            }
        }

        uint64_t array_size;

        read = gob_decode_unsigned_long_long(&decoder->cursor, &array_size);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_ARRAY_LENGTH_NOT_PRESENT;
            ws_warning("Array length not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            break;
        }

        // Check that array size matches type definition.
        gob_type_encoding_t *field_type_size =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(2));

        if (field_type_size == NULL) {
            decoder->status = GOB_STATUS_ARRAY_TYPE_DEFINITION_NOT_PRESENT;
            ws_warning("Failed to retrieve array length defined for type %"
                       PRIi64, type_id);
            break;
        }

        if ((uint64_t)field_type_size->id != array_size) {
            decoder->status = GOB_STATUS_ARRAY_LENGTH_MISMATCH;
            ws_warning("Array length mismatch: %" PRIu64
                       " does not match type definition %" PRIi64,
                       array_size, field_type_size->id);
            break;
        }

        for (i = 0; i < (size_t)array_size; i++) {
            gob_type_encoding_t *interface_type =
                gob_decode_interface(decoder, array_field_type_id,
                                     container_type_id, i);

            if (interface_type == NULL) {
                if (decoder->status != GOB_STATUS_OK)
                    break;
            }
            else {
                field_type = interface_type;
            }

            gob_data_t *data = get_gob_data(decoder, field_type);

            if (data == NULL) {
                break;
            }

            gob_data_array_append(array, data);
        }

        if (i < (size_t)array_size) {
            break;
        }

        array->offset = offset;
        array->length = decoder->cursor.offset - array->offset;

        if (*root == NULL) {
            // This is a new type. Create root for data representation.
            *root = array;
        }
        else {
            gob_data_map_set(*root,
                             gob_data_string(decoder->allocator, type_name),
                             array);
            (*root)->offset = offset;
            (*root)->length = decoder->cursor.offset - offset;
        }

        break;
    case GOB_TYPE_SLICE:
        slice = gob_data_slice(decoder->allocator, container_type_id);

        if (unnamed_type) {
            read = gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

            if (read < 0 ||
                (decoder->cursor.offset >
                 decoder->block_offset + decoder->block_length)) {
                decoder->status = GOB_STATUS_SLICE_DATA_OFFSET_NOT_PRESENT;
                ws_warning("Slice offset not present or invalid");
                if (read > 0) {
                    decoder->cursor.offset -= read;
                }
                break;
            }
        }

        uint64_t slice_count;

        read = gob_decode_unsigned_long_long(&decoder->cursor, &slice_count);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_SLICE_SIZE_NOT_PRESENT;
            ws_warning("Slice size not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            break;
        }

        field_type =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(1));

        if (field_type == NULL) {
            break;
        }

        int64_t slice_field_type_id = field_type->id;

        for (i = 0; i < (size_t)slice_count; i++) {
            gob_type_encoding_t *interface_type =
                gob_decode_interface(decoder, slice_field_type_id,
                                     container_type_id, i);

            if (interface_type == NULL) {
                if (decoder->status != GOB_STATUS_OK)
                    break;
            }
            else {
                field_type = interface_type;
            }

            gob_data_t *data = get_gob_data(decoder, field_type);

            if (data == NULL) {
                break;
            }

            gob_data_slice_append(slice, data);
        }

        if (i < (size_t)slice_count) {
            break;
        }

        slice->offset = offset;
        slice->length = decoder->cursor.offset - slice->offset;

        if (*root == NULL) {
            // This is a new type. Create root for data representation.
            *root = slice;
        }
        else {
            gob_data_t *key = gob_data_string(decoder->allocator, type_name);
            gob_data_map_set(*root, key, slice);
            (*root)->offset = offset;
            (*root)->length = decoder->cursor.offset - offset;
        }

        break;
    case GOB_TYPE_STRUCT:
        last_type_index = get_last_type_index(decoder->type_definitions,
                                              container_type_id);
        uint64_t type_offset;
        bool end = false;

        failure = false;

        while (true) {
            if (type_index == last_type_index) {
                // We processed the last field in structure. No more fields to
                // process.
                break;
            }

            // Read offset.
            size_t type_offset_offset = decoder->cursor.offset;
            read = gob_decode_unsigned_long_long(&decoder->cursor, &type_offset);

            if (read < 0 ||
                (decoder->cursor.offset >
                 decoder->block_offset + decoder->block_length)) {
                decoder->status = GOB_STATUS_STRUCT_DATA_FIELD_OFFSET_NOT_PRESENT;
                ws_warning("struct data field offset for type %" PRIi64
                           " not present", type_id);
                if (read > 0) {
                    decoder->cursor.offset -= read;
                }
                failure = true;
                break;
            }

            if (type_index + type_offset > last_type_index) {
                decoder->status = GOB_STATUS_STRUCT_DATA_INVALID_FIELD_OFFSET;
                ws_warning("struct data invalid field offset %" PRIu64
                           " for type %" PRIi64, type_offset, type_id);
                failure = true;
                break;
            }

            if (type_offset != 1) {
                size_t last;

                if (type_offset == 0) {
                    last = last_type_index + 1;
                }
                else {
                    last = type_index + type_offset;
                }

                for (i = type_index + 1; i < last; i++ ) {
                    // Set default value for fields that are skipped.
                    field_type =
                        wmem_map_lookup(type_definition, GINT_TO_POINTER(i));

                    if (field_type == NULL) {
                        break;
                    }

                    gob_data_t *data = get_default_data(decoder, field_type->id);

                    if (data == NULL) {
                        break;
                    }

                    if (*root == NULL) {
                        // This is a new type. Create root for data representation.
                        *root = gob_data_struct(decoder->allocator,
                                                container_type_id);
                        (*root)->offset = offset;
                    }

                    gob_data_struct_set(*root, i, data);
                }
            }

            if (type_offset == 0) {
                // We have reached end of struct.
                end = true;
                gob_data_t *end_data =
                    gob_data_unsigned_integer(decoder->allocator, type_offset);
                end_data->offset = type_offset_offset;
                end_data->length = read;
                gob_data_struct_set(*root, last_type_index + 1, end_data);
                break;
            }

            type_index += type_offset;

            field_type =
                wmem_map_lookup(type_definition, GINT_TO_POINTER(type_index));

            if (field_type == NULL) {
                decoder->status =
                    GOB_STATUS_STRUCT_FIELD_DEFINITION_NOT_PRESENT;
                ws_warning("Failed to find field definition %zu for struct %"
                           PRIi64, type_index, type_id);
                failure = true;
                break;
            }

            gob_type_encoding_t *interface_type =
                gob_decode_interface(decoder, field_type->id,
                                     container_type_id, type_index);

            if (interface_type == NULL) {
                if (decoder->status != GOB_STATUS_OK) {
                    failure = true;
                    break;
                }
            }
            else {
                field_type = interface_type;
            }

            gob_data_t *data = get_gob_data(decoder, field_type);

            if (data == NULL) {
                failure = true;
                break;
            }

            if (*root == NULL) {
                // This is a new type. Create root for data representation.
                *root = gob_data_struct(decoder->allocator,
                                        type_encoding->trailing_id);
                (*root)->offset = offset;
            }

            gob_data_struct_set(*root, type_index, data);
        }

        if (failure) {
            break;
        }

        if (!end) {
            // Read end of structure.
            gob_type_encoding_t end_type_encoding;
            end_type_encoding.id = GOB_TYPE_UINT;
            gob_data_t *data = get_gob_data(decoder, &end_type_encoding);

            if (data == NULL) {
                decoder->status = GOB_STATUS_STRUCT_DATA_END_FIELD_OFFSET_NOT_PRESENT;
                break;
            }

            // Check that end type offset is set to 0.
            if (!gob_data_is_unsigned_integer(data) ||
                gob_data_unsigned_integer_value(data) != 0) {
                decoder->status = GOB_STATUS_STRUCT_DATA_INVALID_END_FIELD_OFFSET;
                (*root)->length =
                    decoder->cursor.offset - data->length - (*root)->offset;
                break;
            }

            gob_data_struct_set(*root, last_type_index + 1, data);
        }

        (*root)->length = decoder->cursor.offset - (*root)->offset;
        break;
    case GOB_TYPE_MAP:
        if (unnamed_type) {
           read =
               gob_decode_unsigned_long_long_expected_value(&decoder->cursor, 0);

           if (read < 0 ||
               (decoder->cursor.offset >
                decoder->block_offset + decoder->block_length)) {
               decoder->status = GOB_STATUS_MAP_DATA_OFFSET_NOT_PRESENT;
               ws_warning("Map data offset not present or invalid");
               if (read > 0) {
                   decoder->cursor.offset -= read;
               }
               break;
           }
        }

        uint64_t map_count;

        read = gob_decode_unsigned_long_long(&decoder->cursor, &map_count);

        if (read < 0 ||
            (decoder->cursor.offset >
             decoder->block_offset + decoder->block_length)) {
            decoder->status = GOB_STATUS_MAP_DATA_SIZE_NOT_PRESENT;
            ws_warning("Map data size not present");
            if (read > 0) {
                decoder->cursor.offset -= read;
            }
            break;
        }

        gob_type_encoding_t *key_field_type =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(1));

        if (key_field_type == NULL) {
            break;
        }

        gob_type_encoding_t *value_field_type =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(2));

        if (value_field_type == NULL) {
            break;
        }

        int64_t map_key_field_type_id = key_field_type->id;
        int64_t map_value_field_type_id = value_field_type->id;

        gob_data_t *map = gob_data_map(decoder->allocator,
                                       container_type_id);
        map->offset = offset;

        for (i = 0; i < (size_t)map_count; i++) {
            char *key_str;
            gob_data_t *key = NULL;
            size_t key_offset;
            int64_t key_int;
            uint64_t key_uint;
            gob_data_t *value;
            size_t name_length_offset;
            gob_type_encoding_t *interface_type;

            switch (key_field_type->id) {
            case GOB_TYPE_INT:
                // Read map key integer.
                key_offset = decoder->cursor.offset;

                read = gob_decode_int(&decoder->cursor, &key_int);

                if (read < 0 ||
                    (decoder->cursor.offset >
                     decoder->block_offset + decoder->block_length)) {
                    decoder->status = GOB_STATUS_MAP_DATA_KEY_NOT_PRESENT;
                    ws_warning("Map integer key not present");
                    if (read > 0) {
                        decoder->cursor.offset -= read;
                    }
                    break;
                }

                key_str = wmem_alloc(decoder->allocator, 32);
                snprintf(key_str, 32, "%" PRIi64, key_int);
                key = gob_data_string(decoder->allocator, key_str);
                key->offset = key_offset;
                key->length = read;

                break;
            case GOB_TYPE_UINT:
                // Read map key unsigned integer.
                key_offset = decoder->cursor.offset;

                read = gob_decode_unsigned_long_long(&decoder->cursor, &key_uint);

                if (read < 0 ||
                    (decoder->cursor.offset >
                     decoder->block_offset + decoder->block_length)) {
                    decoder->status = GOB_STATUS_MAP_DATA_KEY_NOT_PRESENT;
                    ws_warning("Map unsigned integer key not present");
                    if (read > 0) {
                        decoder->cursor.offset -= read;
                    }
                    break;
                }

                key_str = wmem_alloc(decoder->allocator, 32);
                snprintf(key_str, 32, "%" PRIu64, key_uint);
                key = gob_data_string(decoder->allocator, key_str);
                key->offset = key_offset;
                key->length = read;

                break;
            case GOB_TYPE_BOOL:
            case GOB_TYPE_FLOAT:
            case GOB_TYPE_COMPLEX:
                if (read < 0 ||
                    (decoder->cursor.offset >
                     decoder->block_offset + decoder->block_length)) {
                    decoder->status = GOB_STATUS_MAP_DATA_INVALID_KEY_TYPE;
                    ws_warning("Invalid map key type %" PRId64,
                               key_field_type->id);
                    if (read > 0) {
                        decoder->cursor.offset -= read;
                    }
                    break;
                }
                break;
            case GOB_TYPE_STRING:
                // Read map key string.
                name_length_offset = decoder->cursor.offset;

                read = gob_decode_string(&decoder->cursor, &name_offset);

                if (read < 0 ||
                    (decoder->cursor.offset >
                     decoder->block_offset + decoder->block_length)) {
                    decoder->status = GOB_STATUS_MAP_DATA_KEY_STRING_NOT_PRESENT;
                    ws_warning("Map string key not present");
                    if (read > 0) {
                        decoder->cursor.offset -= read;
                    }
                    break;
                }

                key_str = (char*)tvb_get_string_enc(decoder->allocator,
                                                    decoder->cursor.tvb,
                                                    (int)name_offset,
                                                    (int)(read - name_offset +
                                                          name_length_offset),
                                                    ENC_UTF_8);

                key = gob_data_string(decoder->allocator, key_str);
                key->offset = name_length_offset;
                key->length = read;
                break;
            default:
                interface_type =
                    gob_decode_interface(decoder, map_key_field_type_id,
                                         container_type_id, i);

                if (interface_type == NULL) {
                    if (decoder->status != GOB_STATUS_OK)
                        break;
                }
                else {
                    key_field_type = interface_type;
                }

                key = get_gob_data(decoder, key_field_type);
                break;
            }

            interface_type =
                gob_decode_interface(decoder, map_value_field_type_id,
                                     container_type_id, i);

            if (interface_type == NULL) {
                if (decoder->status != GOB_STATUS_OK)
                    break;
            }
            else {
                value_field_type = interface_type;
            }

            value = get_gob_data(decoder, value_field_type);

            if (key == NULL || value == NULL) {
                break;
            }

            // Add key/value to map.
            gob_data_map_set(map, key, value);
        }

        if (i < (size_t)map_count) {
            break;
        }

        map->length = decoder->cursor.offset - map->offset;

        if (*root == NULL) {
            // This is a new type. Create root for data representation.
            *root = map;
        }
        else {
            gob_data_map_set(*root,
                             gob_data_string(decoder->allocator, type_name),
                             map);
            (*root)->offset = offset;
            (*root)->length = decoder->cursor.offset - offset;
        }

        break;
    default:
        break;
    }
}

static const char *
get_type_name(gob_decoder_t *decoder, int64_t type_id) {
    gob_type_encoding_t *type_encoding =
        gob_decoder_type_encoding(decoder, type_id, 0);

    if (!type_encoding) {
        return NULL;
    }

    if (type_encoding->name_offset == 0 && type_encoding->name_length == 0) {
        return NULL;
    }

    return (const char *)tvb_get_string_enc(decoder->allocator,
                                            decoder->cursor.tvb,
                                            (int)type_encoding->name_offset,
                                            (int)type_encoding->name_length,
                                            ENC_UTF_8);
}

const char *
gob_decoder_type_name(gob_decoder_t *decoder, int64_t type_id,
                      gob_type_encoding_t *type_encoding) {
    if (type_id == GOB_TYPE_INTERFACE) {
        if (type_encoding == NULL) {
            return NULL;
        }

        return (const char *)tvb_get_string_enc(decoder->allocator,
                                                decoder->cursor.tvb,
                                                (int)type_encoding->name_offset,
                                                (int)type_encoding->name_length,
                                                ENC_UTF_8);
    }
    else if (is_predefined_type(type_id)) {
        return get_base_type_name(type_id);
    }

    return get_type_name(decoder, type_id);
}

size_t
gob_decoder_type_id_length(gob_decoder_t *decoder, int64_t type_id) {
    if (is_predefined_type(type_id)) {
        return 1;
    }

    gob_type_encoding_t *type_encoding =
        gob_decoder_type_encoding(decoder, type_id, 0);

    if (!type_encoding) {
        return 0;
    }

    return type_encoding->container_id_offset - type_encoding->id_offset;
}

/**
 * Output data found in the current buffer position using the JSON format.
 */
static void
decode_data(gob_decoder_t *decoder, gob_data_t **root) {
    uint64_t data_length;
    int64_t type_id;
    int read;

    // Read data length.
    read = gob_decode_unsigned_long_long(&decoder->cursor, &data_length);

    if (read < 0) {
        decoder->status = GOB_STATUS_DATA_LENGTH_NOT_PRESENT;
        ws_warning("Data length not present");
        return;
    }

    decoder->block_length = data_length;
    decoder->block_offset = decoder->cursor.offset;

    decoder->encoded_data_length = data_length;
    decoder->encoded_data_length_length = read;

    // Read type delta.
    read = gob_decode_int(&decoder->cursor, &type_id);

    if (read < 0 ||
        (decoder->cursor.offset >
         decoder->block_offset + decoder->block_length)) {
        decoder->status = GOB_STATUS_DATA_TYPE_ID_NOT_PRESENT;
        ws_warning("Data type identifier not present");
        if (read > 0) {
            decoder->cursor.offset -= read;
        }
        return;
    }

    if (type_id != decoder->type_id) {
        decoder->status = GOB_STATUS_DATA_TYPE_ID_MISMATCH;
        ws_warning("Data type identifier mismatch: Type identifier in type "
                   "definition: %" PRIu64
                   ", type identifier in data item: %" PRIu64,
                   decoder->type_id, type_id);
        return;
    }

    const char *type_name = get_type_name(decoder, decoder->type_id);

    decode_data_from_type_definition(decoder, decoder->type_id,
                                     (char*)type_name, root);
}

gob_data_t *
gob_decode(gob_decoder_t *decoder) {
    wmem_map_t *type_definition;
    gob_data_t *root = NULL;
    size_t offset;

   // Read the type specification.
    while (true) {
        if (is_data_item(&decoder->cursor)) {
            break;
        }

        type_definition = NULL;

        offset = decoder->cursor.offset;

        int read = gob_decode_type_definition(decoder, &type_definition);

        if (read < 0) {
            return root;
        }

        gob_type_encoding_t *type_encoding =
            wmem_map_lookup(type_definition, GINT_TO_POINTER(0));

        if (type_encoding == NULL) {
            return root;
        }

        type_encoding->offset = offset;
        type_encoding->length = read;

        wmem_map_insert(decoder->type_definitions,
                        GINT_TO_POINTER(type_encoding->trailing_id),
                        type_definition);
        wmem_list_append(decoder->type_definition_identifiers,
                         GINT_TO_POINTER(type_encoding->trailing_id));
    }

    // Traverse data item and create the appropriate data representation as we
    // traverse it.
    decoder->data_offset = decoder->cursor.offset;

    decode_data(decoder, &root);

    decoder->data_length = decoder->cursor.offset - decoder->data_offset;

    return root;
}

/**
 * Determine the gob stream length.
 *
 */
int
gob_get_stream_length(tvbuff_t *tvb, const unsigned offset) {
    gob_data_cursor_t cursor;
    int stream_length = 0;
    size_t remaining_length = tvb_reported_length_remaining(tvb, offset);
    uint64_t fragment_length;
    int64_t type_id;
    int64_t expected_data_type_id = 0;
    int64_t last_type_id = 0;
    size_t type_id_offset;
    int fragment_length_length;
    int status;

    cursor.tvb = tvb;
    cursor.offset = offset;
    cursor.remaining_length = remaining_length;

    while (cursor.remaining_length != 0) {
        // Each gob fragment starts with the fragment length.
        fragment_length_length =
            gob_decode_unsigned_long_long(&cursor, &fragment_length);

        if (fragment_length_length < 0) {
            return fragment_length_length;
        }

        if (fragment_length > cursor.remaining_length) {
            return -1;
        }

        stream_length += fragment_length_length + (int)fragment_length;

        type_id_offset = cursor.offset;

        // Next to the fragment length is the data type identifier.
        status = gob_decode_int(&cursor, &type_id);

        if (status < 0) {
             return status;
        }

        if (type_id < 0) {
            if (type_id < last_type_id) {
                last_type_id = -type_id;
            }
        }
        else {
            // This is the start of the data item.
            if (is_primitive_type(type_id)) {
                // The data item contains only one fragment.
                return stream_length;
            }
        }

        // Move cursor to start of next fragment.
        cursor.offset = type_id_offset + fragment_length;
        cursor.remaining_length = remaining_length - (cursor.offset - offset);

        if (type_id > 0) {
            break;
        }

        if (expected_data_type_id == 0) {
            expected_data_type_id = -type_id;
        }
    }

    // We have consumed the first data fragment. Continue
    // read data fragments until we get to the last one.
    while (cursor.remaining_length != 0) {
        // Each gob fragment starts with a fragment length.
        fragment_length_length =
            gob_decode_unsigned_long_long(&cursor, &fragment_length);

        if (fragment_length_length < 0) {
            return fragment_length_length;
        }

        if (fragment_length > cursor.remaining_length) {
            return -1;
        }

        type_id_offset = cursor.offset;

        // Next to the fragment length is the data type identifier.
        status = gob_decode_int(&cursor, &type_id);

        if (status < 0) {
             return status;
        }

        if (type_id < 0 || is_primitive_type(type_id)) {
            // This is the start of another gob stream.
            return stream_length;
        }

        if (type_id != last_type_id + 1) {
            return stream_length;
        }

        // This is a fragment associated with an interface.
        stream_length += fragment_length_length + (int)fragment_length;

        last_type_id++;

        // Move cursor to start of next fragment.
        cursor.offset = type_id_offset + fragment_length;
        cursor.remaining_length = remaining_length - (cursor.offset - offset);
    }

    return stream_length;
}

int
gob_decoder_init(gob_decoder_t *decoder, tvbuff_t *tvb, wmem_allocator_t *allocator) {
    int status;
    uint64_t type_and_data_length = 0;
    uint64_t fragment_length;
    uint64_t ull;
    int64_t type_id;
    size_t type_id_offset;
    bool is_data = false;

    decoder->status = GOB_STATUS_OK;
    decoder->cursor.tvb = tvb;
    decoder->cursor.offset = 0;
    decoder->cursor.remaining_length = tvb_reported_length_remaining(tvb, 0);
    decoder->type_id = 0;
    decoder->type_definitions = NULL;
    decoder->type_definition_identifiers = NULL;
    decoder->allocator = NULL;
    decoder->block_offset = 0;
    decoder->block_length = 0;
    decoder->encoded_data_length = 0;
    decoder->encoded_data_length_length = 0;
    decoder->data_offset = 0;
    decoder->data_length = 0;

    // A gob message is composed of a list of type definitions followed by the
    // actual data. Each type definition and the actual data are expressed with
    // a gob fragment. Each gob fragment starts with a fragment length
    // expressed as a gob unsigned integer followed by a type identifier
    // expressed as a gob integer. If the type identifier is negative, the
    // fragment is a type definition. If the type identifier is positive, the
    // fragment is the actual data definition and is the last fragment of the
    // gob message.
    while (decoder->cursor.remaining_length != 0 || !is_data) {
        // Each gob fragment starts with the fragment length.
        status = gob_decode_unsigned_long_long(&decoder->cursor,
                                               &fragment_length);

        if (status < 0) {
            return status;
        }

        type_and_data_length += status + fragment_length;

        type_id_offset = decoder->cursor.offset;

        // Next to the fragment length is the data type identifier.
        status = gob_decode_int(&decoder->cursor, &type_id);

        if (status < 0) {
             return status;
        }

        if (decoder->type_id == GOB_TYPE_NULL) {
            if (type_id < 0) {
                decoder->type_id = -type_id;
            }
            else {
                decoder->type_id = type_id;
            }

            if (type_id < 0) {
                // Ensure that type definition attributes like container
                // identifier, commonType, offset and type name length are
                // present. We are not so much interested in their value, but
                // their presence.

                // Read the container identifier.
                status = gob_decode_unsigned_long_long(&decoder->cursor,
                                                       &ull);

                if (status < 0) {
                    return status;
                }

                // Read commonType.
                status = gob_decode_unsigned_long_long(&decoder->cursor,
                                                       &ull);

                if (status < 0) {
                    return status;
                }

                // Read offset.
                status = gob_decode_unsigned_long_long(&decoder->cursor,
                                                       &ull);

                if (status < 0) {
                    return status;
                }

                if (ull == 1) {
                    // When offset is 1, the type name is present.
                    // Read type name length.
                    status = gob_decode_unsigned_long_long(&decoder->cursor,
                                                           &ull);

                    if (status < 0) {
                        return status;
                    }
                }
            }
        }

        // Rewind at start of type identifier offset.
        size_t previous_offset = decoder->cursor.offset;
        decoder->cursor.remaining_length += previous_offset - type_id_offset;
        decoder->cursor.offset = type_id_offset + fragment_length;
        decoder->cursor.remaining_length -= fragment_length;

        if (is_data) {
            if (type_id < 0) {
                return -1;
            }
        }
        else if (type_id > 0) {
            is_data = true;
        }
    }

    // Rewind to beginning of buffer.
    decoder->cursor.offset = 0;
    decoder->cursor.remaining_length = type_and_data_length;

    decoder->type_definitions =
        wmem_map_new(allocator, g_direct_hash, g_direct_equal);

    decoder->type_definition_identifiers = wmem_list_new(allocator);

    decoder->allocator = allocator;

    return 0;
}

static void
add_base_type(int64_t type_id) {
    gob_type_encoding_t *type_encoding =
        wmem_new0(wmem_epan_scope(), gob_type_encoding_t);
    type_encoding->id = type_id;
    wmem_map_insert(base_types, GINT_TO_POINTER(type_id), type_encoding);
}

static void
init_base_types(void) {
    if (base_types) {
        return;
    }

    base_types = wmem_map_new(wmem_epan_scope(),
                              g_direct_hash, g_direct_equal);

    add_base_type(GOB_TYPE_BOOL);
    add_base_type(GOB_TYPE_INT);
    add_base_type(GOB_TYPE_UINT);
    add_base_type(GOB_TYPE_FLOAT);
    add_base_type(GOB_TYPE_BYTE_SLICE);
    add_base_type(GOB_TYPE_STRING);
    add_base_type(GOB_TYPE_COMPLEX);
    add_base_type(GOB_TYPE_INTERFACE);
    add_base_type(GOB_TYPE_WIRE);
    add_base_type(GOB_TYPE_ARRAY);
    add_base_type(GOB_TYPE_COMMON);
    add_base_type(GOB_TYPE_SLICE);
    add_base_type(GOB_TYPE_STRUCT);
    add_base_type(GOB_TYPE_FIELD);
    add_base_type(GOB_TYPE_FIELD_SLICE);
    add_base_type(GOB_TYPE_MAP);
}

const char *
get_base_type_name(int64_t type_id) {
    const char *type_name = NULL;

    switch (type_id) {
    case GOB_TYPE_BOOL:
        type_name = TYPE_NAME_STR_BOOL;
        break;
    case GOB_TYPE_INT:
        type_name = TYPE_NAME_STR_INT;
        break;
    case GOB_TYPE_UINT:
        type_name = TYPE_NAME_STR_UINT;
        break;
    case GOB_TYPE_FLOAT:
        type_name = TYPE_NAME_STR_FLOAT;
        break;
    case GOB_TYPE_BYTE_SLICE:
        type_name = TYPE_NAME_STR_BYTE_SLICE;
        break;
    case GOB_TYPE_STRING:
        type_name = TYPE_NAME_STR_STRING;
        break;
    case GOB_TYPE_COMPLEX:
        type_name = TYPE_NAME_STR_COMPLEX;
        break;
    case GOB_TYPE_ARRAY:
        type_name = TYPE_NAME_STR_ARRAY;
        break;
    case GOB_TYPE_SLICE:
        type_name = TYPE_NAME_STR_SLICE;
        break;
    case GOB_TYPE_STRUCT:
        type_name = TYPE_NAME_STR_STRUCT;
        break;
    case GOB_TYPE_MAP:
        type_name = TYPE_NAME_STR_MAP;
        break;
    }

    return type_name;
}

gob_decoder_type_iterator_t *
gob_decoder_type_definition_iter(gob_decoder_t *decoder) {
    return wmem_list_head(decoder->type_definition_identifiers);
}

gob_decoder_type_iterator_t *
gob_decoder_type_definition_iter_next(gob_decoder_type_iterator_t *iter) {
    return wmem_list_frame_next(iter);
}

int
gob_decoder_type_definition_iter_value(gob_decoder_type_iterator_t *iter) {
    return GPOINTER_TO_INT(wmem_list_frame_data(iter));
}

gob_type_encoding_t *
gob_decoder_type_encoding(gob_decoder_t *decoder, int64_t type_id,
                          size_t type_index) {
    const char *type_name = get_base_type_name(type_id);

    if (type_name) {
        init_base_types();

        return wmem_map_lookup(base_types, GINT_TO_POINTER(type_id));
    }

    wmem_map_t *type_definition =
        wmem_map_lookup(decoder->type_definitions, GINT_TO_POINTER(type_id));

    if (!type_definition) {
        return NULL;
    }

    return wmem_map_lookup(type_definition, GINT_TO_POINTER(type_index));
}

const char *
gob_decoder_struct_field_name(gob_decoder_t *decoder, int64_t type_id,
                              size_t field_number) {
    gob_type_encoding_t *field_type =
        gob_decoder_type_encoding(decoder, type_id, field_number);

    if (!field_type) {
        return NULL;
    }

    return (const char *)tvb_get_string_enc(decoder->allocator,
                                            decoder->cursor.tvb,
                                            (int)field_type->name_offset,
                                            (int)field_type->name_length,
                                            ENC_UTF_8);
}

const char *
gob_decoder_struct_field_type(gob_decoder_t *decoder, int64_t type_id,
                              size_t field_number) {
    gob_type_encoding_t *field_type =
        gob_decoder_type_encoding(decoder, type_id, field_number);

    if (!field_type) {
        return NULL;
    }

    const char *type_name = get_base_type_name(field_type->id);

    if (type_name) {
        return type_name;
    }

    field_type =
        gob_decoder_type_encoding(decoder, field_type->id, 0);

    if (!field_type) {
        return NULL;
    }

    return (const char *)tvb_get_string_enc(decoder->allocator,
                                            decoder->cursor.tvb,
                                            (int)field_type->name_offset,
                                            (int)field_type->name_length,
                                            ENC_UTF_8);
}

bool
gob_validate(tvbuff_t *tvb, wmem_allocator_t *allocator,
             bool *container_present) {
    unsigned len = tvb_captured_length(tvb);
    int status;
    size_t type_id_length;
    gob_data_cursor_t cursor = { tvb, 0, len };
    uint64_t fragment_length;
    uint64_t data_type_id = 0;
    int64_t type_id;
    size_t type_count = 0;
    wmem_list_t *type_identifiers = wmem_list_new(allocator);
    size_t read;

    // A gob message is composed of a list of type definitions followed by the
    // actual data. Each type definition and the actual data are expressed with
    // a gob fragment. Each gob fragment starts with a fragment length
    // expressed as a gob unsigned integer followed by a type identifier
    // expressed as a gob integer. If the type identifier is negative, the
    // fragment is a type definition. If the type identifier is positive, the
    // fragment is the actual data definition and is the last fragment of the
    // gob message, unless we have interface type defined inline in which case
    // there should be one or more additional data fragment, one for each
    // inline interface type definition present in the first data fragment.
    for ( ; ; ) {
        // Each gob fragment starts with the fragment length.
        status = gob_decode_unsigned_long_long(&cursor, &fragment_length);

        if (status < 0) {
            return false;
        }

        if (fragment_length == 0 || fragment_length > cursor.remaining_length) {
            // A value of 0 for the fragment length or a value that is
            // greater than the number of remaining bytes is invalid.
            return false;
        }

        // Next to the fragment length is the data type identifier.
        status = gob_decode_int(&cursor, &type_id);

        if (status < 0) {
             return false;
        }

        read = (size_t)status;

        type_id_length = (size_t)status;

        if (type_id < 0) {
            type_count++;

            wmem_list_append(type_identifiers, GUINT_TO_POINTER(-type_id));

            // Verify that next byte is one of the valid container type
            // identifier.
            uint64_t container_type;

            status = gob_decode_unsigned_long_long(&cursor, &container_type);

            if (status < 0) {
                return false;
            }

            if (status != 1 || container_type == GOB_CONTAINER_TYPE_NULL ||
                container_type > 4) {
                return false;
            }

            read += (size_t)status;
        }

        if (type_id > 0) {
            // This is the data fragment.
            data_type_id = (uint64_t)type_id;
            break;
        }

        cursor.offset += fragment_length - read;
        cursor.remaining_length -= fragment_length - read;
    }

    if (type_count == 0) {
        // If there are no type definitions in the gob stream, then the data
        // fragment must specify one of the primitive types as the type
        // identifier and the fragment length must be equal to the length of
        // type identifier (which should be equal to 1) plus the length of the
        // primitive data.
        uint64_t value;
        uint64_t offset;
        int64_t int_value;
        double real_value, imaginary_value;
        size_t str_offset;

        switch (type_id) {
        case GOB_TYPE_BOOL:
        case GOB_TYPE_INT:
        case GOB_TYPE_UINT:
        case GOB_TYPE_FLOAT:
        case GOB_TYPE_BYTE_SLICE:
        case GOB_TYPE_STRING:
        case GOB_TYPE_COMPLEX:
            status = gob_decode_unsigned_long_long(&cursor, &offset);

            if (status < 0 || offset != 0) {
                return false;
            }

            break;
        default:
            return false;
        }

        read = (size_t)status;

        switch (type_id) {
        case GOB_TYPE_BOOL:
            status = gob_decode_unsigned_long_long(&cursor, &value);
            if (status > 0) {
                if (!*container_present) {
                    // To avoid false positives, we do not consider gob booleans
                    // if we have not seen other gob streams with a type
                    // specification beforehand.
                    return false;
                }
                else if (status != 1 || (value != 0 && value != 1)) {
                    // Invalid length or not an expected boolean value.
                    return false;
                }
            }
            break;
        case GOB_TYPE_INT:
            status = gob_decode_int(&cursor, &int_value);
            if (!*container_present && status == 1) {
                // To avoid false positives, we do not consider gob integers
                // that have a length of 1 if we have not seen other gob
                // streams with a type specification beforehand.
                return false;
            }
            break;
        case GOB_TYPE_UINT:
            if (!*container_present && status == 1) {
                // To avoid false positives, we do not consider gob unsigned
                // integer that have a length of 1 if we have not seen other gob
                // streams with a type specification beforehand.
                return false;
            }
            status = gob_decode_unsigned_long_long(&cursor, &value);
            break;
        case GOB_TYPE_FLOAT:
            status = gob_decode_float(&cursor, &real_value);
            break;
        case GOB_TYPE_BYTE_SLICE:
            status = gob_decode_string(&cursor, &str_offset);
            break;
        case GOB_TYPE_STRING:
            status = gob_decode_string(&cursor, &str_offset);
            break;
        case GOB_TYPE_COMPLEX:
            status = gob_decode_complex_number(&cursor, &real_value,
                                               &imaginary_value);
            break;
        default:
            ws_assert_not_reached();
        }

        if (status < 0) {
            return false;
        }

        read += (size_t)status;

        if (type_id_length + read != fragment_length) {
            return false;
        }
    }
    else if (wmem_list_find(type_identifiers,
                            GUINT_TO_POINTER(data_type_id)) == NULL) {
        return false;
    }

    *container_present = true;

    return true;
}
