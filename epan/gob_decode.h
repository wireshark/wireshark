/* gob_decode.h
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

#pragma once

#include <stdint.h>

#include <epan/tvbuff.h>

#include "gob_data.h"

typedef enum _gob_status_t {
    GOB_STATUS_OK = 0,
    GOB_STATUS_TYPE_LENGTH_NOT_PRESENT,
    GOB_STATUS_TYPE_LENGTH_MISMATCH,
    GOB_STATUS_INVALID_TYPE_LENGTH,
    GOB_STATUS_TYPE_UPDATE_FAILURE,
    GOB_STATUS_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_CONTAINER_TYPE_NOT_PRESENT,
    GOB_STATUS_INVALID_COMMON_TYPE,
    GOB_STATUS_COMMON_TYPE_NOT_PRESENT,
    GOB_STATUS_TYPE_NAME_OFFSET_NOT_PRESENT,
    GOB_STATUS_INVALID_TYPE_NAME_OFFSET,
    GOB_STATUS_TYPE_NAME_NOT_PRESENT,
    GOB_STATUS_OFFSET_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_TRAILING_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_INVALID_TRAILING_TYPE_ID,
    GOB_STATUS_END_TYPE_NOT_PRESENT,
    GOB_STATUS_INTERFACE_NAME_NOT_PRESENT,
    GOB_STATUS_INTERFACE_DATA_FRAGMENT_LENGTH_NOT_PRESENT,
    GOB_STATUS_INTERFACE_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_INTERFACE_TYPE_LENGTH_NOT_PRESENT,
    GOB_STATUS_INTERFACE_OFFSET_NOT_PRESENT,
    GOB_STATUS_BOOL_NOT_PRESENT,
    GOB_STATUS_INT_NOT_PRESENT,
    GOB_STATUS_UINT_NOT_PRESENT,
    GOB_STATUS_FLOAT_NOT_PRESENT,
    GOB_STATUS_BYTE_SLICE_LENGTH_NOT_PRESENT,
    GOB_STATUS_INVALID_BYTE_SLICE_LENGTH,
    GOB_STATUS_STRING_NOT_PRESENT,
    GOB_STATUS_COMPLEX_NOT_PRESENT,
    GOB_STATUS_OFFSET_PREDEFINED_TYPE_NOT_PRESENT,
    GOB_STATUS_STRUCT_CONTAINER_TYPE_NOT_PRESENT,
    GOB_STATUS_STRUCT_INVALID_CONTAINER_TYPE,
    GOB_STATUS_STRUCT_FIELD_COUNT_NOT_PRESENT,
    GOB_STATUS_STRUCT_FIELD_NAME_NOT_PRESENT,
    GOB_STATUS_STRUCT_FIELD_OFFSET_NOT_PRESENT,
    GOB_STATUS_STRUCT_FIELD_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_STRUCT_END_FIELD_OFFSET_NOT_PRESENT,
    GOB_STATUS_STRUCT_DATA_FIELD_OFFSET_NOT_PRESENT,
    GOB_STATUS_STRUCT_DATA_INVALID_FIELD_OFFSET,
    GOB_STATUS_STRUCT_FIELD_DEFINITION_NOT_PRESENT,
    GOB_STATUS_STRUCT_DATA_END_FIELD_OFFSET_NOT_PRESENT,
    GOB_STATUS_STRUCT_DATA_INVALID_END_FIELD_OFFSET,
    GOB_STATUS_ARRAY_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_ARRAY_OFFSET_NOT_PRESENT,
    GOB_STATUS_ARRAY_SIZE_NOT_PRESENT,
    GOB_STATUS_ARRAY_TYPE_DEFINITION_NOT_PRESENT,
    GOB_STATUS_ARRAY_OFFSET_LENGTH_NOT_PRESENT,
    GOB_STATUS_ARRAY_LENGTH_NOT_PRESENT,
    GOB_STATUS_ARRAY_TYPE_MISMATCH,
    GOB_STATUS_ARRAY_LENGTH_MISMATCH,
    GOB_STATUS_SLICE_OFFSET_NOT_PRESENT,
    GOB_STATUS_SLICE_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_SLICE_DATA_OFFSET_NOT_PRESENT,
    GOB_STATUS_SLICE_SIZE_NOT_PRESENT,
    GOB_STATUS_MAP_OFFSET_NOT_PRESENT,
    GOB_STATUS_MAP_KEY_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_MAP_VALUE_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_MAP_DATA_OFFSET_NOT_PRESENT,
    GOB_STATUS_MAP_DATA_SIZE_NOT_PRESENT,
    GOB_STATUS_MAP_DATA_KEY_NOT_PRESENT,
    GOB_STATUS_MAP_DATA_INVALID_KEY_TYPE,
    GOB_STATUS_MAP_DATA_KEY_STRING_NOT_PRESENT,
    GOB_STATUS_DATA_LENGTH_NOT_PRESENT,
    GOB_STATUS_DATA_TYPE_ID_NOT_PRESENT,
    GOB_STATUS_DATA_TYPE_ID_MISMATCH,
    GOB_STATUS_TYPE_DEFINITION_NOT_PRESENT
} gob_status_t;

typedef struct {
    tvbuff_t *tvb;
    size_t offset;
    size_t remaining_length;
} gob_data_cursor_t;

typedef struct {
    gob_status_t status;
    gob_data_cursor_t cursor;
    wmem_allocator_t *allocator;
    size_t block_offset;
    size_t block_length;
    int64_t type_id;
    wmem_map_t *type_definitions;
    wmem_list_t *type_definition_identifiers;
    size_t encoded_data_length;
    size_t encoded_data_length_length;
    size_t data_offset;
    size_t data_length;
} gob_decoder_t;

typedef wmem_list_frame_t gob_decoder_type_iterator_t;

/**
 * Each type definition is encoded with a number of gob_type_encoding_t
 * structures stored in a map. For a specific type identifier, stored at key 0,
 * we find the main type definition section identifying the type identifier,
 * the container type identifier (for container types), an optional type name,
 * the trailing type identifier and an optional field count for struct. Then,
 * there is one or more additional type encoding structures that contain more
 * type information, like a type identifier and an optional type name. We
 * encode each of these with a gob_type_encoding_t structure.
 *
 * For a simple type, for instance an integer, there will be only one
 * gob_type_encoding_t associated with the type at key 0. For a container, like
 * a struct, an array or a map, there will be several gob_type_encoding_t
 * structures associated with the type. For each of the container types,
 * the gob_type_encoding_t at key 0 is the base type definition. It identifies
 * the container type (struct, array, slice or map), the type name and in the
 * case of a struct, it contains the number of fields defined for the struct.
 * Then, at index 1 to n (where n is the number of fields), there will
 * be a gob_type_encoding_t structure defining this specific field.
 *
 * For an array and a slice, the gob_type_encoding_t at key 1 defines the
 * type of each element in the array or slice and the gob_type_encoding_t
 * at key 2 defines the number of elements in the slice or array.
 *
 * For containers of map type, the gob_type_encoding_t at key 1 defines
 * the type of the key in the map and gob_type_encdoing_t at key 2 defines
 * the type of the value of each entry in the map.
 *
 * Inside each gob_type_encoding_t structure, we have a number of offset
 * and length fields that track where in the gob stream each element of the
 * type definition starts and ends. A value of 0 an offset indicates
 * that the field is not present in the type definition.
 */
typedef struct {
    size_t offset;
    size_t length;
    size_t encoded_length;
    int64_t id;
    size_t id_offset;
    uint64_t container_id;
    size_t container_id_offset;
    size_t name_length;
    size_t name_length_offset;
    size_t name_offset;
    size_t interface_name_length;
    size_t interface_name_length_offset;
    size_t interface_name_offset;
    size_t interface_fragment_length_offset;
    size_t interface_fragment_length_length;
    size_t interface_fragment_length;
    int64_t interface_id;
    size_t interface_id_offset;
    size_t interface_data_length_offset;
    size_t interface_data_length_length;
    size_t interface_data_length;
    int64_t trailing_id;
    size_t trailing_id_offset;
    size_t field_count;
    size_t field_count_offset;
    size_t end_type_offset;
} gob_type_encoding_t;

/**
 * Determine the gob stream length.
 *
 * @param tvb The tv buffer
 * @param offset Offset in the tv buffer where the gob stream starts
 * @return The gob stream length. A negative value is used to report a failure
 *         determining the gob stream length.
 */
WS_DLL_PUBLIC
int gob_get_stream_length(tvbuff_t *tvb, const unsigned offset);

/**
 * Initializes gob decoder. Assigns the memory pool that will be used by the
 * decoder in the decoding process (the decoding process requires dynamic
 * memory to be allocated to preserve state information). Also assigns the
 * tv buffer that contains the gob stream. Initializes the different internal
 * structures that will be used in the decoding process, for instance the type
 * definitions present in the tv buffer.
 * param decoder The gob decoder to initialize
 * param tvb The tvb buffer that holds the gob stream to decode
 * param allocator The memory pool to use to allocate ephemerous memory when
 *                 decoding the gob stream
 * @return status - a value of 0 is returned if initialization is successful,
 *         otherwise, -1 is returned
 */
WS_DLL_PUBLIC
int gob_decoder_init(gob_decoder_t *decoder, tvbuff_t *tvb,
                     wmem_allocator_t *allocator);

/**
 * Return an iterator that can be used to enumerate the type definitions
 * encountered when decoding the gob stream. This is only valid after
 * invoking gob_decode against the specified decoder.
 *
 * Here is an example of using this iterator to iterate over all type
 * definitions decoded in the gob stream:
 *
 * for (gob_decoder_type_iterator_t *iter =
 *          gob_decoder_type_definition_iter(decoder); iter != NULL;
 *      iter = gob_decoder_type_definition_iter_next(iter)) {
 *      int64_t type_id = gob_decoder_type_definition_iter_value(iter);
 *
 *      gob_type_encoding_t *type_encoding =
 *           gob_decoder_type_encoding(decoder, type_id, 0);
 *
 *      // type_encoding contains base type information like
 *      // type name if present and container type. More processing
 *      // may be required to access further gob_type_encoding_t
 *      // information based on container type.
 * }
 *
 * @param decoder [in] The gob decoder
 * @return type definition iterator
 */
WS_DLL_PUBLIC
gob_decoder_type_iterator_t *gob_decoder_type_definition_iter(gob_decoder_t *
                                                              decoder);

/**
 * Get the next type definition that was encountered when decoding the tv
 * buffer.
 * @param iter The type definition iterator
 * @return The next type definition
 */
WS_DLL_PUBLIC
gob_decoder_type_iterator_t *gob_decoder_type_definition_iter_next(
    gob_decoder_type_iterator_t *iter);

/**
 * Determine the type identifier of the type definition pointed to
 * by the type definition iterator.
 * @param iter Type definition iterator
 * @return The type identifier pointed to by the type definition iterator
 */
WS_DLL_PUBLIC
int gob_decoder_type_definition_iter_value(gob_decoder_type_iterator_t *iter);

/**
 * Determine the type encoding of the specified type identifier and
 * index. This information is only available after the gob_decode
 * function is invoked against the decoder.
 * @param decoder The gob stream decoder
 * @param type_id The type identifier
 * @param type_index Index in the map for the type identifier
 * @return The type encoding information
 */
WS_DLL_PUBLIC
gob_type_encoding_t *gob_decoder_type_encoding(gob_decoder_t *decoder,
                                               int64_t type_id,
                                               size_t type_index);

/**
 * Determine the type name associated with the specified type identifier.
 * This information is only available after the gob_decode
 * function is invoked against the decoder.
 * @param decoder The gob stream decoder
 * @param type_id The type identifier
 * @param type_encoding The type encoding information associated with an
 *                      interface type identifier
 * @return The type name
 * @note The memory for the return value is allocated from the allocator
 *       that was passed to gob_decoder_init()
 */
WS_DLL_PUBLIC
const char *gob_decoder_type_name(gob_decoder_t *decoder, int64_t type_id,
                                  gob_type_encoding_t *type_encoding);

/**
 * Determine the number of bytes that must be used to encode the specified type
 * identifier.
 * @param decoder The gob stream decoder
 * @param type_id Type identifier
 * @return The number of bytes necessary to encode the specified type
 *         identifier
 */
WS_DLL_PUBLIC
size_t gob_decoder_type_id_length(gob_decoder_t *decoder, int64_t type_id);

/**
 * Determine the name of the nth field (specified with field_number) of the
 * specified type identifier
 * @param decoder The gob stream decoder
 * @param type_id The type identifier
 * @param field_number The structure field number
 * @return Field name
 * @note The memory for the return value is allocated from the allocator
 *       that was passed to gob_decoder_init()
 */
WS_DLL_PUBLIC
const char *gob_decoder_struct_field_name(gob_decoder_t *decoder,
                                          int64_t type_id,
                                          size_t field_number);

/**
 * Determine the type of the nth field (specified with field_number) of the
 * specified struct type identifier. The type is returned as a string
 * @param decoder The gob sgream decoder
 * @param type_id The type identifier
 * @param field_number The struct field number
 * @return The string representation of the type of the struct specific field
 * @note The momory for the return value is allocated from the allocator
 *       that was passed to gob_decoder_init()
 */
WS_DLL_PUBLIC
const char *gob_decoder_struct_field_type(gob_decoder_t *decoder,
                                          int64_t type_id,
                                          size_t field_number);

/**
 * Determine the base type associated with the container type identifier.
 * @param container_id Container type identifier
 * @return The base type identifier (must match one the predefined types
 * for struct, array, slice or map)
 */
WS_DLL_PUBLIC
gob_data_type_t
gob_decoder_base_type_from_container_type(uint64_t container_id);

/**
 * Perform a quick validation of the gob stream. It uses scratch_allocator to
 * allocate ephemeral memory that would be required when validating the
 * gob stream.
 */
WS_DLL_PUBLIC
bool gob_validate(tvbuff_t *tvb, wmem_allocator_t *scratch_allocator,
                  bool *container_present);

/**
 * Decode the gob stream. This function must be invoked before most of the
 * function in this module can be invoked.
 * @param decoder The gob stream decoder
 * @return The parsed gob stream
 */
WS_DLL_PUBLIC
gob_data_t *gob_decode(gob_decoder_t *decoder);

/**
 * Decode a gob unsigned integer present at the specified offset
 * in the tv buffer with the specified length.
 * @param tvb The tv buffer
 * @param offset Offset in the tv buffer to read the unsigned integer
 * @param length Maximum number of bytes to read the unsigned integer
 * @param value [out] The value of the encoded unsigned integer
 * @return The number of bytes of the encoded unsigned integer
 */
WS_DLL_PUBLIC
int tvb_get_gob_unsigned_integer(tvbuff_t *tvb, int offset, int length,
                                 uint64_t *value);
/**
 * Decode a gob signed integer present at the specified offset
 * in the tv buffer with the specified length.
 * @param tvb The tv buffer
 * @param offset Offset in the tv buffer to read the signed integer
 * @param length Maximum number of bytes to read the signed integer
 * @param value [out] The value of the decoded signed integer
 * @return The number of bytes of the encoded signed integer
 */
WS_DLL_PUBLIC
int tvb_get_gob_integer(tvbuff_t *tvb, int offset, int length,
                        int64_t *value);
