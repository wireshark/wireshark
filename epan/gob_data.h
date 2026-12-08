/* gob_data.h
 * Routines for manipulating gob stream representations.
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

#include <wireshark.h>

typedef enum {
    GOB_TYPE_NULL = 0,
    GOB_TYPE_BOOL = 1,
    GOB_TYPE_INT = 2,
    GOB_TYPE_UINT = 3,
    GOB_TYPE_FLOAT = 4,
    GOB_TYPE_BYTE_SLICE = 5,
    GOB_TYPE_STRING = 6,
    GOB_TYPE_COMPLEX = 7,
    GOB_TYPE_INTERFACE = 8,
    // Gap for reserved ids.
    GOB_TYPE_WIRE = 16,
    GOB_TYPE_ARRAY = 17,
    GOB_TYPE_COMMON = 18,
    GOB_TYPE_SLICE = 19,
    GOB_TYPE_STRUCT = 20,
    GOB_TYPE_FIELD = 21,
    GOB_TYPE_FIELD_SLICE = 22,
    GOB_TYPE_MAP = 23,
    GOB_LAST_PREDEFINED_TYPE = GOB_TYPE_MAP
} gob_data_type_t;

typedef enum {
    GOB_CONTAINER_TYPE_NULL = 0,
    GOB_CONTAINER_TYPE_ARRAY = 1,
    GOB_CONTAINER_TYPE_SLICE = 2,
    GOB_CONTAINER_TYPE_STRUCT = 3,
    GOB_CONTAINER_TYPE_MAP = 4
} gob_container_type;

typedef struct gob_data_t {
    gob_data_type_t type;
    int64_t type_id;
    size_t offset;
    size_t length;
    bool is_default;
} gob_data_t;

struct _gob_data_iterator_t;
typedef struct _gob_data_iterator_t gob_data_iterator_t;

/**
 * Determine if gob object is default value.
 * @param data gob object
 * @return true if gob object is default value
 */
WS_DLL_PUBLIC
bool gob_data_is_default(gob_data_t *data);

/**
 * Configure gob object as default value.
 * @param data gob object
 */
WS_DLL_PUBLIC
void gob_data_set_default(gob_data_t *data);

/**
 * Create a gob struct object
 * @param allocator Memory pool used to allocate the object
 * @param type_id Type identifier assoicated with the struct
 * @return the struct gob object
 */

// Construction/destruction.
WS_DLL_PUBLIC
gob_data_t *gob_data_struct(wmem_allocator_t *allocator, int64_t type_id);

/**
 * Create a gob map object
 * @param allocator Memory pool used to allocate the object
 * @param type_id Type identifier assoicated with the map
 * @return The map gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_map(wmem_allocator_t *allocator, int64_t type_id);

/**
 * Create a gob array object
 * @param allocator Memory pool used to allocate the object
 * @param type_id Type identifier associated with the array
 * @return The array gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_array(wmem_allocator_t *allocator,
                           int64_t type_id);

/**
 * Create a gob slice object
 * @param allocator Memory pool used to allocate the object
 * @param type_id Type identifier associated with the slice
 * @return The slice gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_slice(wmem_allocator_t *allocator,
                           int64_t type_id);

/**
 * Create a gob string object holding the given null-terminated string
 * @param allocator Memory pool used to allocate the object
 * @param value The string value
 * @return The string gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_string(wmem_allocator_t *allocator,
                            const char *value);

/**
 * Create a gob string object holding the given string, which may contain null
 * bytes
 * @param allocator Memory pool used to allocate the object
 * @param value The string value
 * @param len Length of the string value
 * @return The string gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_stringn(wmem_allocator_t *allocator,
                             const char *value, size_t len);

/**
 * Create a gob slice object holding the given null-terminated array of bytes
 * @param allocator Memory pool used to allocate the object
 * @param value The slice value
 * @return The string gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_byte_slice(wmem_allocator_t *allocator,
                                const char *value);

/**
 * Create a gob slice object holding the given array of bytes, which may
 * include null bytes
 * @param allocator Memory pool used to allocate the object
 * @param value The slice value
 * @param len Length of the slice value
 * @return The slice gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_byte_slicen(wmem_allocator_t *allocator,
                                 const char *value, size_t len);

/**
 * Create a gob integer object
 * @param allocator Memory pool used to allocate the object
 * @param value The integer
 * @return The integer gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_integer(wmem_allocator_t *allocator, int64_t value);

/**
 * Create a gob unsigned integer object
 * @param allocator Memory pool used to allocate the object
 * @param value The integer
 * @return The integer gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_unsigned_integer(wmem_allocator_t *allocator,
                                      uint64_t value);
/**
 * Create a gob float object
 * @param allocator Memory pool used to allocate the object
 * @param value The float
 * @return The float gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_float(wmem_allocator_t *allocator, double value);

/**
 * Create a gob complex number object
 * @param allocator Memory pool used to allocate the object
 * @param real The real portion of the complex number
 * @param imaginary The imafinary portion of the complex number
 * @return The complex number gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_complex(wmem_allocator_t *allocator, double real,
                             double imaginary);
/**
 * Create a gob boolean object
 * @param allocator Memory pool used to allocate the object
 * @param value The boolean
 * @return The boolean gob object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_boolean(wmem_allocator_t *allocator, bool value);

/**
 * Various functions to determine the type of a gob object
 */
#define gob_data_typeof(gob_data) ((gob_data)->type)
#define gob_data_is_struct(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_STRUCT)
#define gob_data_is_map(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_MAP)
#define gob_data_is_array(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_ARRAY)
#define gob_data_is_slice(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_SLICE)
#define gob_data_is_string(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_STRING)
#define gob_data_is_byte_slice(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_BYTE_SLICE)
#define gob_data_is_integer(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_INT)
#define gob_data_is_unsigned_integer(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_UINT)
#define gob_data_is_float(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_FLOAT)
#define gob_data_is_complex(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_COMPLEX)
#define gob_data_is_boolean(gob_data) ((gob_data) && gob_data_typeof(gob_data) == GOB_TYPE_BOOL)

// Getters/setters, manipulations.
/**
 * Determine the number of fields associated with the gob struct object.
 * @param data gob struct object
 * @return The number of fields associated with the gob struct object
 */
WS_DLL_PUBLIC
size_t gob_data_struct_field_count(const gob_data_t *data);

/**
 * Get the specified field information associated with the gob struct object.
 * @param data gob struct object
 * @param field_index Field number in the gob struct object
 * @return The number of fields associated with the gob struct object
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_struct_get(const gob_data_t *data, size_t field_index);

/**
 * Set the specified field information associated with the gob struct object.
 * @param data gob struct object
 * @param field_index Field number in the gob struct object
 * @return true if set operation is successful, false otherwise
 */
WS_DLL_PUBLIC
bool gob_data_struct_set(gob_data_t *data, size_t field_index,
                         gob_data_t *value);

/**
 * Get the size of the specified gob map object.
 * @param data gob map object
 * @return The size of the gob map object
 */
WS_DLL_PUBLIC
size_t gob_data_map_size(const gob_data_t *data);

/**
 * Get the value associated with the specified key in the gob map
 * object.
 * @param data gob map object
 * @param key Map key
 * @return The value in the gob map associated with the key
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_map_get(const gob_data_t *data, const gob_data_t *key);

/**
 * Set the key, value pair in the specified gob map object. If key is null or
 * value is null, or data is same as value, this function will not modify the
 * map and return false. If the key is already present, this function will
 * return true, but the map will not be changed.
 * @param data gob map object
 * @param key Map key
 * @param value Value associated with the key in gob map
 * @return true if set operation is successful, false otherwise
 */
WS_DLL_PUBLIC
bool gob_data_map_set(gob_data_t *data, const gob_data_t *key,
                      gob_data_t *value);

/**
 * Get an iterator to iterate over all elements or fields on a gob container
 * object (map, slice, array or struct). For struct, the iteration occurs over
 * the different fields of the struct.
 *
 * Here is an example that shows how to use gob_data_iter to iterate over all
 * keys of a map:
 *
 * gob_data_t *map;
 * // ... Fetch map
 * const gob_data_t *key;
 * gob_data_iterator_t *iter = gob_data_iter(map);
 * for (key = gob_data_iter_key(iter); iter != NULL;
 *     iter = gob_data_iter_next(iter) {
 *     key = gob_data_iter_key(iter);
 *     if (!key) {
 *         break;
 *     }
 *     gob_data_t *value = gob_data_map_get(map, key);
 *     // ... Do something with value
 * }
 *
 * @param data The gob object
 * @return The iterator
 */
WS_DLL_PUBLIC
gob_data_iterator_t *gob_data_iter(gob_data_t *data);

/**
 * Move the iterator to the next element in the iteration.
 * @param iter The iterator
 * @return The iterator pointing to the next value or NULL if we reached and of
 *         iteration
 */
WS_DLL_PUBLIC
gob_data_iterator_t *gob_data_iter_next(gob_data_iterator_t *iter);

/**
 * Get the current element of the iterator.
 * @param iter The iterator
 * @return The current element in the iteration
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_iter_value(gob_data_iterator_t *iter);

/**
 * Get the key associated with the current element of the iterator. This
 * only is relevant for map or struct containers.
 * @param iter The iterator
 * @return The key associated with the current element in the iteration or NULL
 *         if the container is not a struct or map
 */
WS_DLL_PUBLIC
const gob_data_t *gob_data_iter_key(gob_data_iterator_t *iter);

/**
 * Get an iterator initialized to point at the specified key in the collection.
 * @param data The gob collection object
 * @return The iterator pointing at element with specified key
 */
WS_DLL_PUBLIC
gob_data_iterator_t *gob_data_iter_at(gob_data_t *data, const char *key);

/**
 * Get the size of the specified gob array object.
 * @param data The gob array object
 * @return The number of elements in the gob array
 */
WS_DLL_PUBLIC
size_t gob_data_array_size(const gob_data_t *data);

/**
 * Get the value of the element at specified index in the gob array object.
 * @param data The gob array object
 * @param array_index The array index
 * @return The number of elements in the gob array
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_array_get(const gob_data_t *data, size_t array_index);

/**
 * Append an element to the specified gob array object.
 * @param data The gob array object
 * @param value The value to add at end of gob array
 * @return The status of the append operation: 0 if succsessful, -1 otherwise
 */
WS_DLL_PUBLIC
int gob_data_array_append(gob_data_t *data, gob_data_t *value);

/**
 * Macro definition to iterate over all elements of an array.
 */
#define gob_data_array_foreach(array, array_index, value)                                              \
    for (array_index = 0;                                                                              \
         array_index < gob_data_array_size(array) && (value = gob_data_array_get(array, array_index)); \
         array_index++)

/**
 * Get the size of the specified gob slice object.
 * @param data The gob slice object
 * @return The number of elements in the gob slice
 */
WS_DLL_PUBLIC
size_t gob_data_slice_size(const gob_data_t *data);

/**
 * Get the value of the element at specified index in the gob slice object.
 * @param data The gob slice object
 * @param slice_index The slice index
 * @return The number of elements in the slice array
 */
WS_DLL_PUBLIC
gob_data_t *gob_data_slice_get(const gob_data_t *data, size_t slice_index);

/**
 * Append an element to the specified gob slice object.
 * @param data The gob slice object
 * @param value The value to add at end of gob slice
 * @return The status of the append operation: 0 if succsessful, -1 otherwise
 */
WS_DLL_PUBLIC
int gob_data_slice_append(gob_data_t *data, gob_data_t *value);

/**
 * Macro definition to iterate over all elements of a slice.
 */
#define gob_data_slice_foreach(slice, slice_index, value)                                              \
    for (slice_index = 0;                                                                              \
         slice_index < gob_data_slice_size(slice) && (value = gob_data_slice_get(slice, slice_index)); \
         slice_index++)

/**
 * Get the string value of a gob string object.
 * @param data The gob string object
 * @return The value of the gob string object
 */
WS_DLL_PUBLIC
const char *gob_data_string_value(const gob_data_t *data);

/**
 * Get the string length of a gob string object.
 * @param data The gob string length
 * @return The length of the gob string object
 */
WS_DLL_PUBLIC
size_t gob_data_string_length(gob_data_t *data);

/**
 * Get the byte slice value of a gob byte slice object.
 * @param data The gob byte slice object
 * @return The value of the gob byte slice object expressed as a string
 */
WS_DLL_PUBLIC
const char *gob_data_byte_slice_value(const gob_data_t *data);

/**
 * Get the byte slice length of a gob byte slice object.
 * @param data The gob byte slice length
 * @return The length of the gob byte slice object
 */
WS_DLL_PUBLIC
size_t gob_data_byte_slice_length(gob_data_t *data);

/**
 * Get the integer value of a gob integer object.
 * @param data The gob integer object
 * @return The value of the gob integer object
 */
WS_DLL_PUBLIC
int64_t gob_data_integer_value(const gob_data_t *data);

/**
 * Get the unsigned integer value of a gob unsigned integer object.
 * @param data The gob unsigned integer object
 * @return The value of the gob unsigned integer object
 */
WS_DLL_PUBLIC
uint64_t gob_data_unsigned_integer_value(const gob_data_t *data);

/**
 * Get the float value of a gob float object.
 * @param data The gob float object
 * @return The value of the gob float object
 */
WS_DLL_PUBLIC
double gob_data_float_value(const gob_data_t *data);

/**
 * Get the real value of a gob complex number object.
 * @param data The gob complex number object
 * @return The real value of the gob complex number object
 */
WS_DLL_PUBLIC
double gob_data_complex_real_value(const gob_data_t *data);

/**
 * Get the imaginary value of a gob complex number object.
 * @param data The gob complex number object
 * @return The imaginary value of the gob complex number object
 */
WS_DLL_PUBLIC
double gob_data_complex_imaginary_value(const gob_data_t *data);

/**
 * Get the boolean value of a gob boolean object.
 * @param data The gob boolean object
 * @return The boolean value of the gob boolean object
 */
WS_DLL_PUBLIC
bool gob_data_boolean_value(const gob_data_t *data);
