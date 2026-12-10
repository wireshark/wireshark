/* gob_data.c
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

#include <math.h>

#include "gob_data.h"
#include "gob_data_private.h"

#define GOB_DATA_ITERATOR_MAGIC 0xdeadbeef

static void gob_data_init(gob_data_t *data, gob_data_type_t type,
                          int64_t type_id);
static size_t gob_data_associative_array_size(const gob_data_t *gob_data);
static gob_data_t *gob_data_associative_array_get(const gob_data_t *gob_data,
                                                  const gob_data_t *key);
static bool gob_data_associative_array_set(gob_data_t *gob_data,
                                           const gob_data_t *key,
                                           gob_data_t *value);
static gob_data_t *gob_data_base_array(wmem_allocator_t *allocator,
                                       gob_data_type_t data_type,
                                       int64_t type_id);
static size_t gob_data_array_size_safe(const gob_data_t *data);
static gob_data_t *gob_data_array_get_safe(const gob_data_t *data,
                                           size_t array_index);
static int gob_data_array_append_safe(gob_data_t *data, gob_data_t *value);
static gob_data_t *gob_data_base_stringn(wmem_allocator_t *allocator,
                                         gob_data_type_t type,
                                         const char *value, size_t len);

static void
gob_data_init(gob_data_t *data, gob_data_type_t type, int64_t type_id) {
    data->type = type;
    data->type_id = type_id;
    data->is_default = false;
}

void
gob_data_set_default(gob_data_t *data) {
    data->is_default = true;
}

bool
gob_data_is_default(gob_data_t *data) {
    return data->is_default;
}

// Associative array
static gob_data_t *
gob_data_associative_array(wmem_allocator_t *allocator,
                           gob_data_type_t data_type, int64_t type_id) {
    gob_data_associative_array_t *associative_array =
        wmem_new0(allocator, gob_data_associative_array_t);

    if (!associative_array) {
        return NULL;
    }

    gob_data_init(&associative_array->data, data_type, type_id);

    associative_array->map =
        wmem_map_new(allocator, g_direct_hash, g_direct_equal);

    associative_array->ordered_list = wmem_list_new(allocator);

    associative_array->allocator = allocator;

    return &associative_array->data;
}

static gob_data_t *
gob_data_associative_array_get(const gob_data_t *data, const gob_data_t *key) {
    if (!key) {
        return NULL;
    }

    gob_data_associative_array_t *associative_array =
        gob_data_to_associative_array(data);

    return wmem_map_lookup(associative_array->map, key);
}

static bool
gob_data_associative_array_set(gob_data_t *data, const gob_data_t *key,
                               gob_data_t *value) {
    if (!value) {
        return false;
    }

    if (!key || data == value) {
        return false;
    }

    gob_data_associative_array_t *associative_array =
        gob_data_to_associative_array(data);

    if (wmem_map_lookup(associative_array->map, key) != NULL) {
        // Key is already present. Do nothing.
        return true;
    }

    wmem_map_insert(associative_array->map, key, value);

    wmem_list_append(associative_array->ordered_list, (gob_data_t *)key);

    return true;
}

static size_t
gob_data_associative_array_size(const gob_data_t *data) {
    gob_data_associative_array_t *associative_array =
        gob_data_to_associative_array(data);

    return wmem_map_size(associative_array->map);
}

// Struct
gob_data_t *
gob_data_struct(wmem_allocator_t *allocator, int64_t type_id) {
    return gob_data_associative_array(allocator, GOB_TYPE_STRUCT, type_id);
}

gob_data_t *
gob_data_struct_get(const gob_data_t *data, size_t field_index) {
    if (!gob_data_is_struct(data)) {
        return NULL;
    }

    return gob_data_associative_array_get(data, GUINT_TO_POINTER(field_index));
}

bool
gob_data_struct_set(gob_data_t *data, size_t field_index, gob_data_t *value) {
    if (!gob_data_is_struct(data)) {
        return false;
    }

    return gob_data_associative_array_set(data, GUINT_TO_POINTER(field_index),
                                          value);
}

size_t
gob_data_struct_field_count(const gob_data_t *data) {
    if (!gob_data_is_struct(data)) {
        return 0;
    }

    return gob_data_associative_array_size(data);
}

// Map
gob_data_t *
gob_data_map(wmem_allocator_t *allocator, int64_t type_id) {
    return gob_data_associative_array(allocator, GOB_TYPE_MAP, type_id);
}

gob_data_t *
gob_data_map_get(const gob_data_t *data, const gob_data_t *key) {
    if (!gob_data_is_map(data)) {
        return NULL;
    }

    return gob_data_associative_array_get(data, key);
}

bool
gob_data_map_set(gob_data_t *data, const gob_data_t *key, gob_data_t *value) {
    if (!gob_data_is_map(data)) {
        return false;
    }

    return gob_data_associative_array_set(data, key, value);
}

size_t
gob_data_map_size(const gob_data_t *data) {
    if (!gob_data_is_map(data)) {
        return 0;
    }

    return gob_data_associative_array_size(data);
}

// Container iterator
gob_data_iterator_t *
gob_data_iter(gob_data_t *data) {
    if (!gob_data_is_slice(data) && !gob_data_is_array(data) &&
        !gob_data_is_struct(data) && !gob_data_is_map(data)) {
        return NULL;
    }

    wmem_allocator_t *allocator;
    gob_data_associative_array_t *associative_array = NULL;

    if (gob_data_is_slice(data) || gob_data_is_array(data)) {
        gob_data_array_t  *array = gob_data_to_array(data);
	allocator = array->allocator;
    }
    else {
        associative_array = gob_data_to_associative_array(data);
        allocator = associative_array->allocator;
    }

    gob_data_iterator_t *iter =
        wmem_new0(allocator, gob_data_iterator_t);

    iter->magic = GOB_DATA_ITERATOR_MAGIC;
    iter->data = data;

    if (gob_data_is_slice(data) || gob_data_is_array(data)) {
        iter->ptr = GUINT_TO_POINTER(0);

        return iter;
    }

    iter->ptr = wmem_list_head(associative_array->ordered_list);

    return iter;
}

gob_data_iterator_t *
gob_data_iter_next(gob_data_iterator_t *iter) {
    if (iter == NULL) {
        return NULL;
    }

    if (iter->magic != GOB_DATA_ITERATOR_MAGIC) {
        return NULL;
    }

    if (gob_data_is_slice(iter->data) ||
        gob_data_is_array(iter->data)) {
        gob_data_array_t *array = gob_data_to_array(iter->data);

        unsigned int array_size = GPOINTER_TO_UINT(iter->ptr);

        if (array_size >= array->entries) {
            return NULL;
        }

        iter->ptr = GUINT_TO_POINTER(++array_size);

        return iter;
    }

    if (!gob_data_is_struct(iter->data) &&
        !gob_data_is_map(iter->data)) {
        return NULL;
    }

    if (!iter->ptr) {
        return NULL;
    }

    iter->ptr = wmem_list_frame_next((wmem_list_frame_t *)iter->ptr);

    return iter;
}

gob_data_t *
gob_data_iter_value(gob_data_iterator_t *iter) {
    if (iter == NULL) {
        return NULL;
    }

    if (iter->magic != GOB_DATA_ITERATOR_MAGIC) {
        return NULL;
    }

    if (gob_data_is_slice(iter->data) ||
        gob_data_is_array(iter->data)) {
        gob_data_array_t *array = gob_data_to_array(iter->data);

        if (GPOINTER_TO_UINT(iter->ptr) > array->entries) {
            return NULL;
        }

        return array->table[GPOINTER_TO_UINT(iter->ptr)];
    }
    else if (gob_data_is_struct(iter->data) ||
             gob_data_is_map(iter->data)) {
        wmem_list_frame_t *ptr =
            wmem_list_frame_next((wmem_list_frame_t *)iter->ptr);

	if (!ptr) {
            return NULL;
        }

        void *key = wmem_list_frame_data(ptr);

	gob_data_associative_array_t *associative_array =
            gob_data_to_associative_array(iter->data);

	return wmem_map_lookup(associative_array->map, key);
    }

    return NULL;
}

const gob_data_t *
gob_data_iter_key(gob_data_iterator_t *iter) {
    if (!iter) {
        return NULL;
    }

    if (iter->magic != GOB_DATA_ITERATOR_MAGIC) {
        return NULL;
    }

    if (!gob_data_is_struct(iter->data) &&
        !gob_data_is_map(iter->data)) {
        return NULL;
    }

    if (!iter->ptr) {
        return NULL;
    }

    return (const gob_data_t*)wmem_list_frame_data((wmem_list_frame_t *)iter->ptr);
}

gob_data_iterator_t *
gob_data_iter_at(gob_data_t *data, const char *key) {
    if (!key || (!gob_data_is_struct(data) && !gob_data_is_map(data))) {
        return NULL;
    }

    gob_data_associative_array_t *associative_array =
        gob_data_to_associative_array(data);

    wmem_list_frame_t *ptr =
        wmem_list_find(associative_array->ordered_list, key);

    if (!ptr) {
        return NULL;
    }

    gob_data_iterator_t *iter =
        wmem_new0(associative_array->allocator, gob_data_iterator_t);

    iter->magic = GOB_DATA_ITERATOR_MAGIC;
    iter->data = data;
    iter->ptr = ptr;

    return iter;
}

// Array
static gob_data_t *
gob_data_base_array(wmem_allocator_t *allocator, gob_data_type_t data_type,
                    int64_t type_id) {
    gob_data_array_t *array = wmem_new0(allocator, gob_data_array_t);

    if (!array) {
        return NULL;
    }

    gob_data_init(&array->data, data_type, type_id);

    array->allocator = allocator;
    array->entries = 0;
    array->size = 8;

    array->table = wmem_alloc(allocator, array->size * sizeof(gob_data_t *));
    if (!array->table) {
        wmem_free(allocator, array);
        return NULL;
    }

    return &array->data;
}

static size_t
gob_data_array_size_safe(const gob_data_t *data) {
    return gob_data_to_array(data)->entries;
}

static gob_data_t *
gob_data_array_get_safe(const gob_data_t *data, size_t array_index) {
    gob_data_array_t *array = gob_data_to_array(data);

    if (array_index >= array->entries)
        return NULL;

    return array->table[array_index];
}

static gob_data_t **
gob_data_array_grow(gob_data_array_t *array, size_t amount) {
    size_t new_size;
    gob_data_t **old_table, **new_table;

    if (array->entries + amount <= array->size) {
        return array->table;
    }

    old_table = array->table;

    new_size = MAX(array->size + amount, array->size * 2);
    new_table = wmem_realloc(array->allocator, old_table,
                             new_size * sizeof(gob_data_t *));
    if (!new_table)
        return NULL;

    array->size = new_size;
    array->table = new_table;

    return array->table;
}

static int
gob_data_array_append_safe(gob_data_t *data, gob_data_t *value) {
    if (!value || data == value) {
        return -1;
    }

    gob_data_array_t *array = gob_data_to_array(data);

    if (!gob_data_array_grow(array, 1)) {
        return -1;
    }

    array->table[array->entries] = value;
    array->entries++;

    return 0;
}

gob_data_t *
gob_data_array(wmem_allocator_t *allocator, int64_t type_id) {
    return gob_data_base_array(allocator, GOB_TYPE_ARRAY, type_id);
}

size_t
gob_data_array_size(const gob_data_t *data) {
    if (!gob_data_is_array(data)) {
        return 0;
    }

    return gob_data_array_size_safe(data);
}

gob_data_t *
gob_data_array_get(const gob_data_t *data, size_t array_index) {
    if (!gob_data_is_array(data)) {
        return NULL;
    }

    return gob_data_array_get_safe(data, array_index);
}

int
gob_data_array_append(gob_data_t *data, gob_data_t *value) {
    if (!gob_data_is_array(data)) {
        return -1;
    }

    return gob_data_array_append_safe(data, value);
}

// Slice
gob_data_t *
gob_data_slice(wmem_allocator_t *allocator, int64_t type_id) {
    return gob_data_base_array(allocator, GOB_TYPE_SLICE, type_id);
}

size_t
gob_data_slice_size(const gob_data_t *data) {
    if (!gob_data_is_slice(data)) {
        return 0;
    }

    return gob_data_array_size_safe(data);
}

gob_data_t *
gob_data_slice_get(const gob_data_t *data, size_t slice_index) {
    if (!gob_data_is_slice(data)) {
        return NULL;
    }

    return gob_data_array_get_safe(data, slice_index);
}

int
gob_data_slice_append(gob_data_t *data, gob_data_t *value) {
    if (!gob_data_is_slice(data)) {
        return -1;
    }

    return gob_data_array_append_safe(data, value);
}

// String
static gob_data_t *
gob_data_base_stringn(wmem_allocator_t *allocator,
                      gob_data_type_t data_type,
                      const char *value, size_t len) {
    if (!value) {
        return NULL;
    }

    gob_data_string_t *string = wmem_new0(allocator, gob_data_string_t);

    if (!string) {
        return NULL;
    }

    gob_data_init(&string->data, data_type, GOB_TYPE_STRING);

    string->value = wmem_strndup(allocator, value, len);
    string->length = len;

    return &string->data;
}

static size_t
gob_data_string_length_safe(gob_data_t *data) {
    return gob_data_to_string(data)->length;
}

gob_data_t *
gob_data_stringn(wmem_allocator_t *allocator, const char *value, size_t len) {
    return gob_data_base_stringn(allocator, GOB_TYPE_STRING, value, len);
}

gob_data_t *
gob_data_string(wmem_allocator_t *allocator, const char *value) {
    return gob_data_stringn(allocator, value, strlen(value));
}

const char *
gob_data_string_value(const gob_data_t *data) {
    if (!gob_data_is_string(data)) {
        return NULL;
    }

    return gob_data_to_string(data)->value;
}

size_t
gob_data_string_length(gob_data_t *data) {
    if (!gob_data_is_string(data)) {
        return 0;
    }

    return gob_data_string_length_safe(data);
}

// Byte slice
gob_data_t *
gob_data_byte_slicen(wmem_allocator_t *allocator, const char *value,
                     size_t len) {
    return gob_data_base_stringn(allocator, GOB_TYPE_BYTE_SLICE, value, len);
}

gob_data_t *
gob_data_byte_slice(wmem_allocator_t *allocator, const char *value) {
    return gob_data_byte_slicen(allocator, value, strlen(value));
}

const char *
gob_data_byte_slice_value(const gob_data_t *data) {
    if (!gob_data_is_byte_slice(data)) {
        return NULL;
    }

    return gob_data_to_string(data)->value;
}

size_t
gob_data_byte_slice_length(gob_data_t *data) {
    if (!gob_data_is_byte_slice(data)) {
        return 0;
    }

    return gob_data_string_length_safe(data);
}

// Integer
gob_data_t *
gob_data_integer(wmem_allocator_t *allocator, int64_t value) {
    gob_data_integer_t *integer = wmem_new0(allocator, gob_data_integer_t);

    if (!integer) {
        return NULL;
    }

    gob_data_init(&integer->data, GOB_TYPE_INT, GOB_TYPE_INT);

    integer->value = value;

    return &integer->data;
}

int64_t
gob_data_integer_value(const gob_data_t *data) {
    if (!gob_data_is_integer(data))
        return 0;

    return gob_data_to_integer(data)->value;
}

// Unisgned integer
gob_data_t *
gob_data_unsigned_integer(wmem_allocator_t *allocator, uint64_t value) {
    gob_data_unsigned_integer_t *unsigned_integer =
        wmem_new0(allocator, gob_data_unsigned_integer_t);

    if (!unsigned_integer) {
        return NULL;
    }

    gob_data_init(&unsigned_integer->data, GOB_TYPE_UINT, GOB_TYPE_UINT);

    unsigned_integer->value = value;

    return &unsigned_integer->data;
}

uint64_t
gob_data_unsigned_integer_value(const gob_data_t *data) {
    if (!gob_data_is_unsigned_integer(data))
        return 0;

    return gob_data_to_unsigned_integer(data)->value;
}

// Real
gob_data_t *
gob_data_float(wmem_allocator_t *allocator, double value) {
    gob_data_float_t *f = wmem_new0(allocator, gob_data_float_t);

    if (!f) {
        return NULL;
    }

    gob_data_init(&f->data, GOB_TYPE_FLOAT, GOB_TYPE_FLOAT);

    if (isnan(value)) {
        f->value = NAN;
    }
    else if (isinf(value)) {
        if (signbit(value)) {
            f->value = -HUGE_VAL;
        }
        else {
            f->value = HUGE_VAL;
        }
    }
    else {
        f->value = value;
    }

    return &f->data;
}

double
gob_data_float_value(const gob_data_t *data) {
    if (!gob_data_is_float(data))
        return 0;

    return gob_data_to_float(data)->value;
}

// Complex
gob_data_t *
gob_data_complex(wmem_allocator_t *allocator, double real, double imaginary) {
    gob_data_complex_t *complex = wmem_new0(allocator, gob_data_complex_t);

    if (!complex) {
        return NULL;
    }

    gob_data_init(&complex->data, GOB_TYPE_COMPLEX, GOB_TYPE_COMPLEX);

    if (isnan(real)) {
        complex->real = NAN;
    }
    else if (isinf(real)) {
        if (signbit(real)) {
            complex->real = -HUGE_VAL;
        }
        else {
            complex->real = HUGE_VAL;
        }
    }
    else {
        complex->real = real;
    }

    if (isnan(imaginary)) {
        complex->real = NAN;
    }
    else if (isinf(imaginary)) {
        if (signbit(imaginary)) {
            complex->imaginary = -HUGE_VAL;
        }
        else {
            complex->imaginary = HUGE_VAL;
        }
    }
    else {
        complex->imaginary = imaginary;
    }

    return &complex->data;
}

double
gob_data_complex_real_value(const gob_data_t *data) {
    if (!gob_data_is_complex(data))
        return 0;

    return gob_data_to_complex(data)->real;
}

double
gob_data_complex_imaginary_value(const gob_data_t *data) {
    if (!gob_data_is_complex(data))
        return 0;

    return gob_data_to_complex(data)->imaginary;
}

// Simple values
gob_data_t *
gob_data_boolean(wmem_allocator_t *allocator, bool value) {
    gob_data_boolean_t *b = wmem_new0(allocator, gob_data_boolean_t);

    if (!b) {
        return NULL;
    }

    gob_data_init(&b->data, GOB_TYPE_BOOL, GOB_TYPE_BOOL);

    b->value = value;

    return &b->data;
}

bool
gob_data_boolean_value(const gob_data_t *data) {
    if (!gob_data_is_boolean(data)) {
        return false;
    }

    return gob_data_to_boolean(data)->value;
}
