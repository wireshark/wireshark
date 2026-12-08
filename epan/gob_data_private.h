/* gob_data_private.h
 * Private type definitions and macro definitions used to manipulate gob stream
 * representations.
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

#include "gob_data.h"
#include "wireshark.h"

#define container_of(ptr_, type_, member_) \
    ((type_ *)((char *)ptr_ - offsetof(type_, member_)))

typedef struct {
    gob_data_t data;
    wmem_map_t *map;
    wmem_list_t *ordered_list;
    wmem_allocator_t *allocator;
} gob_data_associative_array_t;

typedef struct {
    gob_data_t data;
    size_t size;
    size_t entries;
    gob_data_t **table;
    wmem_allocator_t *allocator;
} gob_data_array_t;

typedef struct {
    gob_data_t data;
    char *value;
    size_t length;
} gob_data_string_t;

typedef struct {
    gob_data_t data;
    double value;
} gob_data_float_t;

typedef struct {
    gob_data_t data;
    double real;
    double imaginary;
} gob_data_complex_t;

typedef struct {
    gob_data_t data;
    int64_t value;
} gob_data_integer_t;

typedef struct {
    gob_data_t data;
    uint64_t value;
} gob_data_unsigned_integer_t;

typedef struct {
    gob_data_t data;
    bool value;
} gob_data_boolean_t;

struct _gob_data_iterator_t {
    uint32_t magic;
    gob_data_t *data;
    void *ptr;
};

#define gob_data_to_associative_array(gob_data_) container_of(gob_data_, gob_data_associative_array_t, data)
#define gob_data_to_array(gob_data_)             container_of(gob_data_, gob_data_array_t, data)
#define gob_data_to_string(gob_data_)            container_of(gob_data_, gob_data_string_t, data)
#define gob_data_to_float(gob_data_)             container_of(gob_data_, gob_data_float_t, data)
#define gob_data_to_complex(gob_data_)           container_of(gob_data_, gob_data_complex_t, data)
#define gob_data_to_integer(gob_data_)           container_of(gob_data_, gob_data_integer_t, data)
#define gob_data_to_unsigned_integer(gob_data_)  container_of(gob_data_, gob_data_unsigned_integer_t, data)
#define gob_data_to_boolean(gob_data_)           container_of(gob_data_, gob_data_boolean_t, data)
