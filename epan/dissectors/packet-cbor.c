/* packet-cbor.c
 * Routines for Concise Binary Object Representation (CBOR) (STD 94) dissection
 * References:
 *     RFC 8949: https://tools.ietf.org/html/rfc8949
 *     RFC 8742: https://tools.ietf.org/html/rfc8742
 *     RFC 8610: https://tools.ietf.org/html/rfc8610
 *
 * Copyright 2015, Hauke Mehrtens <hauke@hauke-m.de>
 * Copyright 2022, Stig Bjorlykke <stig@bjorlykke.org>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <math.h>

#include "packet-cbor.h"
#include <epan/packet.h>
#include <epan/exceptions.h>
#include <epan/expert.h>
#include <epan/proto_data.h>
#include <epan/wscbor.h>
#include <wsutil/str_util.h>
#include <wsutil/to_str.h>

void proto_register_cbor(void);
void proto_reg_handoff_cbor(void);

enum {
	/// No diagnostic text
	CBOR_DIAG_NONE,
	/// One diagnostic at the top of the tree
	CBOR_DIAG_TOP,
	/// One diagnostic for each CBOR item, including the top
	CBOR_DIAG_ALL,
};
static const enum_val_t cbor_display_diagnostic_choices[] = {
	{"none", "Disabled", CBOR_DIAG_NONE},
	{"top", "Only for the top item", CBOR_DIAG_TOP},
	{"all", "For all items recursively", CBOR_DIAG_ALL},
	{NULL, NULL, 0},
};

// Protocol preferences and defaults
static bool cbor_dissect_embeded_bstr = false;
static int cbor_display_diagnostic = CBOR_DIAG_NONE;
static bool cbor_diagnostic_bstr_text = true;

static int proto_cbor;

static int hf_cbor_item_major_type;
static int hf_cbor_item_integer_size;
static int hf_cbor_item_length_size;
static int hf_cbor_item_length5;
static int hf_cbor_item_length;
static int hf_cbor_item_items5;
static int hf_cbor_item_items;
static int hf_cbor_item_pairs5;
static int hf_cbor_item_pairs;
static int hf_cbor_item_float_simple_type;
static int hf_cbor_item_unsigned_integer;
static int hf_cbor_item_negative_integer;
static int hf_cbor_item_text_string;
static int hf_cbor_item_byte_string;
static int hf_cbor_item_array;
static int hf_cbor_item_map;
static int hf_cbor_item_tag;
static int hf_cbor_item_float_simple;
static int hf_cbor_type_uint5;
static int hf_cbor_type_uint;
static int hf_cbor_type_nint;
static int hf_cbor_type_byte_string;
static int hf_cbor_type_byte_string_indef;
static int hf_cbor_type_text_string;
static int hf_cbor_type_text_string_indef;
static int hf_cbor_type_tag;
static int hf_cbor_type_simple_data5;
static int hf_cbor_type_simple_data8;
static int hf_cbor_type_float16;
static int hf_cbor_type_float32;
static int hf_cbor_type_float64;
static int hf_cbor_seq_len;
static int hf_cbor_diag_text;

static int ett_cbor;
static int ett_cbor_type;
static int ett_cbor_unsigned_integer;
static int ett_cbor_negative_integer;
static int ett_cbor_byte_string;
static int ett_cbor_byte_string_indef;
static int ett_cbor_text_string;
static int ett_cbor_text_string_indef;
static int ett_cbor_array;
static int ett_cbor_map;
static int ett_cbor_tag;
static int ett_cbor_float_simple;

static expert_field ei_cbor_invalid_minor_type;
static expert_field ei_cbor_invalid_element;
static expert_field ei_cbor_too_long_length;
static expert_field ei_cbor_max_recursion_depth_reached;
static expert_field ei_cbor_embedded_bstr;

static dissector_handle_t cbor_handle;
static dissector_handle_t cborseq_handle;

static heur_dissector_list_t cbor_bstr_heur;

#define CBOR_TYPE_USIGNED_INT   0
#define CBOR_TYPE_NEGATIVE_INT  1
#define CBOR_TYPE_BYTE_STRING   2
#define CBOR_TYPE_TEXT_STRING   3
#define CBOR_TYPE_ARRAY		4
#define CBOR_TYPE_MAP		5
#define CBOR_TYPE_TAGGED	6
#define CBOR_TYPE_FLOAT		7

static const value_string major_type_vals[] = {
	{ 0, "Unsigned Integer" },
	{ 1, "Negative Integer" },
	{ 2, "Byte String" },
	{ 3, "Text String" },
	{ 4, "Array" },
	{ 5, "Map" },
	{ 6, "Tagged" },
	{ 7, "Floating-Point or Simple" },
	{ 0, NULL }
};

static const value_string integer_size_vals[] = {
	{ 24, "1 byte" },
	{ 25, "2 bytes" },
	{ 26, "4 bytes" },
	{ 27, "8 bytes" },
	{ 28, "Reserved for future additions" },
	{ 29, "Reserved for future additions" },
	{ 30, "Reserved for future additions" },
	{ 31, "No argument value is derived" },
	{ 0, NULL }
};

static const value_string length_size_vals[] = {
	{ 24, "1 byte" },
	{ 25, "2 bytes" },
	{ 26, "4 bytes" },
	{ 27, "8 bytes" },
	{ 28, "Reserved for future additions" },
	{ 29, "Reserved for future additions" },
	{ 30, "Reserved for future additions" },
	{ 31, "Indefinite Length" },
	{ 0, NULL }
};

static const value_string float_simple_type_vals[] = {
	{ 24, "Simple value" },
	{ 25, "IEEE 754 Half-Precision Float" },
	{ 26, "IEEE 754 Single-Precision Float" },
	{ 27, "IEEE 754 Double-Precision Float" },
	{ 28, "Reserved for future additions" },
	{ 29, "Reserved for future additions" },
	{ 30, "Reserved for future additions" },
	{ 31, "Break indefinite length" },
	{ 0, NULL }
};

/* see https://www.iana.org/assignments/cbor-tags/cbor-tags.xhtml#tags */
static const val64_string tag64_vals[] = {
	{ 0, "Standard date/time string" },
	{ 1, "Epoch-based date/time" },
	{ 2, "Positive bignum" },
	{ 3, "Negative bignum" },
	{ 4, "Decimal fraction" },
	{ 5, "Bigfloat" },
	{ 16, "COSE Single Recipient Encrypted Data Object" },
	{ 17, "COSE Mac w/o Recipients Object" },
	{ 18, "COSE Single Signer Data Object" },
	{ 19, "COSE standalone V2 countersignature" },
	{ 21, "Expected conversion to base64url encoding" },
	{ 22, "Expected conversion to base64 encoding" },
	{ 23, "Expected conversion to base16 encoding" },
	{ 24, "Encoded CBOR data item" },
	{ 25, "reference the nth previously seen string" },
	{ 26, "Serialised Perl object with classname and constructor arguments" },
	{ 27, "Serialised language-independent object with type name and constructor arguments" },
	{ 28, "mark value as (potentially) shared" },
	{ 29, "reference nth marked value" },
	{ 30, "Rational number" },
	{ 32, "URI" },
	{ 33, "base64url" },
	{ 34, "base64" },
	{ 35, "Regular expression" },
	{ 36, "MIME message" },
	{ 37, "Binary UUID" },
	{ 38, "Language-tagged string" },
	{ 39, "Identifier" },
	{ 61, "CBOR Web Token (CWT)" },
	{ 63, "Encoded CBOR Sequence" },
	{ 100, "Number of days since the epoch date 1970-01-01" },
	{ 256, "mark value as having string references" },
	{ 257, "Binary MIME message" },
	{ 264, "Decimal fraction with arbitrary exponent" },
	{ 265, "Bigfloat with arbitrary exponent" },
	{ 1004, "RFC 3339 full-date string" },
	{ 22098, "hint that indicates an additional level of indirection" },
	{ 55799, "Self-describe CBOR" },
	{ 0, NULL },
};
/// Display text for simple values
static const value_string vals_simple_data[] = {
	{ 20, "False" },
	{ 21, "True" },
	{ 22, "Null" },
	{ 23, "Undefined" },
	{ 0, NULL },
};
/// Diagnostic form of simple values
static const value_string vals_simple_diag[] = {
	{ 20, "false" },
	{ 21, "true" },
	{ 22, "null" },
	{ 23, "undefined" },
	{ 0, NULL },
};

/// Context for CBOR diagnostic notation text
typedef struct {
	/// Working buffer to append to
	wmem_strbuf_t *buf;
	/// Stack of parent item buffers
	wmem_stack_t *stack;
} cbor_diag_ctx_t;

/** Initialize a diagnostic text context.
 *
 * @param[out] ptr The pointer to replace if NULL.
 * @param[in] alloc The packet allocator to use.
 * @param is_sequence True if decoding a sequence with diagnostic above the top items.
 */
static void cbor_diag_ctx_init(cbor_diag_ctx_t **ptr, wmem_allocator_t *alloc, bool is_sequence) {
	if (!*ptr && (cbor_display_diagnostic != CBOR_DIAG_NONE)) {
		*ptr = wmem_new0(alloc, cbor_diag_ctx_t);
		(*ptr)->buf = is_sequence ? wmem_strbuf_new(alloc, NULL) : NULL;
		(*ptr)->stack = wmem_stack_new(alloc);
	}
}

/** Extract the current value from a diagnostic context.
 *
 * @param[in] ctx The context to read from or NULL if not valid.
 * @param type_major Used for specific cases of indefinite length strings.
 * @return The diagnostic text, which may be augmented from the direct buffer.
 */
static const char * cbor_diag_ctx_get(const cbor_diag_ctx_t *ctx, uint8_t type_major) {
	if (!ctx) {
		return "/invalid/";
	}
	const char *got = wmem_strbuf_get_str(ctx->buf);
	if (strcmp(got, "(_ )") == 0) {
		got = (type_major == CBOR_TYPE_BYTE_STRING) ? "''_" : "\"\"_";
	}
	return got;
}

static bool
dissect_cbor_main_type(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, cbor_diag_ctx_t *ctx);

static bool
dissect_cbor_float_simple_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx);

static bool
dissect_cbor_unsigned_integer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint64_t value = 0;
	proto_item *item;
	proto_tree *subtree;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_unsigned_integer, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_unsigned_integer);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);
	if (type_minor <= 0x17) {
		proto_tree_add_item(subtree, hf_cbor_type_uint5, tvb, *offset, 1, ENC_BIG_ENDIAN);
		value = type_minor;
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_integer_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_uint, tvb, *offset, 1, ENC_BIG_ENDIAN, &value);
		*offset += 1;
		break;
	case 0x19:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_uint, tvb, *offset, 2, ENC_BIG_ENDIAN, &value);
		*offset += 2;
		break;
	case 0x1a:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_uint, tvb, *offset, 4, ENC_BIG_ENDIAN, &value);
		*offset += 4;
		break;
	case 0x1b:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_uint, tvb, *offset, 8, ENC_BIG_ENDIAN, &value);
		*offset += 8;
		break;
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in unsigned integer", type_minor);
			return false;
		}
		break;
	}

	proto_item_append_text(item, ": %" PRIu64, value);
	proto_item_set_end(item, tvb, *offset);

	if (ctx) {
		wmem_strbuf_append_printf(ctx->buf, "%" PRIu64, value);
	}

	return true;
}

static bool
dissect_cbor_negative_integer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint64_t arg = 0;
	int64_t value = 0;
	proto_item *item;
	proto_tree *subtree;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_negative_integer, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_negative_integer);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);
	if (type_minor <= 0x17) {
		arg = type_minor;
		value = (int64_t)-1 - arg;
		/* Keep correct bit representation with a modified value. */
		proto_tree_add_int64_bits_format_value(subtree, hf_cbor_type_nint, tvb, *offset * 8 + 3, 5, type_minor, ENC_BIG_ENDIAN, "%" PRId64, value);
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_integer_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		arg = tvb_get_uint8(tvb, *offset);
		value = (int64_t)-1 - arg;
		proto_tree_add_int64(subtree, hf_cbor_type_nint, tvb, *offset, 1, value);
		*offset += 1;
		break;
	case 0x19:
		arg = tvb_get_ntohs(tvb, *offset);
		value = (int64_t)-1 - arg;
		proto_tree_add_int64(subtree, hf_cbor_type_nint, tvb, *offset, 2, value);
		*offset += 2;
		break;
	case 0x1a:
		arg = tvb_get_ntohl(tvb, *offset);
		value = (int64_t)-1 - arg;
		proto_tree_add_int64(subtree, hf_cbor_type_nint, tvb, *offset, 4, value);
		*offset += 4;
		break;
	case 0x1b:
		arg = tvb_get_ntoh64(tvb, *offset);
		/* TODO: an overflow could happen here, for negative int < INT64_MIN */
		value = (int64_t)-1 - arg;
		if (value > -1) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_too_long_length,
				"The value is too negative, Wireshark can not display it correctly");
		}
		proto_tree_add_int64(subtree, hf_cbor_type_nint, tvb, *offset, 8, value);
		*offset += 8;
		break;
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in negative integer", type_minor);
			return false;
		}
		break;
	}

	if (arg == UINT64_MAX) {
		proto_item_append_text(item, ": -18446744073709551616");
	}
	else {
		proto_item_append_text(item, ": -%" PRIu64, arg + 1);
	}
	proto_item_set_end(item, tvb, *offset);

	if (ctx) {
		if (arg == UINT64_MAX) {
			wmem_strbuf_append(ctx->buf, "-18446744073709551616");
		}
		else {
			wmem_strbuf_append_printf(ctx->buf, "-%" PRIu64, arg + 1);
		}
	}

	return true;
}

/** Escape the quote character itself after escaping non-printable text.
 */
static char *
cbor_diag_escape(wmem_allocator_t *alloc, const char *in, char quote) {
	const char reject[2] = { quote };

	wmem_strbuf_t *buf = wmem_strbuf_new(alloc, NULL);
	while (*in) {
		size_t width = strcspn(in, reject);
		if (width) {
			wmem_strbuf_append_len(buf, in, width);
			in += width;
		}
		if (*in) {
			wmem_strbuf_append_printf(buf, "\\%c", quote);
			++in;
		}
	}
	return wmem_strbuf_finalize(buf);
}

static bool
// NOLINTNEXTLINE(misc-no-recursion)
dissect_cbor_byte_string(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint64_t length;
	int      eof_type;
	proto_tree *subtree;
	proto_item *item;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_byte_string, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_byte_string);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);
	if (type_minor <= 0x17) {
		proto_tree_add_item(subtree, hf_cbor_item_length5, tvb, *offset, 1, ENC_BIG_ENDIAN);
		length = type_minor;
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_length_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 1, ENC_BIG_ENDIAN, &length);
		*offset += 1;
		break;
	case 0x19:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 2, ENC_BIG_ENDIAN, &length);
		*offset += 2;
		break;
	case 0x1a:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 4, ENC_BIG_ENDIAN, &length);
		*offset += 4;
		break;
	case 0x1b:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 8, ENC_BIG_ENDIAN, &length);
		*offset += 8;
		break;
	case 0x1f: {
		proto_item_append_text(item, ": (indefinite length)");
		item = proto_tree_add_item(subtree, hf_cbor_type_byte_string_indef, tvb, *offset, 1, ENC_NA);
		subtree = proto_item_add_subtree(item, ett_cbor_byte_string_indef);
		if (ctx) {
			wmem_strbuf_append_printf(ctx->buf, "(_ ");
		}
		bool first = true;
		while (1) {
			eof_type = tvb_get_uint8(tvb, *offset);
			if (eof_type == 0xff) {
				dissect_cbor_float_simple_data(tvb, pinfo, subtree, offset, 0x1f, ctx);
				proto_item_set_end(item, tvb, *offset);
				if (ctx) {
					wmem_strbuf_append_printf(ctx->buf, ")");
				}
				return true;
			}

			if (((eof_type & 0xe0) >> 5) != CBOR_TYPE_BYTE_STRING) {
				expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_element,
					"invalid element %i, expected byte string", (eof_type & 0xe0) >> 5);
				return false;
			}

			unsigned recursion_depth = p_get_proto_depth(pinfo, proto_cbor);
			if (recursion_depth >= prefs.gui_max_tree_depth / 4) {
				proto_tree_add_expert(subtree, pinfo, &ei_cbor_max_recursion_depth_reached, tvb, 0, 0);
				return false;
			}
			p_set_proto_depth(pinfo, proto_cbor, recursion_depth + 1);

			if (ctx) {
				if (first) {
					first = false;
				}
				else {
					wmem_strbuf_append(ctx->buf, ", ");
				}
			}
			bool recursed = dissect_cbor_byte_string(tvb, pinfo, subtree, offset, eof_type & 0x1f, ctx);
			p_set_proto_depth(pinfo, proto_cbor, recursion_depth);

			if (!recursed) {
				return false;
			}
		}
		DISSECTOR_ASSERT_NOT_REACHED();
		return false;
	}
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in byte string", type_minor);
			return false;
		}
		break;
	}

	if (length > INT32_MAX) {
		expert_add_info_format(pinfo, subtree, &ei_cbor_too_long_length,
			"the length (%" PRIu64 ") of the byte string too long", length);
		return false;
	}

	proto_item *item_data = proto_tree_add_item(subtree, hf_cbor_type_byte_string, tvb, *offset, (int)length, ENC_NA);
	if (ckd_add(offset, *offset, length)) {
		expert_add_info_format(pinfo, subtree, &ei_cbor_too_long_length,
			"the length (%" PRIu64 ") of the byte string too long", length);
		return false;
	}

	proto_item_append_text(item, ": (%" PRIu64 " byte%s)", length, plurality(length, "", "s"));
	proto_item_set_end(item, tvb, *offset);
	unsigned int_start = *offset - (unsigned)length;

	tvbuff_t *content_tvb = tvb_new_subset_length(tvb, int_start, (unsigned)length);

	bool heur_valid = false;
	if (cbor_dissect_embeded_bstr && length) {
		heur_dtbl_entry_t *entry = NULL;
		heur_valid = dissector_try_heuristic(cbor_bstr_heur, content_tvb, pinfo, subtree, &entry, ctx);
		if (heur_valid) {
			expert_add_info_format(pinfo, item_data, &ei_cbor_embedded_bstr, "Heuristic dissection matched as: %s", entry->display_name);
		}
	}

	if (ctx && !heur_valid) {
		if (cbor_diagnostic_bstr_text && tvb_utf_8_isprint_remaining(content_tvb, 0)) {
			char *text = tvb_format_text(pinfo->pool, content_tvb, 0, (unsigned)length);
			wmem_strbuf_append_printf(ctx->buf, "'%s'", cbor_diag_escape(pinfo->pool, text, '\''));
		}
		else {
			char *hexstr = bytes_to_str_maxlen(pinfo->pool, tvb_get_ptr(content_tvb, 0, (unsigned)length), length, length);
			wmem_strbuf_append_printf(ctx->buf, "h'%s'", hexstr);
		}
	}

	return true;
}

static bool
// NOLINTNEXTLINE(misc-no-recursion)
dissect_cbor_text_string(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	const uint8_t *value = NULL;
	uint64_t length = 0;
	int      eof_type, new_offset;
	proto_tree *subtree;
	proto_item *item;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_text_string, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_text_string);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);
	if (type_minor <= 0x17) {
		proto_tree_add_item(subtree, hf_cbor_item_length5, tvb, *offset, 1, ENC_BIG_ENDIAN);
		length = type_minor;
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_length_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 1, ENC_BIG_ENDIAN, &length);
		*offset += 1;
		break;
	case 0x19:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 2, ENC_BIG_ENDIAN, &length);
		*offset += 2;
		break;
	case 0x1a:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 4, ENC_BIG_ENDIAN, &length);
		*offset += 4;
		break;
	case 0x1b:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_length, tvb, *offset, 8, ENC_BIG_ENDIAN, &length);
		*offset += 8;
		break;
	case 0x1f: {
		proto_item_append_text(item, ": (indefinite length)");
		item = proto_tree_add_item(subtree, hf_cbor_type_text_string_indef, tvb, *offset, 1, ENC_NA);
		subtree = proto_item_add_subtree(item, ett_cbor_text_string_indef);
		if (ctx) {
			wmem_strbuf_append_printf(ctx->buf, "(_ ");
		}
		bool first = true;
		while (1) {
			eof_type = tvb_get_uint8(tvb, *offset);
			if (eof_type == 0xff) {
				dissect_cbor_float_simple_data(tvb, pinfo, subtree, offset, 0x1f, ctx);
				proto_item_set_end(item, tvb, *offset);
				if (ctx) {
					wmem_strbuf_append_printf(ctx->buf, ")");
				}
				return true;
			}

			if (((eof_type & 0xe0) >> 5) != CBOR_TYPE_TEXT_STRING) {
				expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_element,
					"invalid element %i, expected text string", (eof_type & 0xe0) >> 5);
				return false;
			}

			unsigned recursion_depth = p_get_proto_depth(pinfo, proto_cbor);
			if (recursion_depth >= prefs.gui_max_tree_depth / 4) {
				proto_tree_add_expert(subtree, pinfo, &ei_cbor_max_recursion_depth_reached, tvb, 0, 0);
				return false;
			}
			p_set_proto_depth(pinfo, proto_cbor, recursion_depth + 1);

			if (ctx) {
				if (first) {
					first = false;
				}
				else {
					wmem_strbuf_append(ctx->buf, ", ");
				}
			}
			bool recursed = dissect_cbor_text_string(tvb, pinfo, subtree, offset, eof_type & 0x1f, ctx);
			p_set_proto_depth(pinfo, proto_cbor, recursion_depth);

			if (!recursed) {
				return false;
			}
		}
		DISSECTOR_ASSERT_NOT_REACHED();
		return false;
	}
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in text string", type_minor);
			return false;
		}
		break;
	}

	if (ckd_add(&new_offset, *offset, length)) {
		expert_add_info_format(pinfo, subtree, &ei_cbor_too_long_length,
			"the length (%" PRIu64 ") of the text string too long", length);
		return false;
	}

	tvbuff_t *content_tvb = tvb_new_subset_length(tvb, *offset, (unsigned)length);
	proto_tree_add_item_ret_string(subtree, hf_cbor_type_text_string, content_tvb, 0, (int)length, ENC_BIG_ENDIAN|ENC_UTF_8, pinfo->pool, &value);
	*offset = new_offset;

	proto_item_append_text(item, ": %s", value);
	proto_item_set_end(item, tvb, *offset);

	if (ctx) {
		char *text = tvb_format_text(pinfo->pool, content_tvb, 0, (unsigned)length);
		wmem_strbuf_append_printf(ctx->buf, "\"%s\"", cbor_diag_escape(pinfo->pool, text, '"'));
	}

	return true;
}

static bool
// NOLINTNEXTLINE(misc-no-recursion)
dissect_cbor_array(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint64_t length = 0;
	proto_tree *subtree;
	proto_item *item;
	bool        indefinite = false;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_array, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_array);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);

	if (type_minor <= 0x17) {
		proto_tree_add_item(subtree, hf_cbor_item_items5, tvb, *offset, 1, ENC_BIG_ENDIAN);
		length = type_minor;
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_length_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_items, tvb, *offset, 1, ENC_BIG_ENDIAN, &length);
		*offset += 1;
		break;
	case 0x19:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_items, tvb, *offset, 2, ENC_BIG_ENDIAN, &length);
		*offset += 2;
		break;
	case 0x1a:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_items, tvb, *offset, 4, ENC_BIG_ENDIAN, &length);
		*offset += 4;
		break;
	case 0x1b:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_items, tvb, *offset, 8, ENC_BIG_ENDIAN, &length);
		*offset += 8;
		break;
	case 0x1f:
		length = INT_MAX;
		indefinite = true;
		break;
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in array", type_minor);
			return false;
		}
		break;
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, indefinite ? "[_ " : "[");
	}

	for (uint64_t i = 0; i < length; i++) {
		if (indefinite) {
			int value = tvb_get_uint8(tvb, *offset);
			if (value == 0xff) {
				dissect_cbor_float_simple_data(tvb, pinfo, subtree, offset, 0x1f, ctx);
				break;
			}
		}

		if (ctx && (i != 0)) {
			wmem_strbuf_append(ctx->buf, ", ");
		}

		if (!dissect_cbor_main_type(tvb, pinfo, subtree, offset, ctx)) {
			return false;
		}
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, "]");
	}

	if (indefinite) {
		proto_item_append_text(item, ": (indefinite length)");
	} else {
		proto_item_append_text(item, ": (%" PRIu64 " item%s)", length, plurality(length, "", "s"));
	}
	proto_item_set_end(item, tvb, *offset);

	return true;
}

static bool
// NOLINTNEXTLINE(misc-no-recursion)
dissect_cbor_map(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint64_t    length = 0;
	proto_tree *subtree;
	proto_item *item;
	bool        indefinite = false;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_map, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_map);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);

	if (type_minor <= 0x17) {
		proto_tree_add_item(subtree, hf_cbor_item_pairs5, tvb, *offset, 1, ENC_BIG_ENDIAN);
		length = type_minor;
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_length_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_pairs, tvb, *offset, 1, ENC_BIG_ENDIAN, &length);
		*offset += 1;
		break;
	case 0x19:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_pairs, tvb, *offset, 2, ENC_BIG_ENDIAN, &length);
		*offset += 2;
		break;
	case 0x1a:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_pairs, tvb, *offset, 4, ENC_BIG_ENDIAN, &length);
		*offset += 4;
		break;
	case 0x1b:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_item_pairs, tvb, *offset, 8, ENC_BIG_ENDIAN, &length);
		*offset += 8;
		break;
	case 0x1f:
		length = INT_MAX;
		indefinite = true;
		break;
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in map", type_minor);
			return false;
		}
		break;
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, indefinite ? "{_ " : "{");
	}

	for (uint64_t i = 0; i < length; i++) {
		if (indefinite) {
			int value = tvb_get_uint8(tvb, *offset);
			if (value == 0xff) {
				dissect_cbor_float_simple_data(tvb, pinfo, subtree, offset, 0x1f, ctx);
				break;
			}
		}

		if (ctx && (i != 0)) {
			wmem_strbuf_append(ctx->buf, ", ");
		}

		if (!dissect_cbor_main_type(tvb, pinfo, subtree, offset, ctx)) {
			return false;
		}

		if (ctx) {
			wmem_strbuf_append(ctx->buf, ": ");
		}

		if (!dissect_cbor_main_type(tvb, pinfo, subtree, offset, ctx)) {
			return false;
		}
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, "}");
	}

	if (indefinite) {
		proto_item_append_text(item, ": (indefinite length)");
	} else {
		proto_item_append_text(item, ": (%" PRIu64 " pair%s)", length, plurality(length, "", "s"));
	}
	proto_item_set_end(item, tvb, *offset);

	return true;
}

static bool
// NOLINTNEXTLINE(misc-no-recursion)
dissect_cbor_tag(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint64_t         tag = 0;
	proto_item      *item;
	proto_tree      *subtree;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_tag, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_tag);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);

	if (type_minor <= 0x17) {
		tag = type_minor;
		proto_tree_add_uint64(subtree, hf_cbor_type_tag, tvb, *offset, 1, tag);
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_integer_size, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_tag, tvb, *offset, 1, ENC_BIG_ENDIAN, &tag);
		*offset += 1;
		break;
	case 0x19:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_tag, tvb, *offset, 2, ENC_BIG_ENDIAN, &tag);
		*offset += 2;
		break;
	case 0x1a:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_tag, tvb, *offset, 4, ENC_BIG_ENDIAN, &tag);
		*offset += 4;
		break;
	case 0x1b:
		proto_tree_add_item_ret_uint64(subtree, hf_cbor_type_tag, tvb, *offset, 8, ENC_BIG_ENDIAN, &tag);
		*offset += 8;
		break;
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in tag", type_minor);
			return false;
		}
		break;
	}

	if (ctx) {
		wmem_strbuf_append_printf(ctx->buf, "%" PRIu64 "(", tag);
	}

	if (!dissect_cbor_main_type(tvb, pinfo, subtree, offset, ctx)) {
		return false;
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, ")");
	}

	proto_item_append_text(item, ": %s (%" PRIu64 ")", val64_to_str_wmem(pinfo->pool, tag, tag64_vals, "Unknown"), tag);
	proto_item_set_end(item, tvb, *offset);

	return true;
}

/* based on code from rfc7049 appendix-D */
static float
decode_half(tvbuff_t *tvb, proto_tree *tree, proto_item *item, int *offset, int hfindex)
{
	int half, exponent, mantissa;
	float val = 0;

	half = tvb_get_ntohs(tvb, *offset);
	exponent = (half >> 10) & 0x1f;
	mantissa = half & 0x3ff;

	if (exponent == 0) {
		val = ldexpf((float)mantissa, -24);
		if (half & 0x8000) {
			val = -val;
		}
		proto_tree_add_float(tree, hfindex, tvb, *offset, 2, val);
		proto_item_set_text(item, "Float: %." G_STRINGIFY(FLT_DIG) "g", val);
	} else if (exponent != 31) {
		val = ldexpf((float)(mantissa + 1024), exponent - 25);
		if (half & 0x8000) {
			val = -val;
		}
		proto_tree_add_float(tree, hfindex, tvb, *offset, 2, val);
		proto_item_set_text(item, "Float: %." G_STRINGIFY(FLT_DIG) "g", val);
	} else {
		val = (mantissa == 0) ? INFINITY : NAN;
		if (half & 0x8000) {
			val = -val;
		}
		proto_tree_add_float_format_value(tree, hfindex, tvb, *offset, 2, 0, "%f", val);
		proto_item_set_text(item, "Float: %f", val);
	}
	return val;
}

#define CBOR_DIAG_FLOAT(buf, fmt, val)               \
	if (isnan(val)) {                                \
		wmem_strbuf_append(buf, "NaN");              \
	}                                                \
	else if (isinf(val)) {                           \
		if (val < 0) {                               \
			wmem_strbuf_append(buf, "-");            \
		}                                            \
		wmem_strbuf_append(buf, "Infinity");         \
	}                                                \
	else {                                           \
		char tmp[G_ASCII_DTOSTR_BUF_SIZE];           \
		g_ascii_formatd(tmp, sizeof(tmp), fmt, val); \
		wmem_strbuf_append(buf, tmp);                \
	}


static bool
dissect_cbor_float_simple_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, uint8_t type_minor, cbor_diag_ctx_t *ctx)
{
	uint32_t         simple;
	float            f_value;
	double           d_value;
	proto_item      *item;
	proto_tree      *subtree;

	item = proto_tree_add_item(cbor_tree, hf_cbor_item_float_simple, tvb, *offset, -1, ENC_NA);
	subtree = proto_item_add_subtree(item, ett_cbor_float_simple);

	proto_tree_add_item(subtree, hf_cbor_item_major_type, tvb, *offset, 1, ENC_BIG_ENDIAN);

	if (type_minor <= 0x17) {
		proto_tree_add_item_ret_uint(subtree, hf_cbor_type_simple_data5, tvb, *offset, 1, ENC_BIG_ENDIAN, &simple);
		proto_item_set_text(item, "Simple: %s (%u)", val_to_str_const(simple, vals_simple_data, "Unknown"), simple);
		if (ctx) {
			wmem_strbuf_append_printf(ctx->buf, "%s", val_to_str(pinfo->pool, simple, vals_simple_diag, "simple(%u)"));
		}
	} else {
		proto_tree_add_item(subtree, hf_cbor_item_float_simple_type, tvb, *offset, 1, ENC_BIG_ENDIAN);
	}
	*offset += 1;

	switch (type_minor) {
	case 0x18:
		proto_tree_add_item_ret_uint(subtree, hf_cbor_type_simple_data8, tvb, *offset, 1, ENC_BIG_ENDIAN, &simple);
		proto_item_set_text(item, "Simple: %s (%u)", val_to_str_const(simple, vals_simple_data, "Unknown"), simple);
		*offset += 1;
		if (ctx) {
			wmem_strbuf_append_printf(ctx->buf, "%s", val_to_str(pinfo->pool, simple, vals_simple_diag, "simple(%u)"));
		}
		break;
	case 0x19:
		f_value = decode_half(tvb, subtree, item, offset, hf_cbor_type_float16);
		*offset += 2;
		if (ctx) {
			CBOR_DIAG_FLOAT(ctx->buf, "%#." G_STRINGIFY(FLT_DIG) "g", f_value);
		}
		break;
	case 0x1a:
		f_value = tvb_get_ntohieee_float(tvb, *offset);
		proto_tree_add_item(subtree, hf_cbor_type_float32, tvb, *offset, 4, ENC_BIG_ENDIAN);
		proto_item_set_text(item, "Float: %." G_STRINGIFY(FLT_DIG) "g", f_value);
		*offset += 4;
		if (ctx) {
			CBOR_DIAG_FLOAT(ctx->buf, "%#." G_STRINGIFY(DBL_DIG) "g", f_value);
		}
		break;
	case 0x1b:
		d_value = tvb_get_ntohieee_double(tvb, *offset);
		proto_tree_add_item(subtree, hf_cbor_type_float64, tvb, *offset, 8, ENC_BIG_ENDIAN);
		proto_item_set_text(item, "Float: %." G_STRINGIFY(DBL_DIG) "g", d_value);
		*offset += 8;
		if (ctx) {
			CBOR_DIAG_FLOAT(ctx->buf, "%#." G_STRINGIFY(DBL_DIG) "g", d_value);
		}
		break;
	case 0x1f:
		proto_item_set_text(item, "Break indefinite length (%u)", type_minor);
		break;
	default:
		if (type_minor > 0x17) {
			expert_add_info_format(pinfo, subtree, &ei_cbor_invalid_minor_type,
					"invalid minor type %i in simple data and float", type_minor);
			return false;
		}
		break;
	}

	proto_item_set_end(item, tvb, *offset);

	return true;
}


static bool
// NOLINTNEXTLINE(misc-no-recursion)
dissect_cbor_main_type(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, cbor_diag_ctx_t *ctx)
{
	uint8_t     type;
	uint8_t     type_major;
	uint8_t     type_minor;
	int         init_offset = *offset;

	type = tvb_get_uint8(tvb, *offset);

	type_major = (type & 0xe0) >> 5;
	type_minor = (type & 0x1f);

	unsigned recursion_depth = p_get_proto_depth(pinfo, proto_cbor);
	/* dissect_cbor_main_type and dissect_cbor_tag/dissect_cbor_map can exhaust
	 * the stack calling each other recursively on malformed packets otherwise */
	if (recursion_depth >= prefs.gui_max_tree_depth / 4) {
		proto_tree_add_expert(cbor_tree, pinfo, &ei_cbor_max_recursion_depth_reached, tvb, 0, 0);
		return false;
	}
	p_set_proto_depth(pinfo, proto_cbor, recursion_depth + 1);

	if (ctx) {
		wmem_stack_push(ctx->stack, ctx->buf);
		ctx->buf = wmem_strbuf_new(pinfo->pool, NULL);
	}

	bool valid = false;
	switch (type_major) {
	case CBOR_TYPE_USIGNED_INT:
		valid = dissect_cbor_unsigned_integer(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_NEGATIVE_INT:
		valid = dissect_cbor_negative_integer(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_BYTE_STRING:
		valid = dissect_cbor_byte_string(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_TEXT_STRING:
		valid = dissect_cbor_text_string(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_ARRAY:
		valid = dissect_cbor_array(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_MAP:
		valid = dissect_cbor_map(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_TAGGED:
		valid = dissect_cbor_tag(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	case CBOR_TYPE_FLOAT:
		valid = dissect_cbor_float_simple_data(tvb, pinfo, cbor_tree, offset, type_minor, ctx);
		break;
	default:
		DISSECTOR_ASSERT_NOT_REACHED();
	}

	if (ctx) {
		const char *item_text = cbor_diag_ctx_get(valid ? ctx : NULL, type_major);
		if ((cbor_display_diagnostic == CBOR_DIAG_ALL)
			|| ((cbor_display_diagnostic == CBOR_DIAG_TOP) && (wmem_stack_count(ctx->stack) == 1))) {
			proto_item_set_generated(
				proto_tree_add_string(cbor_tree, hf_cbor_diag_text, tvb, init_offset, *offset - init_offset, item_text)
			);
		}

		wmem_strbuf_t *top = wmem_stack_pop(ctx->stack);
		if (top) {
			wmem_strbuf_append(top, item_text);

			wmem_strbuf_destroy(ctx->buf);
		}
		ctx->buf = top;
	}

	p_set_proto_depth(pinfo, proto_cbor, recursion_depth);
	return valid;
}

/** Dissect one top level item and restore the nesting depth if it throws.
 */
static bool
dissect_cbor_top_item(tvbuff_t *tvb, packet_info *pinfo, proto_tree *cbor_tree, int *offset, cbor_diag_ctx_t *ctx) {
	unsigned saved_depth = p_get_proto_depth(pinfo, proto_cbor);
	volatile bool ok = false;

	TRY {
		ok = dissect_cbor_main_type(tvb, pinfo, cbor_tree, offset, ctx);
	}
	FINALLY {
		p_set_proto_depth(pinfo, proto_cbor, saved_depth);
	}
	ENDTRY;

	return ok;
}

/** Internal dissector with context.
 */
static int
dissect_cbor_ctx(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data) {
	cbor_diag_ctx_t *ctx = data;
	cbor_diag_ctx_init(&ctx, pinfo->pool, false);

	int         offset = 0;
	proto_item *cbor_root;
	proto_tree *cbor_tree;

	cbor_root = proto_tree_add_item(tree, proto_cbor, tvb, offset, -1, ENC_NA);
	cbor_tree = proto_item_add_subtree(cbor_root, ett_cbor);

	dissect_cbor_top_item(tvb, pinfo, cbor_tree, &offset, ctx);

	proto_item_set_len(cbor_root, offset);
	return offset;
}

/** External dissector ignoring user data.
 */
static int
dissect_cbor(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_) {
	return dissect_cbor_ctx(tvb, pinfo, tree, NULL);
}

static int
dissect_cborseq_ctx(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data) {
	cbor_diag_ctx_t *ctx = data;
	cbor_diag_ctx_init(&ctx, pinfo->pool, true);

	int         offset = 0;
	proto_item *cbor_root;
	proto_tree *cbor_tree;

	cbor_root = proto_tree_add_item(tree, proto_cbor, tvb, offset, -1, ENC_NA);
	proto_item_append_text(cbor_root, " Sequence");
	cbor_tree = proto_item_add_subtree(cbor_root, ett_cbor);

	unsigned count = 0;
	while ((unsigned)offset < tvb_reported_length(tvb)) {
		if (ctx && (offset != 0)) {
			wmem_strbuf_append(ctx->buf, ", ");
		}

		if (!dissect_cbor_top_item(tvb, pinfo, cbor_tree, &offset, ctx)) {
			break;
		}
		++count;
	}

	proto_item_set_generated(
		proto_tree_add_uint64(cbor_tree, hf_cbor_seq_len, tvb, 0, offset, count)
	);

	if (ctx && (cbor_display_diagnostic != CBOR_DIAG_NONE)) {
		const char *item_text = cbor_diag_ctx_get(ctx, CBOR_TYPE_ARRAY);
		// show for top sequence
		proto_item_set_generated(
			proto_tree_add_string(cbor_tree, hf_cbor_diag_text, tvb, 0, offset, item_text)
		);
	}

	proto_item_set_len(cbor_root, offset);
	return offset;
}

/** External dissector ignoring user data.
 */
static int
dissect_cborseq(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_) {
	return dissect_cborseq_ctx(tvb, pinfo, tree, NULL);
}

/** Internal heuristic dissector which uses user data context.
 */
static bool
cbor_ctx_heuristic(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data) {
	cbor_diag_ctx_t *ctx = data;
	// do not create one if not already present

	int offset = 0;
	volatile int count = 0;

	while ((unsigned)offset < tvb_reported_length(tvb)) {
		volatile bool valid = false;
		TRY {
			valid = wscbor_skip_next_item(pinfo->pool, tvb, &offset);
		}
		CATCH_BOUNDS_AND_DISSECTOR_ERRORS {}
		ENDTRY;
		if (!valid) {
			// A failure in any one item is a failure of the heuristic
			count = 0;
			break;
		}
		++count;
	}

	// Anything went wrong with any part of the data
	if ((count == 0) || ((unsigned)offset != tvb_reported_length(tvb))) {
		return false;
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, "<<");
	}

	if (count == 1) {
		dissect_cbor_ctx(tvb, pinfo, tree, ctx);
	}
	else {
		dissect_cborseq_ctx(tvb, pinfo, tree, ctx);
	}

	if (ctx) {
		wmem_strbuf_append(ctx->buf, ">>");
	}

	return true;
}

bool
cbor_heuristic(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_) {
	return cbor_ctx_heuristic(tvb, pinfo, tree, NULL);
}

void
proto_register_cbor(void)
{
	static hf_register_info hf[] = {
		{ &hf_cbor_item_major_type,
		  { "Major Type", "cbor.item.major_type",
		    FT_UINT8, BASE_DEC, VALS(major_type_vals), 0xe0,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_integer_size,
		  { "Size", "cbor.item.size",
		    FT_UINT8, BASE_DEC, VALS(integer_size_vals), 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_length_size,
		  { "Size", "cbor.item.size",
		    FT_UINT8, BASE_DEC, VALS(length_size_vals), 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_length5,
		  { "Length", "cbor.item.length5",
		    FT_UINT8, BASE_DEC, NULL, 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_length,
		  { "Length", "cbor.item.length",
		    FT_UINT64, BASE_DEC, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_items5,
		  { "Items", "cbor.item.items5",
		    FT_UINT8, BASE_DEC, NULL, 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_items,
		  { "Items", "cbor.item.items",
		    FT_UINT64, BASE_DEC, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_pairs5,
		  { "Pairs", "cbor.item.pairs",
		    FT_UINT8, BASE_DEC, NULL, 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_pairs,
		  { "Pairs", "cbor.item.pairs",
		    FT_UINT64, BASE_DEC, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_float_simple_type,
		  { "Type", "cbor.item.float_simple_type",
		    FT_UINT8, BASE_DEC, VALS(float_simple_type_vals), 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_unsigned_integer,
		  { "Unsigned Integer", "cbor.item.unsigned_integer",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_negative_integer,
		  { "Negative Integer", "cbor.item.negative_integer",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_text_string,
		  { "Text String", "cbor.item.textstring",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_byte_string,
		  { "Byte String", "cbor.item.bytestring",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_array,
		  { "Array", "cbor.item.array",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_map,
		  { "Map", "cbor.item.map",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_tag,
		  { "Tag", "cbor.item.tag",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_item_float_simple,
		  { "Floating-point or Simple", "cbor.item.float_or_simple",
		    FT_NONE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_uint5,
		  { "Unsigned Integer", "cbor.type.uint",
		    FT_UINT8, BASE_DEC, NULL, 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_uint,
		  { "Unsigned Integer", "cbor.type.uint",
		    FT_UINT64, BASE_DEC, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_nint,
		  { "Negative Integer", "cbor.type.nint",
		    FT_INT64, BASE_DEC, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_byte_string,
		  { "Byte String", "cbor.type.bytestring",
		    FT_BYTES, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_byte_string_indef,
		  { "Byte String (indefinite length)", "cbor.type.bytestring.indef",
		    FT_NONE, BASE_NONE, NULL, 0x0,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_text_string,
		  { "Text String", "cbor.type.textstring",
		    FT_STRING, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_text_string_indef,
		  { "Text String (indefinite length)", "cbor.type.textstring.indef",
		    FT_NONE, BASE_NONE, NULL, 0x0,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_tag,
		  { "Tag", "cbor.type.tag",
		    FT_UINT64, BASE_DEC|BASE_VAL64_STRING, VALS64(tag64_vals), 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_simple_data5,
		  { "Simple data", "cbor.type.simple_data",
		    FT_UINT8, BASE_DEC, VALS(vals_simple_data), 0x1f,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_simple_data8,
		  { "Simple data", "cbor.type.simple_data",
		    FT_UINT8, BASE_DEC, VALS(vals_simple_data), 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_float16,
		  { "Float 16 Bit", "cbor.type.float16",
		    FT_FLOAT, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_float32,
		  { "Float 32 Bit", "cbor.type.float32",
		    FT_FLOAT, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_type_float64,
		  { "Float 64 Bit", "cbor.type.float64",
		    FT_DOUBLE, BASE_NONE, NULL, 0x00,
		    NULL, HFILL }
		},
		{ &hf_cbor_seq_len,
		  { "Sequence length", "cbor.seq_len",
		    FT_UINT64, BASE_DEC, NULL, 0x00,
		    "Number of items in the sequence", HFILL }
		},
		{ &hf_cbor_diag_text,
		  { "Diagnostic Notation", "cbor.diagnostic",
		    FT_STRINGZ, BASE_NONE, NULL, 0x00,
		    "CBOR extended diagnostic notation of preceding data", HFILL }
		},
	};

	static int *ett[] = {
		&ett_cbor,
		&ett_cbor_type,
		&ett_cbor_unsigned_integer,
		&ett_cbor_negative_integer,
		&ett_cbor_byte_string,
		&ett_cbor_byte_string_indef,
		&ett_cbor_text_string,
		&ett_cbor_text_string_indef,
		&ett_cbor_array,
		&ett_cbor_map,
		&ett_cbor_tag,
		&ett_cbor_float_simple
	};

	static ei_register_info ei[] = {
		{ &ei_cbor_invalid_minor_type,
		  { "cbor.invalid_minor_type", PI_MALFORMED, PI_WARN, "Invalid minor type", EXPFILL }},
		{ &ei_cbor_invalid_element,
		  { "cbor.invalid_element", PI_MALFORMED, PI_WARN, "Invalid element", EXPFILL }},
		{ &ei_cbor_too_long_length,
		  { "cbor.too_long_length", PI_MALFORMED, PI_WARN, "Too long length", EXPFILL }},
		{ &ei_cbor_max_recursion_depth_reached,
		  { "cbor.max_recursion_depth_reached", PI_PROTOCOL, PI_WARN, "Maximum allowed recursion depth reached. Dissection stopped.", EXPFILL }},
		{ &ei_cbor_embedded_bstr,
		  { "cbor.embedded_bstr", PI_COMMENTS_GROUP, PI_COMMENT, "Heuristic dissection of data in a byte string", EXPFILL }},
	};

	expert_module_t *expert_cbor;

	proto_cbor = proto_register_protocol("Concise Binary Object Representation", "CBOR", "cbor");
	proto_register_field_array(proto_cbor, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));
	expert_cbor = expert_register_protocol(proto_cbor);
	expert_register_field_array(expert_cbor, ei, array_length(ei));

	cbor_handle = register_dissector("cbor", dissect_cbor, proto_cbor);
	cborseq_handle = register_dissector_with_description("cborseq", "CBOR Sequence", dissect_cborseq, proto_cbor);

	module_t *module_cbor = prefs_register_protocol(proto_cbor, NULL);
	prefs_register_bool_preference(
			module_cbor,
			"dissect_embeded_bstr",  /* mispelt but best leave */
			"Attempt heuristic dissection of byte strings",
			"If enabled, a heuristic dissection of byte string contents is performed.",
			&cbor_dissect_embeded_bstr
	);
	prefs_register_enum_preference(
			module_cbor,
			"display_diagnostic",
			"Display CBOR diagnostic notation",
			"If enabled, a field is added to the topmost CBOR tree to display the data "
			"in CBOR extended diagnostic notation (EDN) text.",
			&cbor_display_diagnostic,
			cbor_display_diagnostic_choices,
			false // radio buttons
	);
	prefs_register_bool_preference(
			module_cbor,
			"diagnostic_bstr_text",
			"Diagnostic byte strings as text",
			"If enabled, a diagnostic display of byte string values which contain only "
			"UTF-8 text will be displayed as text without a quote prefix.",
			&cbor_diagnostic_bstr_text
	);

	cbor_bstr_heur = register_heur_dissector_list_with_description("cbor.bstr", "CBOR byte string content", proto_cbor);
}

void
proto_reg_handoff_cbor(void)
{
	dissector_add_string("media_type", "application/cbor", cbor_handle); /* RFC 8949 */
	dissector_add_string("media_type", "application/cwt", cbor_handle); /* RFC 8392 */
	dissector_add_string("media_type", "application/cbor-seq", cborseq_handle); /* RFC 8742 */

	dissector_add_string("media_type.suffix", "cbor", cbor_handle); /* RFC 8949 */
	dissector_add_string("media_type.suffix", "cbor-seq", cborseq_handle); /* RFC 8742 */

	heur_dissector_add("http", cbor_heuristic, "CBOR over HTTP", "cbor_http", proto_cbor, HEURISTIC_DISABLE);
	// register for CBOR-in-CBOR heuristic
	heur_dissector_add("cbor.bstr", cbor_ctx_heuristic, "CBOR in CBOR byte string", "cbor_cbor", proto_cbor, HEURISTIC_ENABLE);
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 8
 * tab-width: 8
 * indent-tabs-mode: t
 * End:
 *
 * vi: set shiftwidth=8 tabstop=8 noexpandtab:
 * :indentSize=8:tabSize=8:noTabs=false:
 */
