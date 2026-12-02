/*
 * Decompression code for LZNT1. This encoding is used by
 * Microsoft in various file formats and protocols including SMB3.
 *
 * See MS-XCA.
 *
 * Copyright (C) 2019  Aurélien Aptel
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <glib.h>
#include <epan/exceptions.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>

#define MAX_INPUT_SIZE (16*1024*1024) /* 16MB */
#define MAX_OUTPUT_SIZE (16*1024*1024) /* 16MB, as for LZ77 */

static bool
uncompress_chunk(tvbuff_t *tvb, int offset, unsigned in_size, wmem_array_t *obuf,
		unsigned max_out)
{
	unsigned in_off = 0, out_off = 0, out_start = 0;
	uint8_t flags;
	unsigned i, j, pos;
	uint8_t val;

	out_start = wmem_array_get_count(obuf);

	while (in_off < in_size) {
		flags = tvb_get_uint8(tvb, offset+in_off);
		in_off++;
		for (i = 0; i < 8; i++) {
			if (0 == ((flags>>i)&1)) {
				val = tvb_get_uint8(tvb, offset+in_off);
				in_off++;
				if (wmem_array_get_count(obuf) >= max_out)
					return false;
				wmem_array_append_one(obuf, val);
				out_off++;
			} else {
				unsigned f, l_mask = 0x0FFF, o_shift = 12;
				unsigned match_len, match_off;

				f = tvb_get_letohs(tvb, offset+in_off);
				in_off += 2;
                                /* Let M be the largest value in [4...12] such
                                 * that 2^{M-1} < U, or 4 if there is no such.
                                 * Equivalently, we can repeatedly divide U by
                                 * 2, but we need to subtract 1 first and test
                                 * vs a weak inequality in order to account for
                                 * truncation. (But don't overflow at U == 0.)
                                 */
                                if (out_off > 0) {
                                    pos = out_off-1;
                                    while (pos >= 0x10) {
                                            l_mask >>= 1;
                                            o_shift -= 1;
                                            pos >>= 1;
                                    }
                                }

				match_len = (f & l_mask) + 3;
				match_off = (f >> o_shift) + 1;
				/* Limit the whole output, not just one match. */
				if (match_len > max_out - wmem_array_get_count(obuf))
					return false;
				/* out_off only increases, only test once. */
				if (match_off > out_start + out_off)
					return false;
				/* Must call grow first, to realloc the array
				 * if needed. */
                                if (!wmem_array_grow(obuf, match_len))
                                    return false;
				uint8_t *src;
				for (j = 0; j < match_len / match_off; j++) {
					src = wmem_array_index(obuf, out_start + out_off - match_off);
					wmem_array_append(obuf, src, match_off);
					out_off += match_off;
				}
				for (j *= match_off; j < match_len; j++) {
					src = wmem_array_index(obuf, out_start + out_off - match_off);
					wmem_array_append(obuf, src, 1);
					out_off++;
				}
			}
			if (in_off == in_size) {
				goto out;
			}
		}
	}
out:
	return true;
}

static bool
do_uncompress(tvbuff_t *tvb, int offset, int in_size, wmem_array_t *obuf,
		unsigned max_out)
{
	int in_off = 0;
	uint32_t header, length, i;
	bool ok;

	if (!tvb)
		return false;

	if (!in_size || in_size > MAX_INPUT_SIZE)
		return false;

	while (in_off < in_size) {
		header = tvb_get_letohs(tvb, offset+in_off);
		in_off += 2;
		length = (header & 0x0FFF) + 1;
		if (!(header & 0x8000)) {
			for (i = 0; i < length; i++) {
				uint8_t v = tvb_get_uint8(tvb, offset+in_off);
				if (wmem_array_get_count(obuf) >= max_out)
					return false;
				wmem_array_append_one(obuf, v);
				in_off++;
			}
		} else {
			ok = uncompress_chunk(tvb, offset + in_off, length, obuf, max_out);
			if (!ok)
				return false;
			in_off += length;
		}
	}
	return true;
}

tvbuff_t *
tvb_uncompress_lznt1_max(tvbuff_t *tvb, const unsigned offset, unsigned in_size,
			unsigned max_out)
{
	volatile bool ok = false;
	wmem_allocator_t *pool;
	wmem_array_t *obuf;
	tvbuff_t *out;

	if (max_out > MAX_OUTPUT_SIZE)
		max_out = MAX_OUTPUT_SIZE;

	pool = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);
	obuf = wmem_array_sized_new(pool, 1, MIN(in_size*2, max_out + 1));

	TRY {
                ok = do_uncompress(tvb, offset, in_size, obuf, max_out);
	} CATCH_ALL {
		ok = false;
	}
	ENDTRY;

	if (ok) {
		/*
		 * Cannot pass a tvb free callback that frees the wmem
		 * pool, so we make an extra copy that uses bare
		 * pointers. This could be optimized if tvb API had a
		 * free pool callback of some sort.
		 */
		unsigned size = wmem_array_get_count(obuf);
		uint8_t *p = (uint8_t *)g_malloc(size);
		memcpy(p, wmem_array_get_raw(obuf), size);
		out = tvb_new_real_data(p, size, size);
		tvb_set_free_cb(out, g_free);
	} else {
		out = NULL;
	}

	wmem_destroy_allocator(pool);

	return out;
}

tvbuff_t *
tvb_uncompress_lznt1(tvbuff_t *tvb, const unsigned offset, unsigned in_size)
{
	return tvb_uncompress_lznt1_max(tvb, offset, in_size, MAX_OUTPUT_SIZE);
}

tvbuff_t *
tvb_child_uncompress_lznt1(tvbuff_t *parent, tvbuff_t *tvb, const unsigned offset, unsigned in_size)
{
	tvbuff_t *new_tvb = tvb_uncompress_lznt1(tvb, offset, in_size);
	if (new_tvb)
		tvb_set_child_real_data_tvbuff(parent, new_tvb);
	return new_tvb;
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
