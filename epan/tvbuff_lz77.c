/*
 * Decompression code for Plain LZ77. This encoding is used by
 * Microsoft in various file formats and protocols including SMB3.
 *
 * See MS-XCA.
 *
 * Copyright (C) 2019  Aurélien Aptel
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <glib.h>
#include <epan/exceptions.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>

#define MAX_INPUT_SIZE (16*1024*1024) /* 16MB */
#define MAX_OUTPUT_SIZE (16*1024*1024) /* 16MB */

static bool do_uncompress(tvbuff_t *tvb, int offset, int in_size,
			      wmem_array_t *obuf, unsigned max_out)
{
	unsigned buf_flags = 0, buf_flag_count = 0;
	int in_off = 0;
	int last_length_half_byte = 0;
	unsigned match_bytes, match_len, match_off;
	unsigned i;

	while (1) {
		if (buf_flag_count == 0) {
			buf_flags = tvb_get_letohl(tvb, offset+in_off);
			in_off += 4;
			buf_flag_count = 32;
		}
		buf_flag_count--;
		if ((buf_flags & (1u << buf_flag_count)) == 0) {
			/* A literal must be inside the compressed data. */
			if (in_off >= in_size)
				return false;
			if (wmem_array_get_count(obuf) >= max_out)
				return false;
			uint8_t v = tvb_get_uint8(tvb, offset+in_off);
			wmem_array_append_one(obuf, v);
			in_off++;
		} else {
			if (in_off == in_size)
				return true;
			match_bytes = tvb_get_letohs(tvb, offset+in_off);
			in_off += 2;
			match_len = match_bytes % 8;
			match_off = (match_bytes/8) + 1;
			if (match_len == 7) {
				if (last_length_half_byte == 0) {
					match_len = tvb_get_uint8(tvb, offset+in_off);
					match_len = match_len % 16;
					last_length_half_byte = in_off;
					in_off++;
				} else {
					match_len = tvb_get_uint8(tvb, offset+last_length_half_byte);
					match_len = match_len / 16;
					last_length_half_byte = 0;
				}
				if (match_len == 15) {
					match_len = tvb_get_uint8(tvb, offset+in_off);
					in_off++;
					if (match_len == 255) {
						match_len = tvb_get_letohs(tvb, offset+in_off);
						in_off += 2;
						if (match_len == 0) {
							match_len = tvb_get_letohl(tvb, offset+in_off);
							in_off += 4;
						}
						if (match_len < 15+7)
							return false;
						match_len -= (15 + 7);
					}
					match_len += 15;
				}
				match_len += 7;
			}
			/* Each match can be up to 4 GB long, so limit the
			 * whole output, not just one match: a few octets of
			 * matches could otherwise expand to gigabytes.
			 * XXX - We could instead return what we could
			 * decompress in a tvb with reported length greater
			 * than captured length. */
			if (match_len > max_out)
				return false;
			match_len += 3;
			if (match_len > max_out - wmem_array_get_count(obuf))
				return false;
                        /* We can copy up to match_off bytes at a time.
                         * (The overlap handling is *not* like memmove,
                         * see [MS-XCA] 2.4.4.) */
                        /* wmem_array_get_count only increases, so we only need
                         * test this once. */
			if (match_off > wmem_array_get_count(obuf))
				return false;
			uint8_t *src;
			ws_assert(match_off != 0); // Guaranteed by line 45
			/* Must call grow first, to realloc the array first
			 * if needed and avoid invalidating pointers returned
			 * from wmem_array_index when appending. */
                        if (!wmem_array_grow(obuf, match_len))
                                return false;
			for (i = 0; i < match_len / match_off; i++) {
				src = wmem_array_index(obuf, wmem_array_get_count(obuf) - match_off);
				wmem_array_append(obuf, src, match_off);
			}
			for (i *= match_off; i < match_len; i++) {
				src = wmem_array_index(obuf, wmem_array_get_count(obuf) - match_off);
				wmem_array_append(obuf, src, 1);
			}
		}
	}

	return true;
}

tvbuff_t *
tvb_uncompress_lz77_max(tvbuff_t *tvb, const unsigned offset, unsigned in_size,
			unsigned max_out)
{
	volatile bool ok = false;
	wmem_allocator_t *pool;
	wmem_array_t *obuf;
	tvbuff_t *out;
	volatile unsigned out_size;

	if (!tvb)
		return NULL;

	if (!in_size || in_size > MAX_INPUT_SIZE)
		return NULL;

	out_size = MIN(max_out, MAX_OUTPUT_SIZE);

	pool = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);
	obuf = wmem_array_sized_new(pool, 1, MIN(in_size*2, out_size + 1));

	TRY {
		ok = do_uncompress(tvb, offset, in_size, obuf, out_size);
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
		 *
		 * XXX - Maybe a tvb_set_free_cb_with_data or similar
		 * that takes functions that take a void* userdata
		 * parameter?
		 */
		unsigned size = wmem_array_get_count(obuf);
		uint8_t *p = (uint8_t *)g_malloc(size);
		if (size) {
                    /* g_malloc returns NULL for size 0 */
		    memcpy(p, wmem_array_get_raw(obuf), size);
		}
		out = tvb_new_real_data(p, size, size);
		tvb_set_free_cb(out, g_free);
	} else {
		out = NULL;
	}

	wmem_destroy_allocator(pool);

	return out;
}

tvbuff_t *
tvb_uncompress_lz77(tvbuff_t *tvb, const unsigned offset, unsigned in_size)
{
	return tvb_uncompress_lz77_max(tvb, offset, in_size, MAX_OUTPUT_SIZE);
}

tvbuff_t *
tvb_child_uncompress_lz77_max(tvbuff_t *parent, tvbuff_t *tvb, const unsigned offset, unsigned in_size, unsigned max_out)
{
	tvbuff_t *new_tvb = tvb_uncompress_lz77_max(tvb, offset, in_size, max_out);
	if (new_tvb)
		tvb_set_child_real_data_tvbuff(parent, new_tvb);
	return new_tvb;
}

tvbuff_t *
tvb_child_uncompress_lz77(tvbuff_t *parent, tvbuff_t *tvb, const unsigned offset, unsigned in_size)
{
	tvbuff_t *new_tvb = tvb_uncompress_lz77(tvb, offset, in_size);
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
