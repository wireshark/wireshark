/* json.c
 *
 * Copyright 2015, Dario Lombardo <lomato@gmail.com>
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#include "json.h"

#include <string.h>

#include "wtap_module.h"
#include "file_wrappers.h"

#include <wsutil/wsjson.h>

/*
 * This reads an arbitrary, possibly large JSON object.
 * For JSON log data, see json_log.c.
 */

/* Maximum size of json file. */
#define MAX_FILE_SIZE  (50*1024*1024)

/* Size of the first chunk read, and of the smallest chunk after that */
#define JSON_READ_CHUNK_SIZE  (64*1024)

/* Number of tokens we start with; we check the first before getting more */
#define JSON_INITIAL_TOKENS   16

/*
 * Most tokens we parse. Tokens take much more memory than the text they're
 * parsed from (e.g., 20 bytes for each '[' in a run of them), so limit how
 * many we allocate, and treat reaching the limit like reaching the most we
 * read: accept what we've parsed if it's valid so far. Typical JSON has a
 * token every dozen or so bytes, so the limit rarely matters before
 * MAX_FILE_SIZE, while a pathological file uses at most 80 MiB of tokens.
 */
#define JSON_MAX_TOKENS       (4*1024*1024)

static int json_file_type_subtype = -1;

void register_json(void);

/*
 * Check the start of the file: as much of it as we read must be valid
 * JSON (as far as it goes), starting with an object or array.
 *
 * Parse it incrementally as we read it, with one parser and real tokens,
 * rather than just counting them, so that the parser checks more of the
 * syntax: that brackets match and, as it's built with JSMN_STRICT, that
 * primitives start like numbers or literals and aren't object keys, and
 * that the only characters outside strings are structural characters,
 * whitespace, and those in primitives. (It still doesn't check for commas
 * and colons in the right places.) The parser can
 * be continued after it runs out of tokens (JSMN_ERROR_NOMEM) once we give
 * it more, and after it runs out of data (JSMN_ERROR_PART, or a count if
 * the objects and arrays produced so far happen to be closed) once we read
 * more. That way we stop reading as soon as what we've read isn't JSON.
 *
 * jsmn accepts a sequence of values, not just the single one that RFC 8259
 * allows; that's fine, as files of concatenated values (e.g., JSON Lines)
 * are common, and packet-json dissects them.
 */
wtap_open_return_val json_open(wtap *wth, int *err, char **err_info)
{
    /*
     * Check (at most) the first MAX_FILE_SIZE bytes of the contents.
     * Don't size the buffer from the file's size alone: for a compressed
     * file, that's the compressed size, not the size of the contents.
     * Read the first chunk; if the file isn't compressed, we can then read
     * the rest of what we need in one go, otherwise read it in growing
     * chunks.
     *
     * On a pipe, we can only seek back within what the I/O routines
     * have buffered, so check no more than that; otherwise, neither we
     * nor the open routines tried after us (which start by seeking back
     * to the beginning) could seek back to the start.
     */
    size_t max_size = MAX_FILE_SIZE;
    if (wth->ispipe) {
        max_size = MIN(max_size, file_bufsize(wth->fh));
    }
    size_t buf_size = MIN(JSON_READ_CHUNK_SIZE, max_size);
    size_t buf_len = 0;
    char *filebuf = (char *)g_malloc(buf_size);
    unsigned max_tokens = JSON_INITIAL_TOKENS;
    jsmntok_t *tokens = g_new(jsmntok_t, max_tokens);
    jsmn_parser parser;
    bool size_checked = false;
    bool truncated = false;     /* we stopped before the end of the file */
    int r;
    wtap_open_return_val ret = WTAP_OPEN_NOT_MINE;

    jsmn_init(&parser);
    for (;;) {
        int nread = file_read(filebuf + buf_len, (unsigned int)(buf_size - buf_len), wth->fh);
        if (nread < 0) {
            /* Read error. */
            *err = file_error(wth->fh, err_info);
            ret = WTAP_OPEN_ERROR;
            goto done;
        }
        /*
         * JSON text can't contain a NUL byte (not even in a string,
         * where control characters must be escaped), and the parser
         * stops at one as if it were the end of the data, so that we'd
         * keep reading more in vain.
         */
        if (memchr(filebuf + buf_len, '\0', (size_t)nread) != NULL) {
            goto done;
        }
        buf_len += (size_t)nread;
        bool at_eof = (buf_len < buf_size);

        /* Parse what we've read, giving the parser more tokens as needed. */
        for (;;) {
            r = jsmn_parse(&parser, filebuf, buf_len, tokens, max_tokens);
            if (r != JSMN_ERROR_NOMEM) {
                break;
            }
            /* We have at least one token; check the first before
             * parsing any further. */
            if (tokens[0].type != JSMN_OBJECT && tokens[0].type != JSMN_ARRAY) {
                goto done;
            }
            if (max_tokens >= JSON_MAX_TOKENS) {
                /* We've parsed as much as we check. */
                truncated = true;
                break;
            }
            /* Each token starts at a different byte, so there can't be
             * more tokens than bytes. */
            unsigned new_max = (unsigned)MIN((size_t)max_tokens * 2, buf_len + 1);
            new_max = MIN(new_max, JSON_MAX_TOKENS);
            if (new_max <= max_tokens) {
                /* Shouldn't happen. */
                goto done;
            }
            max_tokens = new_max;
            tokens = g_renew(jsmntok_t, tokens, max_tokens);
        }
        if (r == JSMN_ERROR_INVAL) {
            /* Not valid JSON. */
            goto done;
        }
        /*
         * Reject a file whose first chunk has no tokens (e.g., it's
         * empty, or nothing but whitespace, or it starts with a string or
         * primitive that doesn't end in it), and one whose first value
         * isn't an object or array. RFC 8259 allows any value, but a file
         * of just a string, number or literal isn't worth dissecting.
         * (As an object or array produces a token as soon as it starts,
         * we only get no tokens in the first chunk.)
         */
        if (parser.toknext == 0 ||
            (tokens[0].type != JSMN_OBJECT && tokens[0].type != JSMN_ARRAY)) {
            goto done;
        }
        if (truncated || at_eof) {
            break;
        }

        /* Make room to read more. */
        if (buf_size >= max_size) {
            /* We've read as much as we check. */
            truncated = true;
            break;
        }
        size_t new_size = 0;
        if (!size_checked) {
            /* If the file isn't compressed or a pipe, its size is that
             * of its contents, so read the rest of what we check with
             * one read. */
            size_checked = true;
            if (!wth->ispipe && !file_iscompressed(wth->fh)) {
                int64_t file_size = wtap_file_size(wth, err);
                if (file_size == -1) {
                    ret = WTAP_OPEN_ERROR;
                    goto done;
                }
                /* One more byte, so that a full read means it isn't the end. */
                new_size = (size_t)MIN(file_size + 1, (int64_t)max_size);
            }
        }
        if (new_size <= buf_size) {
            new_size = MIN(buf_size * 2, max_size);
        }
        buf_size = new_size;
        filebuf = (char *)g_realloc(filebuf, buf_size);
    }

    /*
     * If we checked the whole file, it must not end with objects or
     * arrays still open, or in the middle of a string or primitive.
     * If we checked only a prefix of the file (from a pipe, of a file
     * larger than MAX_FILE_SIZE, or with more than JSON_MAX_TOKENS
     * tokens), what we've parsed was valid so far, so accept it if it
     * ends in the middle of something. packet-json
     * shows excess unparsed data at the end with the data-text-lines
     * dissector.
     */
    if (r < 0 && !truncated) {
        goto done;
    }

    if (file_seek(wth->fh, 0, SEEK_SET, err) == -1) {
        ret = WTAP_OPEN_ERROR;
        goto done;
    }

    wth->file_type_subtype = json_file_type_subtype;
    wth->file_encap = WTAP_ENCAP_JSON;
    wth->file_tsprec = WTAP_TSPREC_SEC;
    wth->subtype_read = wtap_full_file_read;
    wth->subtype_seek_read = wtap_full_file_seek_read;
    wth->snapshot_length = 0;

    ret = WTAP_OPEN_MINE;
done:
    g_free(tokens);
    g_free(filebuf);
    return ret;
}

static const struct supported_block_type json_blocks_supported[] = {
    /*
     * This is a file format that we dissect, so we provide only one
     * "packet" with the file's contents, and don't support any
     * options.
     */
    { WTAP_BLOCK_PACKET, ONE_BLOCK_SUPPORTED, NO_OPTIONS_SUPPORTED }
};

static const struct file_type_subtype_info json_info = {
    "JavaScript Object Notation", "json", "json", NULL,
    false, BLOCKS_SUPPORTED(json_blocks_supported),
    NULL, NULL, NULL
};

void register_json(void)
{
    json_file_type_subtype = wtap_register_file_type_subtype(&json_info);

    /*
     * Register name for backwards compatibility with the
     * wtap_filetypes table in Lua.
     */
    wtap_register_backwards_compatibility_lua_name("JSON",
                                                   json_file_type_subtype);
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
