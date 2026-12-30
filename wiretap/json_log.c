/* @file
 *
 * Wiretap Library
 * Copyright (c) 1998 by Gilbert Ramirez <gram@alumni.rice.edu>
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * This reads sequences of JSON records which contain timestamps. For general
 * JSON support, see json.c.
 *
 * The following formats are supported:
 *
 * JSON Lines (https://jsonlines.org/), which are JSON objects separated by newlines:
 *   Kubernetes audit logs: https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/
 *   GCP audit logs: https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry
 *
 * AWS CloudTrail, which is a JSON object containing an array of log entries:
 * https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
 *
 * Claude Code session transcripts (~/.claude/projects/<project>/<session>.jsonl)
 * are also JSON Lines. The format is not officially documented. Many of
 * their records (e.g. "last-prompt", "mode") have no timestamp, so a record
 * without one is given the timestamp of the previous record. The first
 * record must have a timestamp, or the file is not recognized, unless it is a
 * Claude record (it has a "sessionId"); then the first timestamp that follows
 * is used for the records before it.
 *
 * Only top-level timestamp keys are used, since nested objects can contain
 * unrelated ones (e.g. tool output).
 *
 * Records larger than MAX_JSON_LOG_ENTRY_SIZE are skipped.
 */

#include "json_log.h"

#include <string.h>

#include "wtap_module.h"
#include "file_wrappers.h"

#include <wsutil/array.h>
#include <wsutil/wsjson.h>

enum log_format_e {
    LOG_FORMAT_JSON_LINES,
    LOG_FORMAT_CLOUDTRAIL,
};

typedef struct {
    enum log_format_e format;
    nstime_t prev_ts;       // Timestamp of the previous record, for records without one (currently Claude-only).
    GHashTable *ts_cache;   // Start offset -> nstime_t, for records that used prev_ts. For seek_read.
} json_log_t;

static int json_log_file_type_subtype = -1;

void register_json_log(void);

static bool json_log_read(wtap *wth, wtap_rec *rec, int *err, char **err_info, int64_t *data_offset);
static bool json_log_seek_read(wtap* wth, int64_t seek_off, wtap_rec* rec, int* err, char** err_info);
static void json_log_close(wtap *wth);

// Maximum size of a log entry
// The largest packet that can be saved in other capture file formats.
#define MAX_JSON_LOG_ENTRY_SIZE WTAP_MAX_PACKET_SIZE_STANDARD
#define JSON_LOG_READ_CHUNK_SIZE 4096
#define START_TOKENS 25

static jsmntok_t *tokens = NULL;
static unsigned num_tokens = 0;

// XXX We should return the precision as well.
static nstime_t get_entry_timestamp(const char *log_data, size_t entry_size) {
    if (!log_data) {
        return (nstime_t) NSTIME_INIT_ZERO;
    }

    const char *timestamp_keys[] = {
        "stageTimestamp",           // Kubernetes audit, µs
        "requestReceivedTimestamp", // Kubernetes audit, µs
        "eventTime",                // CloudTrail, s
        "receiveTimestamp",         // GCP audit, ns
        "timestamp",                // GCP audit, ns
    };

    int parsed_cnt = json_parse_len(log_data, entry_size, tokens, num_tokens);
    if (parsed_cnt == JSMN_ERROR_NOMEM) {
        int needed = json_parse_len(log_data, entry_size, NULL, 0);
        while ((int)num_tokens < needed) num_tokens *= 2;
        tokens = g_realloc(tokens, sizeof(jsmntok_t) * num_tokens);
        parsed_cnt = json_parse_len(log_data, entry_size, tokens, num_tokens);
    }

    if (parsed_cnt < 3) {
        return (nstime_t) NSTIME_INIT_ZERO;
    }

    // Walk only the keys of the top-level object, skipping each value's
    // subtree without recursion since entries are untrusted.
    if (tokens[0].type != JSMN_OBJECT) {
        return (nstime_t) NSTIME_INIT_ZERO;
    }
    int idx = 1;
    for (int pairs = tokens[0].size; pairs > 0 && idx + 1 < parsed_cnt; pairs--) {
        if (tokens[idx].type == JSMN_STRING && tokens[idx+1].type == JSMN_STRING) {
            for (size_t key = 0; key < array_length(timestamp_keys); key++) {
                int key_len = (int) strlen(timestamp_keys[key]);
                if (key_len == tokens[idx].end - tokens[idx].start && strncmp(log_data + tokens[idx].start, timestamp_keys[key], key_len) == 0) {
                    nstime_t ts;
                    char* ts_str = g_strndup(log_data + tokens[idx + 1].start, tokens[idx + 1].end-tokens[idx + 1].start);
                    const char* success = iso8601_to_nstime(&ts, ts_str, ISO8601_DATETIME_AUTO);
                    g_free(ts_str);
                    return ((success != NULL) ? ts : (nstime_t) NSTIME_INIT_ZERO);
                }
            }
        }
        // Skip the key and its value, including any children.
        int pending = 1;
        idx++;
        while (pending > 0 && idx < parsed_cnt) {
            pending += tokens[idx].size - 1;
            idx++;
        }
    }

    return (nstime_t) NSTIME_INIT_ZERO;
}

ptrdiff_t skip_ws(const char *log_data, const char *log_end) {
    const char *cur = log_data;
    for (; cur < log_end; cur++) {
        if (!g_ascii_isspace(*cur)) {
            break;
        }
    }
    return cur - log_data;
}

// {"Records":[
ptrdiff_t skip_cloudtrail_header(const char *log_data, const char *log_end) {
    const char *cur = log_data;
    cur += skip_ws(cur, log_end);
    if (*cur != '{') {
        return 0;
    }
    cur++;

    const char *record_key = "\"Records\"";
    if (log_end <= cur + strlen(record_key) || memcmp(cur, record_key, strlen(record_key))) {
        return 0;
    }
    cur += strlen(record_key);

    cur += skip_ws(cur, log_end);
    if (cur >= log_end || *cur != ':') {
        return 0;
    }
    cur++;

    cur += skip_ws(cur, log_end);
    if (cur >= log_end || *cur != '[') {
        return 0;
    }
    cur++;

    if (cur <= log_end) {
        return cur - log_data;
    }

    return 0;
}

// XXX Should this be in wsjson?
typedef struct {
    int depth;
    bool in_string;
    bool in_escape;
} json_object_scan_t;

// Scan for the end of a JSON object, continuing from the state left by a
// previous call. Returns the number of bytes up to and including the closing
// brace, or 0 if it's not in [log_data, log_end).
static size_t json_object_scan(json_object_scan_t *scan, const char *log_data, const char *log_end) {
    for (const char *cur = log_data; cur < log_end; cur++) {
        if (scan->in_string) {
            if (scan->in_escape) {
                scan->in_escape = false;
            } else if (*cur == '\\') {
                scan->in_escape = true;
            } else if (*cur == '"') {
                scan->in_string = false;
            }
        } else {
            if (*cur == '"') {
                scan->in_string = true;
            } else if (*cur == '{') {
                scan->depth++;
            } else if (*cur == '}') {
                scan->depth--;
                if (scan->depth == 0) {
                    return cur - log_data + 1;
                }
            }
        }
    }

    return 0;
}

size_t json_object_size(const char *log_data, const char *log_end) {
    json_object_scan_t scan = {0};

    return json_object_scan(&scan, log_data, log_end);
}

wtap_open_return_val json_log_open(wtap *wth, int *err, char **err_info _U_)
{
    char *log_buf = g_new(char, MAX_JSON_LOG_ENTRY_SIZE+1);
    char *log_data = log_buf;

    if (!tokens) {
        num_tokens = START_TOKENS;
        tokens = g_malloc(sizeof(jsmntok_t) * num_tokens);
    }

    /*
     * On a pipe, read no farther than the I/O routines guarantee we can
     * seek back over; otherwise neither we nor the open routines tried
     * after us could seek back to the beginning. If the first entry
     * doesn't end within that, it has no timestamp below.
     */
    unsigned max_read = MAX_JSON_LOG_ENTRY_SIZE;
    if (wth->ispipe) {
        max_read = MIN(max_read, file_bufsize(wth->fh));
    }
    int bytes_read = file_read(log_data, max_read, wth->fh);
    if (bytes_read < 1) {
        g_free(log_buf);
        return WTAP_OPEN_NOT_MINE;
    }
    //Treat file data as a string and null-terminate it
    log_buf[bytes_read] = '\0';
    const char *log_end = log_data + bytes_read;

    ptrdiff_t cloudtrail_header_len = skip_cloudtrail_header(log_data, log_end);

    log_data += cloudtrail_header_len;

    size_t entry_size = json_object_size(log_data, log_end);

    nstime_t ts = get_entry_timestamp(log_data, entry_size);
    int64_t entry_offset = log_data - log_buf;

    /*
     * Claude Code transcripts often start with records that have no
     * timestamp (api-request-route, relocated, ...). If this looks like
     * one, use the first timestamp that follows within what we read; the
     * records before it get that timestamp too.
     */
    if (nstime_is_zero(&ts) && entry_size > 0 &&
        g_strstr_len(log_data, (ssize_t)entry_size, "\"sessionId\"") != NULL) {
        const char *next = log_data + entry_size;
        while (nstime_is_zero(&ts) && next < log_end) {
            next += skip_ws(next, log_end);
            size_t next_size = json_object_size(next, log_end);
            if (next_size == 0) {
                break;
            }
            ts = get_entry_timestamp(next, next_size);
            next += next_size;
        }
    }
    g_free(log_buf);

    if (nstime_is_zero(&ts)) {
        return WTAP_OPEN_NOT_MINE;
    }

    if (file_seek(wth->fh, entry_offset, SEEK_SET, err) == -1) {
        return WTAP_OPEN_ERROR;
    }

    json_log_t *json_log = g_new0(json_log_t, 1);
    json_log->prev_ts = ts;
    json_log->ts_cache = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, g_free);
    if (cloudtrail_header_len > 0) {
        json_log->format = LOG_FORMAT_CLOUDTRAIL;
    } else {
        json_log->format = LOG_FORMAT_JSON_LINES;
    }

    wth->priv = json_log;
    wth->file_type_subtype = json_log_file_type_subtype;
    wth->file_encap = WTAP_ENCAP_JSON;
    wth->file_tsprec = WTAP_TSPREC_NSEC;
    wth->subtype_read = json_log_read;
    wth->subtype_seek_read = json_log_seek_read;
    wth->subtype_close = json_log_close;
    wth->snapshot_length = 0;

    return WTAP_OPEN_MINE;
}

// Skip the rest of an oversized object, continuing from the scan state
// left by the caller.
static bool json_log_skip_object(FILE_T fh, json_object_scan_t *scan, int *err, char **err_info) {
    char chunk[JSON_LOG_READ_CHUNK_SIZE];

    for (;;) {
        // On a pipe we can only seek back within the buffer, so mark
        // before each chunk.
        int64_t chunk_pos = file_tell(fh);
        file_set_seek_mark(fh);
        int bytes_read = file_read(chunk, sizeof(chunk), fh);
        if (bytes_read < 0) {
            *err = file_error(fh, err_info);
            return false;
        }
        if (bytes_read == 0) {
            // Truncated file.
            if (!file_eof(fh)) {
                *err = WTAP_ERR_SHORT_READ;
            }
            return false;
        }
        size_t scanned = json_object_scan(scan, chunk, chunk + bytes_read);
        if (scanned != 0) {
            if (scanned < (size_t) bytes_read && file_seek(fh, chunk_pos + scanned, SEEK_SET, err) == -1) {
                return false;
            }
            return true;
        }
    }
}

static bool json_log_read_packet(wtap *wth, FILE_T fh, wtap_rec *rec, int *err, char **err_info) {
  for (;;) {
    // Skip over delimiters. JSON Lines uses whitespace & CloudTrail uses commas.

    int ch = file_peekc(fh);
    while (g_ascii_isspace(ch) && !file_eof(fh)) {
        file_getc(fh);
        ch = file_peekc(fh);
    }

    json_log_t *json_log = (json_log_t *) wth->priv;
    if (json_log->format == LOG_FORMAT_CLOUDTRAIL && ch == ',') {
        file_getc(fh);
        ch = file_peekc(fh);
        while (g_ascii_isspace(ch) && !file_eof(fh)) {
            file_getc(fh);
            ch = file_peekc(fh);
        }
    }

    ws_buffer_assure_space(&rec->data, MAX_JSON_LOG_ENTRY_SIZE);
    char *log_data = (char *) ws_buffer_start_ptr(&rec->data);

    int64_t start_pos = file_tell(fh);
    // Read in small chunks until we find the end of the object. Entries
    // are usually much smaller than MAX_JSON_LOG_ENTRY_SIZE, and reading
    // (and then seeking back over) the maximum for each one is very slow.
    //
    // We seek back to the end of the object afterwards; on a pipe, that
    // works as long as we haven't read more than file_bufsize() bytes
    // past the mark.
    file_set_seek_mark(fh);
    unsigned max_read = MAX_JSON_LOG_ENTRY_SIZE;
    if (wth->ispipe) {
        max_read = MIN(max_read, file_bufsize(fh));
    }
    json_object_scan_t scan = {0};
    unsigned bytes_avail = 0;
    size_t entry_size = 0;
    while (entry_size == 0 && bytes_avail < max_read) {
        unsigned to_read = MIN(JSON_LOG_READ_CHUNK_SIZE, max_read - bytes_avail);
        int bytes_read = file_read(log_data + bytes_avail, to_read, fh);
        if (bytes_read < 0) {
            *err = file_error(fh, err_info);
            return false;
        }
        if (bytes_read == 0) {
            break;
        }
        size_t scanned = json_object_scan(&scan, log_data + bytes_avail, log_data + bytes_avail + bytes_read);
        if (scanned != 0) {
            entry_size = bytes_avail + scanned;
        }
        bytes_avail += bytes_read;
    }
    if (bytes_avail == 0) {
        if (!file_eof(fh)) {
            *err = WTAP_ERR_SHORT_READ;
        }
        return false;
    }

    if (entry_size == 0 && bytes_avail < max_read) {
        // The file ends in something that isn't a complete object, such as
        // a record that was cut off. Without this we would seek back to
        // the start of it and read it again, forever.
        *err = WTAP_ERR_SHORT_READ;
        return false;
    }

    if (entry_size == 0 && bytes_avail >= max_read) {
        // Oversized record. We can't deliver a truncated JSON object, so
        // skip it. XXX Elide the contents instead?
        if (!json_log_skip_object(fh, &scan, err, err_info)) {
            return false;
        }
        continue;
    }

    ws_buffer_increase_length(&rec->data, entry_size);

    // Records without a timestamp get the previous one. On random access
    // we can't know the previous record, so use what we saw when reading
    // sequentially.
    nstime_t ts = get_entry_timestamp(log_data, entry_size);
    if (nstime_is_zero(&ts)) {
        nstime_t *cached = (nstime_t *) g_hash_table_lookup(json_log->ts_cache, &start_pos);
        if (cached) {
            ts = *cached;
        } else {
            ts = json_log->prev_ts;
            if (fh == wth->fh) {
                int64_t *key = g_new(int64_t, 1);
                nstime_t *val = g_new(nstime_t, 1);
                *key = start_pos;
                *val = ts;
                g_hash_table_insert(json_log->ts_cache, key, val);
            }
        }
    } else if (fh == wth->fh) {
        json_log->prev_ts = ts;
    }

    if (file_seek(fh, start_pos + entry_size, SEEK_SET, err) == -1) {
        return false;
    }

    rec->presence_flags = WTAP_HAS_TS;
    rec->ts = ts;
    rec->tsprec = WTAP_TSPREC_NSEC;

    wtap_setup_packet_rec(rec, wth->file_encap);
    // XXX This should arguably be WTAP_BLOCK_SYSDIG_EVENT or
    // WTAP_BLOCK_something_more_appropriate, but as it stands the event will
    // be picked up by the JSON dissector in both Wireshark and Stratoshark,
    // and passed to the Falco Events dissector in Stratoshark.
    rec->block = wtap_block_create(WTAP_BLOCK_PACKET);
    rec->rec_header.packet_header.caplen = (unsigned) entry_size;
    rec->rec_header.packet_header.len = (unsigned) entry_size;

    // Skip over CloudTrail array + object closing delimiters
    if (json_log->format == LOG_FORMAT_CLOUDTRAIL) {
        ch = file_peekc(fh);
        while ((g_ascii_isspace(ch) || ch == ']') && !file_eof(fh)) {
            file_getc(fh);
            ch = file_peekc(fh);
        }
        while ((g_ascii_isspace(ch) || ch == '}') && !file_eof(fh)) {
            file_getc(fh);
            ch = file_peekc(fh);
        }
    }

    return true;
  }
}

static void json_log_close(wtap *wth) {
    json_log_t *json_log = (json_log_t *) wth->priv;

    if (json_log && json_log->ts_cache) {
        g_hash_table_destroy(json_log->ts_cache);
    }
}

static bool json_log_read(wtap *wth, wtap_rec *rec, int *err, char **err_info, int64_t *data_offset) {
    *data_offset = file_tell(wth->fh);
    return json_log_read_packet(wth, wth->fh, rec, err, err_info);
}

static bool json_log_seek_read(wtap* wth, int64_t seek_off, wtap_rec* rec, int* err, char** err_info) {
    if (file_seek(wth->random_fh, seek_off, SEEK_SET, err) == -1) {
        return false;
    }

    return json_log_read_packet(wth, wth->random_fh, rec, err, err_info);
}


static const struct supported_block_type json_blocks_supported[] = {
    /*
     * This is a file format that we dissect, so we provide only one
     * "packet" with the file's contents, and don't support any
     * options.
     */
    { WTAP_BLOCK_PACKET, MULTIPLE_BLOCKS_SUPPORTED, NO_OPTIONS_SUPPORTED }
};

// https://jsonlines.org/ suggests .jsonl, but .json and .log seem to be more common.
static const struct file_type_subtype_info json_log_info = {
    "JSON Log", "jsonlog", "jsonl", "json;log",
    false, BLOCKS_SUPPORTED(json_blocks_supported),
    NULL, NULL, NULL
};

void register_json_log(void)
{
    json_log_file_type_subtype = wtap_register_file_type_subtype(&json_log_info);

    /*
     * Register name for backwards compatibility with the
     * wtap_filetypes table in Lua.
     */
    wtap_register_backwards_compatibility_lua_name("JSON Log",
                                                   json_log_file_type_subtype);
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
