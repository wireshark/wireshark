/* editcap.c
 * Edit capture files.  We can delete packets, adjust timestamps, or
 * simply convert from one format to another format.
 *
 * Originally written by Richard Sharpe.
 * Improved by Guy Harris.
 * Further improved by Richard Sharpe.
 *
 * Copyright 2013, Richard Sharpe <realrichardsharpe[AT]gmail.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN  LOG_DOMAIN_MAIN

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>
#include <stddef.h>

#include <time.h>
#include <glib.h>
#include <gcrypt.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include <ws_exit_codes.h>
#include <wsutil/ws_getopt.h>
#include <wsutil/nstime.h>

#include <wiretap/secrets-types.h>
#include <wiretap/wtap.h>

#include "epan/etypes.h"
#include "epan/dissectors/packet-ieee80211-radiotap-defs.h"

#ifdef _WIN32
#include <process.h>    /* getpid */
#include <winsock2.h>
#endif

#include <wsutil/clopts_common.h>
#include <wsutil/cmdarg_err.h>
#include <wsutil/filesystem.h>
#include <app/application_flavor.h>
#include <wsutil/file_util.h>
#include <wsutil/file_compressed.h>
#include <wsutil/plugins.h>
#include <wsutil/privileges.h>
#include <wsutil/strnatcmp.h>
#include <wsutil/str_util.h>
#include <wsutil/version_info.h>
#include <wsutil/pint.h>
#include <wsutil/strtoi.h>
#include <wsutil/ws_assert.h>
#include <wsutil/wslog.h>
#include <wsutil/report_message.h>
#include <wiretap/wtap_opttypes.h>

#include "ui/failure_message.h"

#include "ringbuffer.h" /* For RINGBUFFER_MAX_NUM_FILES */

/* Additional exit codes */
#define CANT_EXTRACT_PREFIX 2
#define WRITE_ERROR         2
#define DUMP_ERROR          2

/*
 * Some globals so we can pass things to various routines
 */

struct select_item {
    bool inclusive;
    uint64_t first, second;
};

/*
 * Duplicate frame detection
 */
typedef struct _fd_hash_t {
    uint8_t    digest[16];
    uint32_t   len;
    nstime_t   frame_time;
} fd_hash_t;

#define DEFAULT_DUP_DEPTH       5   /* Used with -d */
#define MAX_DUP_DEPTH     1000000   /* the maximum window (and actual size of fd_hash[]) for de-duplication */

static fd_hash_t fd_hash[MAX_DUP_DEPTH];
static unsigned  dup_window    = DEFAULT_DUP_DEPTH;
static unsigned  cur_dup_entry;

static uint32_t  ignored_bytes;  /* Used with -I */

#define ONE_BILLION 1000000000

/* Weights of different errors we can introduce */
/* We should probably make these command-line arguments */
/* XXX - Should we add a bit-level error? */
#define ERR_WT_BIT      5   /* Flip a random bit */
#define ERR_WT_BYTE     5   /* Substitute a random byte */
#define ERR_WT_ALNUM    5   /* Substitute a random character in [A-Za-z0-9] */
#define ERR_WT_FMT      2   /* Substitute "%s" */
#define ERR_WT_AA       1   /* Fill the remainder of the buffer with 0xAA */
#define ERR_WT_TOTAL    (ERR_WT_BIT + ERR_WT_BYTE + ERR_WT_ALNUM + ERR_WT_FMT + ERR_WT_AA)

#define ALNUM_CHARS     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
#define ALNUM_LEN       (sizeof(ALNUM_CHARS) - 1)

struct time_adjustment {
    nstime_t tv;
    int is_negative;
};

typedef struct _chop_t {
    int len_begin;
    int off_begin_pos;
    int off_begin_neg;
    int len_end;
    int off_end_pos;
    int off_end_neg;
} chop_t;


/* Table of user comments */
static GTree *frames_user_comments;
static GPtrArray *capture_comments;

/* Table of replacement timestamps */
static GTree *frames_replace_timestamp;

#define MAX_SELECTIONS 512
static struct select_item     selectfrm[MAX_SELECTIONS];
static unsigned               max_selected;
static bool                   keep_em;
static int                    out_file_type_subtype     = WTAP_FILE_TYPE_SUBTYPE_UNKNOWN;
static int                    out_frame_type            = -2; /* Leave frame type alone */
static bool                   verbose; /* Not so verbose         */
static struct time_adjustment time_adj; /* no adjustment */
static nstime_t               relative_time_window; /* de-dup time window */
static double                 err_prob                  = -1.0;
static nstime_t               starttime;
static bool                   have_starttime;
static nstime_t               stoptime;
static bool                   have_stoptime;
static bool                   check_startstop;
static bool                   rem_vlan;
static bool                   dup_detect;
static bool                   dup_detect_by_time;
static bool                   skip_radiotap;
static bool                   discard_all_secrets;
static bool                   discard_name_resolution;
static bool                   discard_process_info;
static bool                   discard_cap_comments;
static bool                   set_unused;
static bool                   discard_pkt_comments;
static bool                   preserve_pkt_comments;
static bool                   do_extract_secrets;

static int                    do_strict_time_adjustment;
static struct time_adjustment strict_time_adj; /* strict time adjustment */
static nstime_t               previous_time; /* previous time */

static const struct {
    const char *str;
    uint32_t    id;
} secrets_types[] = {
    { "tls",    SECRETS_TYPE_TLS },
    { "ssh",    SECRETS_TYPE_SSH },
    { "wg",     SECRETS_TYPE_WIREGUARD },
    { "opcua",  SECRETS_TYPE_OPCUA },
    { "esp",    SECRETS_TYPE_ESP },
    { "krb5",   SECRETS_TYPE_KRB5 },
};

static unsigned find_dct2000_real_data(const uint8_t *buf);
static void handle_chopping(chop_t chop, wtap_rec *rec, bool adjlen);

static char *
abs_time_to_str_with_sec_resolution(const nstime_t *abs_time)
{
    struct tm *tmp;
    char      *buf = (char *)g_malloc(16);

    tmp = localtime(&abs_time->secs);

    if (!(tmp && strftime(buf, 16, "%Y%m%d%H%M%S", tmp))) {
        buf[0] = '\0';
    }

    return buf;
}

static char *
fileset_get_filename_by_pattern(unsigned idx, const nstime_t *ts,
                                char *fprefix, char *fsuffix)
{
    char  filenum[5+1];
    char *timestr;
    char *abs_str;

    snprintf(filenum, sizeof(filenum), "%05u", idx % RINGBUFFER_MAX_NUM_FILES);
    if (ts) {
        timestr = abs_time_to_str_with_sec_resolution(ts);
        abs_str = g_strconcat(fprefix, "_", filenum, "_", timestr, fsuffix, NULL);
        g_free(timestr);
    } else
        abs_str = g_strconcat(fprefix, "_", filenum, fsuffix, NULL);

    return abs_str;
}

static bool
fileset_extract_prefix_suffix(const char *fname, char **fprefix, char **fsuffix, ws_compression_type *compression_typep)
{
    char  *pfx, *last_pathsep;
    char *save_file;
    ws_compression_type compression_type;

    save_file = g_strdup(fname);
    if (save_file == NULL) {
        fprintf(stderr, "editcap: Out of memory\n");
        return false;
    }

    last_pathsep = strrchr(save_file, G_DIR_SEPARATOR);
    if (last_pathsep == NULL) {
        last_pathsep = save_file;
    }
    pfx = strrchr(last_pathsep, '.');
    if (pfx != NULL) {
        /* The pathname has a "." in it, and it's in the last component
         * of the pathname (because there is either only one component,
         * i.e. last_pathsep is null as there are no path separators,
         * or the "." is after the path separator before the last
         * component.

         * Treat it as a separator between the rest of the file name and
         * the file name suffix, and arrange that the names given to the
         * ring buffer files have the specified suffix, i.e. put the
         * changing part of the name *before* the suffix. */
        pfx[0] = '\0';
        compression_type = ws_extension_to_compression_type(pfx + 1);
        if (compression_type != WS_FILE_UNKNOWN_COMPRESSION) {
            char *pfx2 = strrchr(last_pathsep, '.');
            if (pfx2 != NULL) {
                pfx[0] = '.';
                pfx = pfx2;
                pfx[0] = '\0';
            }
            if (compression_typep && *compression_typep == WS_FILE_UNKNOWN_COMPRESSION) {
                *compression_typep = compression_type;
            }
            /* XXX - What if there's an extension matching a compression type
             * and the passed in compression type is known but something else?
             */
        }
        *fprefix = g_strdup(save_file);
        pfx[0] = '.'; /* restore capfile_name */
        *fsuffix = g_strdup(pfx);
    } else {
        /* Either there's no "." in the pathname, or it's in a directory
         * component, so the last component has no suffix. */
        *fprefix = g_strdup(save_file);
        *fsuffix = NULL;
    }
    g_free(save_file);
    return true;
}

/* Add a selection item, a simple parser for now */
static bool
add_selection(char *sel, uint64_t* max_selection)
{
    char *locn;
    char *next;

    if (max_selected >= MAX_SELECTIONS) {
        /* Let the user know we stopped selecting */
        fprintf(stderr, "Out of room for packet selections.\n");
        return false;
    }

    if (verbose)
        fprintf(stderr, "Add_Selected: %s\n", sel);

    if ((locn = strchr(sel, '-')) == NULL) { /* No dash, so a single number? */
        if (verbose)
            fprintf(stderr, "Not inclusive ...");

        selectfrm[max_selected].inclusive = false;
        if (!get_uint64(sel, "packet number", &selectfrm[max_selected].first))
            return false;
        if (selectfrm[max_selected].first > *max_selection)
            *max_selection = selectfrm[max_selected].first;

        if (verbose)
            fprintf(stderr, " %" PRIu64 "\n", selectfrm[max_selected].first);
    } else {
        if (verbose)
            fprintf(stderr, "Inclusive ...");

        *locn = '\0';    /* split the range */
        next = locn + 1;
        selectfrm[max_selected].inclusive = true;
        if (!get_uint64(sel, "beginning of packet range", &selectfrm[max_selected].first))
            return false;
        if (!get_uint64(next, "end of packet range", &selectfrm[max_selected].second))
            return false;

        if (selectfrm[max_selected].second == 0)
        {
            /* Not a valid number, presume all */
            selectfrm[max_selected].second = *max_selection = UINT64_MAX;
        }
        else if (selectfrm[max_selected].second > *max_selection)
            *max_selection = selectfrm[max_selected].second;

        if (verbose)
            fprintf(stderr, " %" PRIu64 ", %" PRIu64 "\n", selectfrm[max_selected].first,
                   selectfrm[max_selected].second);
    }

    max_selected++;
    return true;
}

/* Was the packet selected? */

static bool
selected(uint64_t recno)
{
    unsigned i;

    for (i = 0; i < max_selected; i++) {
        if (selectfrm[i].inclusive) {
            if (selectfrm[i].first <= recno && selectfrm[i].second >= recno)
                return true;
        } else {
            if (recno == selectfrm[i].first)
                return true;
        }
    }

    return false;
}

static bool
set_time_adjustment(char *optarg_str_p)
{
    char   *frac, *end;
    long    val;
    size_t  frac_digits;

    if (!optarg_str_p)
        return true;

    /* skip leading whitespace */
    while (*optarg_str_p == ' ' || *optarg_str_p == '\t')
        optarg_str_p++;

    /* check for a negative adjustment */
    if (*optarg_str_p == '-') {
        time_adj.is_negative = 1;
        optarg_str_p++;
    }

    /* collect whole number of seconds, if any */
    if (*optarg_str_p == '.') {         /* only fractional (i.e., .5 is ok) */
        val  = 0;
        frac = optarg_str_p;
    } else {
        val = strtol(optarg_str_p, &frac, 10);
        if (frac == NULL || frac == optarg_str_p
            || val == LONG_MIN || val == LONG_MAX) {
            fprintf(stderr, "editcap: \"%s\" isn't a valid time adjustment\n",
                    optarg_str_p);
            return false;
        }
        if (val < 0) {            /* implies '--' since we caught '-' above  */
            fprintf(stderr, "editcap: \"%s\" isn't a valid time adjustment\n",
                    optarg_str_p);
            return false;
        }
    }
    time_adj.tv.secs = val;

    /* now collect the partial seconds, if any */
    if (*frac != '\0') {             /* chars left, so get fractional part */
        val = strtol(&(frac[1]), &end, 10);
        /* if more than 9 fractional digits truncate to 9 */
        if ((end - &(frac[1])) > 9) {
            frac[10] = 't'; /* 't' for truncate */
            val = strtol(&(frac[1]), &end, 10);
        }
        if (*frac != '.' || end == NULL || end == frac || val < 0
            || val >= ONE_BILLION || val == LONG_MIN || val == LONG_MAX) {
            fprintf(stderr, "editcap: \"%s\" isn't a valid time adjustment\n",
                    optarg_str_p);
            return false;
        }
    } else {
        return true;                     /* no fractional digits */
    }

    /* adjust fractional portion from fractional to numerator
     * e.g., in "1.5" from 5 to 500000000 since .5*10^9 = 500000000 */
    frac_digits = end - frac - 1;   /* fractional digit count (remember '.') */
    while(frac_digits < 9) {    /* this is frac of 10^9 */
        val *= 10;
        frac_digits++;
    }

    time_adj.tv.nsecs = (int)val;
    return true;
}

static bool
set_strict_time_adj(char *optarg_str_p)
{
    char   *frac, *end;
    long    val;
    size_t  frac_digits;

    if (!optarg_str_p)
        return true;

    /* skip leading whitespace */
    while (*optarg_str_p == ' ' || *optarg_str_p == '\t')
        optarg_str_p++;

    /*
     * check for a negative adjustment
     * A negative strict adjustment value is a flag
     * to adjust all frames by the specified delta time.
     */
    if (*optarg_str_p == '-') {
        strict_time_adj.is_negative = 1;
        optarg_str_p++;
    }

    /* collect whole number of seconds, if any */
    if (*optarg_str_p == '.') {         /* only fractional (i.e., .5 is ok) */
        val  = 0;
        frac = optarg_str_p;
    } else {
        val = strtol(optarg_str_p, &frac, 10);
        if (frac == NULL || frac == optarg_str_p
            || val == LONG_MIN || val == LONG_MAX) {
            fprintf(stderr, "editcap: \"%s\" isn't a valid time adjustment\n",
                    optarg_str_p);
            return false;
        }
        if (val < 0) {            /* implies '--' since we caught '-' above  */
            fprintf(stderr, "editcap: \"%s\" isn't a valid time adjustment\n",
                    optarg_str_p);
            return false;
        }
    }
    strict_time_adj.tv.secs = val;

    /* now collect the partial seconds, if any */
    if (*frac != '\0') {             /* chars left, so get fractional part */
        val = strtol(&(frac[1]), &end, 10);
        /* if more than 9 fractional digits truncate to 9 */
        if ((end - &(frac[1])) > 9) {
            frac[10] = 't'; /* 't' for truncate */
            val = strtol(&(frac[1]), &end, 10);
        }
        if (*frac != '.' || end == NULL || end == frac || val < 0
            || val >= ONE_BILLION || val == LONG_MIN || val == LONG_MAX) {
            fprintf(stderr, "editcap: \"%s\" isn't a valid time adjustment\n",
                    optarg_str_p);
            return false;
        }
    } else {
        return true;                     /* no fractional digits */
    }

    /* adjust fractional portion from fractional to numerator
     * e.g., in "1.5" from 5 to 500000000 since .5*10^9 = 500000000 */
    frac_digits = end - frac - 1;   /* fractional digit count (remember '.') */
    while(frac_digits < 9) {    /* this is frac of 10^9 */
        val *= 10;
        frac_digits++;
    }

    strict_time_adj.tv.nsecs = (int)val;
    return true;
}

static bool
set_rel_time(char *optarg_str_p)
{
    char   *frac, *end;
    long    val;
    size_t  frac_digits;

    if (!optarg_str_p)
        return true;

    /* skip leading whitespace */
    while (*optarg_str_p == ' ' || *optarg_str_p == '\t')
        optarg_str_p++;

    /* ignore negative adjustment  */
    if (*optarg_str_p == '-')
        optarg_str_p++;

    /* collect whole number of seconds, if any */
    if (*optarg_str_p == '.') {         /* only fractional (i.e., .5 is ok) */
        val  = 0;
        frac = optarg_str_p;
    } else {
        val = strtol(optarg_str_p, &frac, 10);
        if (frac == NULL || frac == optarg_str_p
            || val == LONG_MIN || val == LONG_MAX) {
            fprintf(stderr, "1: editcap: \"%s\" isn't a valid rel time value\n",
                    optarg_str_p);
            return false;
        }
        if (val < 0) {            /* implies '--' since we caught '-' above  */
            fprintf(stderr, "2: editcap: \"%s\" isn't a valid rel time value\n",
                    optarg_str_p);
            return false;
        }
    }
    relative_time_window.secs = val;

    /* now collect the partial seconds, if any */
    if (*frac != '\0') {             /* chars left, so get fractional part */
        val = strtol(&(frac[1]), &end, 10);
        /* if more than 9 fractional digits truncate to 9 */
        if ((end - &(frac[1])) > 9) {
            frac[10] = 't'; /* 't' for truncate */
            val = strtol(&(frac[1]), &end, 10);
        }
        if (*frac != '.' || end == NULL || end == frac || val < 0
            || val >= ONE_BILLION || val == LONG_MIN || val == LONG_MAX) {
            fprintf(stderr, "3: editcap: \"%s\" isn't a valid rel time value\n",
                    optarg_str_p);
            return false;
        }
    } else {
        return true;                     /* no fractional digits */
    }

    /* adjust fractional portion from fractional to numerator
     * e.g., in "1.5" from 5 to 500000000 since .5*10^9 = 500000000 */
    frac_digits = end - frac - 1;   /* fractional digit count (remember '.') */
    while(frac_digits < 9) {    /* this is frac of 10^9 */
        val *= 10;
        frac_digits++;
    }

    relative_time_window.nsecs = (int)val;
    return true;
}

#define SLL_ADDRLEN 8 /* length of address field */
struct sll_header {
	uint16_t sll_pkttype;		/* packet type */
	uint16_t sll_hatype;		/* link-layer address type */
	uint16_t sll_halen;		/* link-layer address length */
	uint8_t  sll_addr[SLL_ADDRLEN];	/* link-layer address */
	uint16_t sll_protocol;		/* protocol */
};

struct sll2_header {
	uint16_t sll2_protocol;			/* protocol */
	uint16_t sll2_reserved_mbz;		/* reserved - must be zero */
	uint32_t sll2_if_index;			/* 1-based interface index */
	uint16_t sll2_hatype;			/* link-layer address type */
	uint8_t  sll2_pkttype;			/* packet type */
	uint8_t  sll2_halen;			/* link-layer address length */
	uint8_t  sll2_addr[SLL_ADDRLEN];	/* link-layer address */
};

#define VLAN_SIZE 4
static void
sll_remove_vlan_info(uint8_t* fd, uint32_t* len) {
    unsigned rest_len;
    if (ckd_sub(&rest_len, *len, offsetof(struct sll_header, sll_protocol))) {
        /* This shouldn't happen. */
        return;
    }
    /* point to protocol header */
    fd = fd + offsetof(struct sll_header, sll_protocol);
    if (pntohu16(fd) == ETHERTYPE_VLAN) {
        /* bytes to read after vlan info */
        if (rest_len <= VLAN_SIZE) {
            /* There's no data past the VLAN tag, if the whole tag is present. */
            *len -= rest_len;
        } else {
            /* remove vlan info from packet */
            rest_len -= VLAN_SIZE;
            memmove(fd, fd + VLAN_SIZE, rest_len);
            *len -= 4;
        }
    }
}



static void
sll_set_unused_info(uint8_t* fd) {
    uint32_t ha_len;
    ha_len = pntohu16(fd + offsetof(struct sll_header, sll_halen));

    if (ha_len < SLL_ADDRLEN) {
        int unused;
        unused = SLL_ADDRLEN - ha_len;
        /* point to end of sll_ddr */
        fd = fd + offsetof(struct sll_header, sll_addr) + ha_len;
        /* set zeros in the unused data */
        memset(fd, 0, unused);
    }
}

static void
sll2_set_unused_info(uint8_t* fd) {
    uint32_t ha_len;
    ha_len = *(fd + offsetof(struct sll2_header, sll2_halen));

    if (ha_len < SLL_ADDRLEN) {
        int unused;
        unused = SLL_ADDRLEN - ha_len;
        /* point to end of sll2_addr */
        fd = fd + offsetof(struct sll2_header, sll2_addr) + ha_len;
        /* set zeros in the unused data */
        memset(fd, 0, unused);
    }
}

static void
remove_vlan_info(wtap_rec *rec) {
    switch (rec->rec_header.packet_header.pkt_encap) {
        case WTAP_ENCAP_SLL:
            sll_remove_vlan_info(ws_buffer_start_ptr(&rec->data), &rec->rec_header.packet_header.caplen);
            break;
        default:
            /* no support for current pkt_encap */
            break;
    }
}

static void
set_unused_info(wtap_rec *rec) {
    switch (rec->rec_header.packet_header.pkt_encap) {
        case WTAP_ENCAP_SLL:
            sll_set_unused_info(ws_buffer_start_ptr(&rec->data));
            break;
        case WTAP_ENCAP_SLL2:
            sll2_set_unused_info(ws_buffer_start_ptr(&rec->data));
            break;
        default:
            /* no support for current pkt_encap */
            break;
    }
}

static bool
is_duplicate(wtap_rec *rec) {
    uint8_t* fd = ws_buffer_start_ptr(&rec->data);
    uint32_t len = rec->rec_header.packet_header.caplen;
    const struct ieee80211_radiotap_header* tap_header;

    /*Hint to ignore some bytes at the start of the frame for the digest calculation(-I option) */
    uint32_t offset = ignored_bytes;
    uint32_t new_len;
    uint8_t *new_fd;

    if (len <= ignored_bytes) {
        offset = 0;
    }

    /* Get the size of radiotap header and use that as offset (-p option) */
    if (skip_radiotap == true) {
        tap_header = (const struct ieee80211_radiotap_header*)fd;
        offset = pletohu16(&tap_header->it_len);
        if (offset >= len)
            offset = 0;
    }

    new_fd  = &fd[offset];
    new_len = len - (offset);

    cur_dup_entry++;
    if (cur_dup_entry >= dup_window)
        cur_dup_entry = 0;

    /* Calculate our digest */
    gcry_md_hash_buffer(GCRY_MD_MD5, fd_hash[cur_dup_entry].digest, new_fd, new_len);

    fd_hash[cur_dup_entry].len = len;

    /* Look for duplicates */
    for (unsigned i = 0; i < dup_window; i++) {
        if (i == cur_dup_entry)
            continue;

        if (fd_hash[i].len == fd_hash[cur_dup_entry].len
            && memcmp(fd_hash[i].digest, fd_hash[cur_dup_entry].digest, 16) == 0) {
            return true;
        }
    }

    return false;
}

static bool
is_duplicate_rel_time(wtap_rec *rec, const nstime_t *current) {
    uint8_t* fd = ws_buffer_start_ptr(&rec->data);
    uint32_t len = rec->rec_header.packet_header.caplen;
    int i;

    /*Hint to ignore some bytes at the start of the frame for the digest calculation(-I option) */
    uint32_t offset = ignored_bytes;
    uint32_t new_len;
    uint8_t *new_fd;

    if (len <= ignored_bytes) {
        offset = 0;
    }

    new_fd  = &fd[offset];
    new_len = len - (offset);

    cur_dup_entry++;
    if (cur_dup_entry >= dup_window)
        cur_dup_entry = 0;

    /* Calculate our digest */
    gcry_md_hash_buffer(GCRY_MD_MD5, fd_hash[cur_dup_entry].digest, new_fd, new_len);

    fd_hash[cur_dup_entry].len = len;
    fd_hash[cur_dup_entry].frame_time.secs = current->secs;
    fd_hash[cur_dup_entry].frame_time.nsecs = current->nsecs;

    /*
     * Look for relative time related duplicates.
     * This is hopefully a reasonably efficient mechanism for
     * finding duplicates by rel time in the fd_hash[] cache.
     * We check starting from the most recently added hash
     * entries and work backwards towards older packets.
     * This approach allows the dup test to be terminated
     * when the relative time of a cached entry is found to
     * be beyond the dup time window.
     *
     * Of course this assumes that the input trace file is
     * "well-formed" in the sense that the packet timestamps are
     * in strict chronologically increasing order (which is NOT
     * always the case!!).
     *
     * The fd_hash[] table was deliberately created large (1,000,000).
     * Looking for time related duplicates in large trace files with
     * non-fractional dup time window values can potentially take
     * a long time to complete.
     */

    for (i = cur_dup_entry - 1;; i--) {
        nstime_t delta;
        int cmp;

        if (i < 0)
            i = dup_window - 1;

        if (i == (int)cur_dup_entry) {
            /*
             * We've decremented back to where we started.
             * Check no more!
             */
            break;
        }

        if (nstime_is_unset(&(fd_hash[i].frame_time))) {
            /*
             * We've decremented to an unused fd_hash[] entry.
             * Check no more!
             */
            break;
        }

        nstime_delta(&delta, current, &fd_hash[i].frame_time);

        if (delta.secs < 0 || delta.nsecs < 0) {
            /*
             * A negative delta implies that the current packet
             * has an absolute timestamp less than the cached packet
             * that it is being compared to.  This is NOT a normal
             * situation since trace files usually have packets in
             * chronological order (oldest to newest).
             *
             * There are several possible ways to deal with this:
             * 1. 'continue' dup checking with the next cached frame.
             * 2. 'break' from looking for a duplicate of the current frame.
             * 3. Take the absolute value of the delta and see if that
             * falls within the specified dup time window.
             *
             * Currently this code does option 1.  But it would pretty
             * easy to add yet-another-editcap-option to select one of
             * the other behaviors for dealing with out-of-sequence
             * packets.
             */
            continue;
        }

        cmp = nstime_cmp(&delta, &relative_time_window);

        if (cmp > 0) {
            /*
             * The delta time indicates that we are now looking at
             * cached packets beyond the specified dup time window.
             * Check no more!
             */
            break;
        } else if (fd_hash[i].len == fd_hash[cur_dup_entry].len
                   && memcmp(fd_hash[i].digest, fd_hash[cur_dup_entry].digest, 16) == 0) {
            return true;
        }
    }

    return false;
}

static void
mutate_packet_data(wtap_rec *rec, uint32_t change_offset, uint64_t count) {
    uint8_t *buf = ws_buffer_start_ptr(&rec->data);
    uint32_t caplen;
    unsigned real_data_start = 0;

    switch (rec->rec_type) {

    case REC_TYPE_PACKET:
        caplen = rec->rec_header.packet_header.caplen;

        /*
         * Protect some non-protocol data.
         * XXX - any reason not to fuzz this part?
         */
        if (rec->rec_header.packet_header.pkt_encap == WTAP_ENCAP_CATAPULT_DCT2000)
            real_data_start = find_dct2000_real_data(buf);
        break;

    case REC_TYPE_FT_SPECIFIC_EVENT:
    case REC_TYPE_FT_SPECIFIC_REPORT:
        caplen = rec->rec_header.ft_specific_header.record_len;
        break;

    case REC_TYPE_SYSCALL:
        caplen = rec->rec_header.syscall_header.event_data_len;
        break;

    case REC_TYPE_SYSTEMD_JOURNAL_EXPORT:
        caplen = rec->rec_header.systemd_journal_export_header.record_len;
        break;

    default:
        /* We don't mutate anything else. */
        return;
    }

    if (change_offset > caplen) {
        fprintf(stderr, "change offset %u is longer than caplen %u in packet %" PRIu64 "\n",
            change_offset, caplen, count);
        return;
    }

    real_data_start += change_offset;

    for (unsigned i = real_data_start; i < caplen; i++) {
        if (rand() <= err_prob * RAND_MAX) {
            int err_type = rand() / (RAND_MAX / ERR_WT_TOTAL + 1);

            if (err_type < ERR_WT_BIT) {
                buf[i] ^= 1 << (rand() / (RAND_MAX / 8 + 1));
                err_type = ERR_WT_TOTAL;
            } else {
                err_type -= ERR_WT_BYTE;
            }

            if (err_type < ERR_WT_BYTE) {
                buf[i] = rand() / (RAND_MAX / 255 + 1);
                err_type = ERR_WT_TOTAL;
            } else {
                err_type -= ERR_WT_BYTE;
            }

            if (err_type < ERR_WT_ALNUM) {
                buf[i] = ALNUM_CHARS[rand() / (RAND_MAX / ALNUM_LEN + 1)];
                err_type = ERR_WT_TOTAL;
            } else {
                err_type -= ERR_WT_ALNUM;
            }

            if (err_type < ERR_WT_FMT) {
                if (i < caplen - 2)
                    (void) g_strlcpy((char*) &buf[i], "%s", 2);
                err_type = ERR_WT_TOTAL;
            } else {
                err_type -= ERR_WT_FMT;
            }

            if (err_type < ERR_WT_AA) {
                for (unsigned j = i; j < caplen; j++)
                    buf[j] = 0xAA;
                i = caplen;
            }
        }
    }
}

/*
 * Split SCTP bundled DATA chunks into individual packets.
 * Returns the number of packets written, or 0 if not an SCTP packet
 * (caller should write the original packet in that case).
 * Returns -1 on write error.
 */
static int
sctp_split_and_write(wtap_dumper *pdh, wtap_rec *rec, int *write_err,
                     char **write_err_info, uint64_t orig_frame_num)
{
    uint8_t *buf;
    uint32_t caplen;
    unsigned ip_hdr_offset, ip_hdr_len, sctp_offset, sctp_end;
    uint8_t  ip_proto;
    uint16_t ethertype;
    int      data_chunks_written = 0;

    if (rec->rec_type != REC_TYPE_PACKET)
        return 0;

    caplen = rec->rec_header.packet_header.caplen;
    buf = ws_buffer_start_ptr(&rec->data);

    /* Only handle Ethernet encapsulation */
    if (rec->rec_header.packet_header.pkt_encap != WTAP_ENCAP_ETHERNET)
        return 0;

    if (caplen < 14)
        return 0;

    ethertype = (uint16_t)(buf[12] << 8 | buf[13]);

    /* Handle VLAN tagging (802.1Q) */
    ip_hdr_offset = 14;
    if (ethertype == 0x8100) {
        if (caplen < 18)
            return 0;
        ethertype = (uint16_t)(buf[16] << 8 | buf[17]);
        ip_hdr_offset = 18;
    }

    /* Only handle IPv4 for now */
    if (ethertype != 0x0800)
        return 0;

    if (caplen < ip_hdr_offset + 20)
        return 0;

    ip_hdr_len = (buf[ip_hdr_offset] & 0x0F) * 4;
    if (ip_hdr_len < 20 || caplen < ip_hdr_offset + ip_hdr_len)
        return 0;

    ip_proto = buf[ip_hdr_offset + 9];
    if (ip_proto != 132) /* Not SCTP */
        return 0;

    sctp_offset = ip_hdr_offset + ip_hdr_len;
    /* SCTP common header is 12 bytes */
    if (caplen < sctp_offset + 12)
        return 0;

    sctp_end = caplen;

    /* Iterate over SCTP chunks, find DATA chunks (type 0) */
    unsigned chunk_offset = sctp_offset + 12;
    unsigned headers_len = sctp_offset + 12; /* Eth + IP + SCTP common hdr */

    while (chunk_offset + 4 <= sctp_end) {
        uint8_t  chunk_type = buf[chunk_offset];
        uint16_t chunk_len = (uint16_t)(buf[chunk_offset + 2] << 8 | buf[chunk_offset + 3]);

        if (chunk_len < 4)
            break;

        /* Pad to 4-byte boundary for next chunk */
        unsigned padded_len = (chunk_len + 3) & ~3u;

        if (chunk_type == 0) { /* DATA chunk */
            /* Build a new packet: original headers + this one chunk */
            unsigned new_pkt_len = headers_len + chunk_len;
            uint8_t *new_buf;
            wtap_rec new_rec;
            uint16_t new_ip_total_len;

            /*
             * Handle truncated captures: if the chunk extends beyond
             * the captured data, only copy what was actually captured.
             * Set caplen to reflect the truncated size while len
             * reflects the full on-wire size.
             */
            unsigned chunk_captured = chunk_len;
            if (chunk_offset + chunk_len > caplen) {
                if (chunk_offset >= caplen)
                    chunk_captured = 0;
                else
                    chunk_captured = caplen - chunk_offset;
            }
            unsigned new_caplen = headers_len + chunk_captured;

            wtap_rec_init(&new_rec, new_pkt_len);
            new_rec.rec_type = REC_TYPE_PACKET;
            new_rec.presence_flags = rec->presence_flags;
            new_rec.ts = rec->ts;
            new_rec.tsprec = rec->tsprec;
            new_rec.rec_header.packet_header.caplen = new_caplen;
            new_rec.rec_header.packet_header.len = new_pkt_len;
            new_rec.rec_header.packet_header.pkt_encap = rec->rec_header.packet_header.pkt_encap;
            new_rec.rec_header.packet_header.interface_id = rec->rec_header.packet_header.interface_id;
            new_rec.rec_header.packet_header.pseudo_header = rec->rec_header.packet_header.pseudo_header;

            ws_buffer_assure_space(&new_rec.data, new_caplen);
            new_buf = ws_buffer_start_ptr(&new_rec.data);

            /* Copy Eth + IP + SCTP common header */
            memcpy(new_buf, buf, headers_len);
            /* Copy this DATA chunk (only the captured portion) */
            if (chunk_captured > 0)
                memcpy(new_buf + headers_len, buf + chunk_offset, chunk_captured);

            /* Fix IP total length (reflects full on-wire size) */
            new_ip_total_len = (uint16_t)(new_pkt_len - ip_hdr_offset);
            new_buf[ip_hdr_offset + 2] = (uint8_t)(new_ip_total_len >> 8);
            new_buf[ip_hdr_offset + 3] = (uint8_t)(new_ip_total_len & 0xFF);

            /* Zero out IP header checksum (let receivers recalculate) */
            new_buf[ip_hdr_offset + 10] = 0;
            new_buf[ip_hdr_offset + 11] = 0;

            ws_buffer_increase_length(&new_rec.data, new_caplen);

            /* Add comment with original frame number */
            {
                char comment[64];
                snprintf(comment, sizeof(comment), "Original frame: %" PRIu64, orig_frame_num);
                new_rec.block = wtap_block_create(WTAP_BLOCK_PACKET);
                wtap_block_add_string_option(new_rec.block, OPT_COMMENT, comment, strlen(comment));
            }

            if (!wtap_dump(pdh, &new_rec, write_err, write_err_info)) {
                wtap_rec_cleanup(&new_rec);
                return -1;
            }
            wtap_rec_cleanup(&new_rec);
            data_chunks_written++;
        }

        if (chunk_offset + padded_len <= chunk_offset) /* overflow check */
            break;
        chunk_offset += padded_len;
    }

    return data_chunks_written;
}

static void
print_usage(FILE *output)
{
    fprintf(output, "\n");
    fprintf(output, "Usage: editcap [options] ... <infile> <outfile> [ <packet#>[-<packet#>] ... ]\n");
    fprintf(output, "\n");
    fprintf(output, "<infile> and <outfile> must both be present; use '-' for stdin or stdout.\n");
    fprintf(output, "A single packet or a range of packets can be selected.\n");
    fprintf(output, "\n");
    fprintf(output, "Packet selection:\n");
    fprintf(output, "  -r                     keep the selected packets; default is to delete them.\n");
    fprintf(output, "  -A <start time>        only read packets whose timestamp is after (or equal\n");
    fprintf(output, "                         to) the given time.\n");
    fprintf(output, "  -B <stop time>         only read packets whose timestamp is before the\n");
    fprintf(output, "                         given time.\n");
    fprintf(output, "                         Time format for -A/-B/-R options is\n");
    fprintf(output, "                         YYYY-MM-DDThh:mm:ss[.nnnnnnnnn][Z|+-hh:mm]\n");
    fprintf(output, "                         Unix epoch timestamps are also supported.\n");
    fprintf(output, "\n");
    fprintf(output, "Duplicate packet removal:\n");
    fprintf(output, "  --novlan               remove vlan info from packets before checking for duplicates.\n");
    fprintf(output, "  -d                     remove packet if duplicate (window == %d).\n", DEFAULT_DUP_DEPTH);
    fprintf(output, "  -D <dup window>        remove packet if duplicate; configurable <dup window>.\n");
    fprintf(output, "                         Valid <dup window> values are 0 to %d.\n", MAX_DUP_DEPTH);
    fprintf(output, "                         NOTE: A <dup window> of 0 with -V (verbose option) is\n");
    fprintf(output, "                         useful to print MD5 hashes.\n");
    fprintf(output, "  -w <dup time window>   remove packet if duplicate packet is found EQUAL TO OR\n");
    fprintf(output, "                         LESS THAN <dup time window> prior to current packet.\n");
    fprintf(output, "                         A <dup time window> is specified in relative seconds\n");
    fprintf(output, "                         (e.g. 0.000001).\n");
    fprintf(output, "           NOTE: The use of the 'Duplicate packet removal' options with\n");
    fprintf(output, "           other editcap options except -V may not always work as expected.\n");
    fprintf(output, "           Specifically the -r, -t or -S options will very likely NOT have the\n");
    fprintf(output, "           desired effect if combined with the -d, -D or -w.\n");
    fprintf(output, "  --skip-radiotap-header skip radiotap header when checking for packet duplicates.\n");
    fprintf(output, "                         Useful when processing packets captured by multiple radios\n");
    fprintf(output, "                         on the same channel in the vicinity of each other.\n");
    fprintf(output, "  --set-unused           set unused byts to zero in sll link addr.\n");
    fprintf(output, "\n");
    fprintf(output, "Packet manipulation:\n");
    fprintf(output, "  -s <snaplen>           truncate each packet to max. <snaplen> bytes of data.\n");
    fprintf(output, "  --sctp-split           split SCTP bundled DATA chunks into individual packets.\n");
    fprintf(output, "  -C [offset:]<choplen>  chop each packet by <choplen> bytes. Positive values\n");
    fprintf(output, "                         chop at the packet beginning, negative values at the\n");
    fprintf(output, "                         packet end. If an optional offset precedes the length,\n");
    fprintf(output, "                         then the bytes chopped will be offset from that value.\n");
    fprintf(output, "                         Positive offsets are from the packet beginning,\n");
    fprintf(output, "                         negative offsets are from the packet end. You can use\n");
    fprintf(output, "                         this option more than once, allowing up to 2 chopping\n");
    fprintf(output, "                         regions within a packet provided that at least 1\n");
    fprintf(output, "                         choplen is positive and at least 1 is negative.\n");
    fprintf(output, "  -L                     adjust the frame (i.e. reported) length when chopping\n");
    fprintf(output, "                         and/or snapping.\n");
    fprintf(output, "  -R <framenum>:<time>   replace the timestamp for given frame number.\n");
    fprintf(output, "                         Accept the same time format as used for -A/-B options.\n");
    fprintf(output, "  -t <time adjustment>   adjust the timestamp of each packet.\n");
    fprintf(output, "                         <time adjustment> is in relative seconds (e.g. -0.5).\n");
    fprintf(output, "  -S <strict adjustment> adjust timestamp of packets if necessary to ensure\n");
    fprintf(output, "                         strict chronological increasing order. The <strict\n");
    fprintf(output, "                         adjustment> is specified in relative seconds with\n");
    fprintf(output, "                         values of 0 or 0.000001 being the most reasonable.\n");
    fprintf(output, "                         A negative adjustment value will modify timestamps so\n");
    fprintf(output, "                         that each packet's delta time is the absolute value\n");
    fprintf(output, "                         of the adjustment specified. A value of -0 will set\n");
    fprintf(output, "                         all packets to the timestamp of the first packet.\n");
    fprintf(output, "  -E <error probability> set the probability (between 0.0 and 1.0 incl.) that\n");
    fprintf(output, "                         a particular packet byte will be randomly changed.\n");
    fprintf(output, "  -o <change offset>     When used in conjunction with -E, skip some bytes from the\n");
    fprintf(output, "                         beginning of the packet. This allows one to preserve some\n");
    fprintf(output, "                         bytes, in order to have some headers untouched.\n");
    fprintf(output, "  --seed <seed>          When used in conjunction with -E, set the seed to use for\n");
    fprintf(output, "                         the pseudo-random number generator. This allows one to\n");
    fprintf(output, "                         repeat a particular sequence of errors.\n");
    fprintf(output, "  -I <bytes to ignore>   ignore the specified number of bytes at the beginning\n");
    fprintf(output, "                         of the frame during MD5 hash calculation, unless the\n");
    fprintf(output, "                         frame is too short, then the full frame is used.\n");
    fprintf(output, "                         Useful to remove duplicated packets taken on\n");
    fprintf(output, "                         several routers (different mac addresses for\n");
    fprintf(output, "                         example).\n");
    fprintf(output, "                         e.g. -I 26 in case of Ether/IP will ignore\n");
    fprintf(output, "                         ether(14) and IP header(20 - 4(src ip) - 4(dst ip)).\n");
    fprintf(output, "  -a <framenum>:<comment> Add or replace packet comment for given frame number.\n");
    fprintf(output, "                         Any pre-existing packet comments from the input file\n");
    fprintf(output, "                         for the specified frame will be replaced unless used\n");
    fprintf(output, "                         in conjunction with \"--preserve-packet-comments\".\n");
    fprintf(output, "  --discard-packet-comments\n");
    fprintf(output, "                         Discard all pre-existing packet comments from the input\n");
    fprintf(output, "                         file when writing the output file.  Does not discard\n");
    fprintf(output, "                         new comments added by \"-a\" in the same command line.\n");
    fprintf(output, "  --preserve-packet-comments\n");
    fprintf(output, "                         Preserve from the input file all pre-existing packet\n");
    fprintf(output, "                         comments when adding a new packet comment with \"-a\".\n");
    fprintf(output, "                         Without this option each \"-a\" will cause to be\n");
    fprintf(output, "                         discarded any pre-existing comments for the specified\n");
    fprintf(output, "                         frame.\n");
    fprintf(output, "\n");
    fprintf(output, "Output File(s):\n");
    fprintf(output, "                         if the output file(s) have the .gz extension, then\n");
    fprintf(output, "                         gzip compression will be used\n");
    fprintf(output, "  -c <packets per file>  split the packet output to different files based on\n");
    fprintf(output, "                         uniform packet counts with a maximum of\n");
    fprintf(output, "                         <packets per file> each.\n");
    fprintf(output, "  -i <seconds per file>  split the packet output to different files based on\n");
    fprintf(output, "                         uniform time intervals with a maximum of\n");
    fprintf(output, "                         <seconds per file> each.\n");
    fprintf(output, "  -F <capture type>      set the output file type; default is pcapng.\n");
    fprintf(output, "                         An empty \"-F\" option will list the file types.\n");
    fprintf(output, "  -T <encap type>        set the output file encapsulation type; default is the\n");
    fprintf(output, "                         same as the input file. An empty \"-T\" option will\n");
    fprintf(output, "                         list the encapsulation types.\n");
    fprintf(output, "  --inject-secrets <type>,<file>  Insert decryption secrets from <file>. List\n");
    fprintf(output, "                         supported secret types with \"--inject-secrets help\".\n");
    fprintf(output, "  --extract-secrets      Extract decryption secrets into the output file instead.\n");
    fprintf(output, "                         Incompatible with other options besides -V.\n");
    fprintf(output, "  --discard-all-secrets  Discard all decryption secrets from the input file\n");
    fprintf(output, "                         when writing the output file.  Does not discard\n");
    fprintf(output, "                         secrets added by \"--inject-secrets\" in the same\n");
    fprintf(output, "                         command line.\n");
    fprintf(output, "  --discard-process-info\n");
    fprintf(output, "                         Discard the process information from the input file\n");
    fprintf(output, "                         when writing the output file: the blocks describing\n");
    fprintf(output, "                         processes and the options of the packets that refer\n");
    fprintf(output, "                         to them.\n");
    fprintf(output, "  --discard-name-resolution\n");
    fprintf(output, "                         Discard all name resolution records from the input\n");
    fprintf(output, "                         file when writing the output file.\n");
    fprintf(output, "  --capture-comment <comment>\n");
    fprintf(output, "                         Add a capture file comment, if supported.\n");
    fprintf(output, "  --discard-capture-comment\n");
    fprintf(output, "                         Discard capture file comments from the input file\n");
    fprintf(output, "                         when writing the output file.  Does not discard\n");
    fprintf(output, "                         comments added by \"--capture-comment\" in the same\n");
    fprintf(output, "                         command line.\n");
    fprintf(output, "  --compress <type>      Compress the output file using the type compression format.\n");
    fprintf(output, "\n");
    fprintf(output, "Miscellaneous:\n");
    fprintf(output, "  -h, --help             display this help and exit.\n");
    fprintf(output, "  -V                     verbose output.\n");
    fprintf(output, "                         If -V is used with any of the 'Duplicate Packet\n");
    fprintf(output, "                         Removal' options (-d, -D or -w) then Packet lengths\n");
    fprintf(output, "                         and MD5 hashes are printed to standard-error.\n");
    fprintf(output, "  -v, --version          print version information and exit.\n");
}

struct string_elem {
    const char *sstr;   /* The short string */
    const char *lstr;   /* The long string */
};

static int
string_nat_compare(const void *a, const void *b)
{
    return ws_ascii_strnatcmp(((const struct string_elem *)a)->sstr,
        ((const struct string_elem *)b)->sstr);
}

static void
string_elem_print(void *data, void *stream_ptr)
{
    fprintf((FILE *) stream_ptr, "    %s - %s\n",
        ((struct string_elem *)data)->sstr,
        ((struct string_elem *)data)->lstr);
}

static void
list_capture_types(FILE *stream) {
    GArray *writable_type_subtypes;

    fprintf(stream, "editcap: The available capture file types for the \"-F\" flag are:\n");
    writable_type_subtypes = wtap_get_writable_file_types_subtypes(FT_SORT_BY_NAME);
    for (unsigned i = 0; i < writable_type_subtypes->len; i++) {
        int ft = g_array_index(writable_type_subtypes, int, i);
        fprintf(stream, "    %s - %s\n", wtap_file_type_subtype_name(ft),
                wtap_file_type_subtype_description(ft));
    }
    g_array_free(writable_type_subtypes, TRUE);
}

static void
list_encap_types(FILE *stream) {
    int i;
    struct string_elem *encaps;
    GSList *list = NULL;

    encaps = g_new(struct string_elem, WTAP_NUM_ENCAP_TYPES);
    fprintf(stream, "editcap: The available encapsulation types for the \"-T\" flag are:\n");
    for (i = 0; i < WTAP_NUM_ENCAP_TYPES; i++) {
        encaps[i].sstr = wtap_encap_name(i);
        if (encaps[i].sstr != NULL) {
            encaps[i].lstr = wtap_encap_description(i);
            list = g_slist_insert_sorted(list, &encaps[i], string_nat_compare);
        }
    }
    g_slist_foreach(list, string_elem_print, stream);
    g_slist_free(list);
    g_free(encaps);
}

static void
list_output_compression_types(void) {
    GSList *output_compression_types;

    fprintf(stderr, "editcap: The available output compress type(s) for the \"--compress\" flag are:\n");
    output_compression_types = ws_get_all_output_compression_type_names_list();
    for (GSList *compression_type = output_compression_types;
        compression_type != NULL;
        compression_type = g_slist_next(compression_type)) {
            fprintf(stderr, "   %s\n", (const char *)compression_type->data);
        }

    g_slist_free(output_compression_types);
}

static void
list_secrets_types(FILE *stream)
{
    for (unsigned i = 0; i < G_N_ELEMENTS(secrets_types); i++) {
        fprintf(stream, "    %s\n", secrets_types[i].str);
    }
}

static uint32_t
lookup_secrets_type(const char *type)
{
    for (unsigned i = 0; i < G_N_ELEMENTS(secrets_types); i++) {
        if (!strcmp(secrets_types[i].str, type)) {
            return secrets_types[i].id;
        }
    }
    return 0;
}

static void
validate_secrets_file(const char *filename, uint32_t secrets_type, const char *data)
{
    if (secrets_type == SECRETS_TYPE_TLS) {
        /*
         * A key log file is unlikely going to look like either:
         * - a PEM-encoded private key file.
         * - a BER-encoded PKCS #12 file ("PFX file"). (Look for a Constructed
         *   SEQUENCE tag, e.g. bytes 0x30 which happens to be ASCII '0'.)
         */
        if (g_str_has_prefix(data, "-----BEGIN ") || data[0] == 0x30) {
            fprintf(stderr,
                    "editcap: Warning: \"%s\" is not a key log file, but an unsupported private key file. Decryption will not work.\n",
                    filename);
        }
    }
}

static int
framenum_compare(const void *a, const void *b, void *user_data _U_)
{
    const uint64_t *frame_a = (const uint64_t*)a;
    const uint64_t *frame_b = (const uint64_t*)b;
    if (*frame_a < *frame_b)
        return -1;

    if (*frame_a > *frame_b)
        return 1;

    return 0;
}

static wtap_dumper *
editcap_dump_open(const char *filename, const wtap_dump_params *params,
                  GArray *idbs_seen, int *err, char **err_info,
                  ws_compression_type compression_type)
{
    wtap_dumper *pdh;

    if (strcmp(filename, "-") == 0) {
        /* Write to the standard output. */
        pdh = wtap_dump_open_stdout(out_file_type_subtype, compression_type,
                                    params, err, err_info);
    } else {
        pdh = wtap_dump_open(filename, out_file_type_subtype, compression_type,
                             params, err, err_info);
    }
    if (pdh == NULL)
        return NULL;

    /*
     * If the output file supports identifying the interfaces on which
     * packets arrive, add all the IDBs we've seen so far.
     *
     * That mean that the abstract interface provided by libwiretap
     * involves WTAP_BLOCK_IF_ID_AND_INFO blocks.
     */
    if (wtap_file_type_subtype_supports_block(wtap_dump_file_type_subtype(pdh),
                                              WTAP_BLOCK_IF_ID_AND_INFO) != BLOCK_NOT_SUPPORTED) {
        for (unsigned i = 0; i < idbs_seen->len; i++) {
            wtap_block_t if_data = g_array_index(idbs_seen, wtap_block_t, i);
            wtap_block_t if_data_copy;

            /*
             * Make a copy of this IDB, so that we can change the
             * encapsulation type without trashing the original.
             */
            if_data_copy = wtap_block_make_copy(if_data);

            /*
             * If an encapsulation type was specified, override the
             * encapsulation type of the interface.
             */
            if (out_frame_type != -2) {
                wtapng_if_descr_mandatory_t *if_mand;

                if_mand = (wtapng_if_descr_mandatory_t *)wtap_block_get_mandatory_data(if_data_copy);
                if_mand->wtap_encap = out_frame_type;
            }

            /*
             * Add this possibly-modified IDB to the file to which
             * we're currently writing.
             */
            if (!wtap_dump_add_idb(pdh, if_data_copy, err, err_info)) {
                int close_err;
                char *close_err_info;

                wtap_dump_close(pdh, NULL, &close_err, &close_err_info);
                g_free(close_err_info);
                wtap_block_unref(if_data_copy);
                return NULL;
            }

            /*
             * Release the copy - wtap_dump_add_idb() makes its own copy.
             */
            wtap_block_unref(if_data_copy);
        }
    }

    return pdh;
}

static bool
process_new_idbs(wtap *wth, wtap_dumper *pdh, GArray *idbs_seen,
                 int *err, char **err_info)
{
    wtap_block_t if_data;

    while ((if_data = wtap_get_next_interface_description(wth)) != NULL) {
        /*
         * Only add interface blocks if the output file supports (meaning
         * *requires*) them.
         *
         * That mean that the abstract interface provided by libwiretap
         * involves WTAP_BLOCK_IF_ID_AND_INFO blocks.
         */
        if (pdh != NULL && wtap_file_type_subtype_supports_block(wtap_dump_file_type_subtype(pdh),
                                                  WTAP_BLOCK_IF_ID_AND_INFO) != BLOCK_NOT_SUPPORTED) {
            wtap_block_t if_data_copy;

            /*
             * Make a copy of this IDB, so that we can change the
             * encapsulation type without trashing the original.
             */
            if_data_copy = wtap_block_make_copy(if_data);

            /*
             * If an encapsulation type was specified, override the
             * encapsulation type of the interface.
             */
            if (out_frame_type != -2) {
                wtapng_if_descr_mandatory_t *if_mand;

                if_mand = (wtapng_if_descr_mandatory_t *)wtap_block_get_mandatory_data(if_data_copy);
                if_mand->wtap_encap = out_frame_type;
            }

            /*
             * Add this possibly-modified IDB to the file to which
             * we're currently writing.
             */
            if (!wtap_dump_add_idb(pdh, if_data_copy, err, err_info)) {
                wtap_block_unref(if_data_copy);
                return false;
            }

            /*
             * Release the copy - wtap_dump_add_idb() makes its own copy.
             */
            wtap_block_unref(if_data_copy);

            /*
             * Also add an unmodified copy to the set of IDBs we've seen,
             * in case we start writing to another file (which would be
             * of the same type as the current file, and thus will also
             * require interface IDs).
             */
            if_data_copy = wtap_block_make_copy(if_data);
            g_array_append_val(idbs_seen, if_data_copy);
        }
    }
    return true;
}

static int
extract_secrets(wtap *wth, char* filename, int *err, char **err_info)
{
    wtap_rec                     read_rec;
    int64_t       offset;
    char         *fprefix            = NULL;
    char         *fsuffix            = NULL;

    /* Read all of the packets in turn */
    wtap_rec_init(&read_rec, DEFAULT_INIT_BUFFER_SIZE_2048);
    while (wtap_read(wth, &read_rec, err, err_info, &offset)) {
        /* Do we want to respect the max packet number on the command line?
         * Probably more confusing than it's worth, because a user might
         * not know if a DSB is at the end of the file.
         */
    }
    wtap_rec_cleanup(&read_rec);

    wtapng_dsb_mandatory_t *dsb;
    if (strcmp(filename, "-") == 0) {
        /* Sure. Why not. */
        for (unsigned dsb_num = 0; dsb_num < wtap_file_get_num_dsbs(wth); ++dsb_num) {
            dsb = (wtapng_dsb_mandatory_t *)wtap_block_get_mandatory_data(wtap_file_get_dsb(wth, dsb_num));
            if (verbose) {
                fprintf(stderr, "Writing secrets type \"%s\" (0x%08x) to standard out.\n",
                        secrets_type_description(dsb->secrets_type), dsb->secrets_type);
            }
            if (fwrite(dsb->secrets_data, 1, dsb->secrets_len, stdout) != dsb->secrets_len) {
                return WRITE_ERROR;
            }
        }
    } else if (wtap_file_get_num_dsbs(wth) == 1) {
        dsb = (wtapng_dsb_mandatory_t *)wtap_block_get_mandatory_data(wtap_file_get_dsb(wth, 0));
        if (verbose) {
            fprintf(stderr, "Writing secrets type \"%s\" (0x%08x) to \"%s\".\n",
                    secrets_type_description(dsb->secrets_type), dsb->secrets_type,
                    filename);
        }
        if (!write_file_binary_mode(filename, dsb->secrets_data, dsb->secrets_len)) {
            return WRITE_ERROR;
        }
    } else {
        /* We have more than one DSB, so write multiple files. While for some
         * types, we could combine the information from different DSBs together
         * (and most of those are text-based, so we'd want to write in text
         * mode so that the line endings are uniform (which makes testing
         * harder), we don't know that for every type.
         */
        if (!fileset_extract_prefix_suffix(filename, &fprefix, &fsuffix, NULL)) {
            return CANT_EXTRACT_PREFIX;
        }
        char *extract_filename;
        for (unsigned dsb_num = 0; dsb_num < wtap_file_get_num_dsbs(wth); ++dsb_num) {
            dsb = (wtapng_dsb_mandatory_t *)wtap_block_get_mandatory_data(wtap_file_get_dsb(wth, dsb_num));
            extract_filename = fileset_get_filename_by_pattern(dsb_num, NULL, fprefix, fsuffix);
            if (verbose) {
                fprintf(stderr, "Writing secrets type \"%s\" (0x%08x) to \"%s\".\n",
                        secrets_type_description(dsb->secrets_type), dsb->secrets_type,
                        extract_filename);
            }
            if (!write_file_binary_mode(extract_filename, dsb->secrets_data, dsb->secrets_len)) {
                /* write_file_binary_mode already reports failures */
                g_free(extract_filename);
                g_free(fprefix);
                g_free(fsuffix);

                return WRITE_ERROR;
            }
            g_free(extract_filename);
        }
        g_free(fprefix);
        g_free(fsuffix);
    }
    return EXIT_SUCCESS;
}

int
main(int argc, char *argv[])
{
    char         *configuration_init_error;
    wtap         *wth = NULL;
    int           i, read_err, write_err;
    char         *read_err_info, *write_err_info;
    int           opt;

#define LONGOPT_NO_VLAN                  LONGOPT_BASE_APPLICATION+1
#define LONGOPT_SKIP_RADIOTAP_HEADER     LONGOPT_BASE_APPLICATION+2
#define LONGOPT_SEED                     LONGOPT_BASE_APPLICATION+3
#define LONGOPT_INJECT_SECRETS           LONGOPT_BASE_APPLICATION+4
#define LONGOPT_DISCARD_ALL_SECRETS      LONGOPT_BASE_APPLICATION+5
#define LONGOPT_CAPTURE_COMMENT          LONGOPT_BASE_APPLICATION+6
#define LONGOPT_DISCARD_CAPTURE_COMMENT  LONGOPT_BASE_APPLICATION+7
#define LONGOPT_SET_UNUSED               LONGOPT_BASE_APPLICATION+8
#define LONGOPT_DISCARD_PACKET_COMMENTS  LONGOPT_BASE_APPLICATION+9
#define LONGOPT_PRESERVE_PACKET_COMMENTS LONGOPT_BASE_APPLICATION+10
#define LONGOPT_EXTRACT_SECRETS          LONGOPT_BASE_APPLICATION+11
#define LONGOPT_COMPRESS                 LONGOPT_BASE_APPLICATION+12
#define LONGOPT_SCTP_SPLIT               LONGOPT_BASE_APPLICATION+13
#define LONGOPT_DISCARD_NAME_RESOLUTION  LONGOPT_BASE_APPLICATION+14
#define LONGOPT_DISCARD_PROCESS_INFO     LONGOPT_BASE_APPLICATION+15

    static const struct ws_option long_options[] = {
        {"novlan", ws_no_argument, NULL, LONGOPT_NO_VLAN},
        {"skip-radiotap-header", ws_no_argument, NULL, LONGOPT_SKIP_RADIOTAP_HEADER},
        {"seed", ws_required_argument, NULL, LONGOPT_SEED},
        {"inject-secrets", ws_required_argument, NULL, LONGOPT_INJECT_SECRETS},
        {"discard-all-secrets", ws_no_argument, NULL, LONGOPT_DISCARD_ALL_SECRETS},
        {"discard-name-resolution", ws_no_argument, NULL, LONGOPT_DISCARD_NAME_RESOLUTION},
        {"discard-process-info", ws_no_argument, NULL, LONGOPT_DISCARD_PROCESS_INFO},
        {"help", ws_no_argument, NULL, 'h'},
        {"version", ws_no_argument, NULL, 'v'},
        {"capture-comment", ws_required_argument, NULL, LONGOPT_CAPTURE_COMMENT},
        {"discard-capture-comment", ws_no_argument, NULL, LONGOPT_DISCARD_CAPTURE_COMMENT},
        {"set-unused", ws_no_argument, NULL, LONGOPT_SET_UNUSED},
        {"discard-packet-comments", ws_no_argument, NULL, LONGOPT_DISCARD_PACKET_COMMENTS},
        {"preserve-packet-comments", ws_no_argument, NULL, LONGOPT_PRESERVE_PACKET_COMMENTS},
        {"extract-secrets", ws_no_argument, NULL, LONGOPT_EXTRACT_SECRETS},
        {"compress", ws_required_argument, NULL, LONGOPT_COMPRESS},
        {"sctp-split", ws_no_argument, NULL, LONGOPT_SCTP_SPLIT},
        LONGOPT_WSLOG
        {0, 0, 0, 0 }
    };

#define OPTSTRING "a:A:B:c:C:dD:E:F:hi:I:Lo:rR:s:S:t:T:vVw:"
    static const char optstring[] = OPTSTRING;

    char         *p;
    uint32_t      snaplen            = 0; /* No limit               */
    chop_t        chop               = {0, 0, 0, 0, 0, 0}; /* No chop */
    bool          adjlen             = false;
    wtap_dumper  *pdh                = NULL;
    GArray       *idbs_seen          = NULL;
    uint64_t      count              = 1;
    uint64_t      duplicate_count    = 0;
    int64_t       data_offset;
    uint64_t      read_count         = 0;
    uint64_t      split_packet_count = 0;
    uint64_t      written_count      = 0;
    char         *filename           = NULL;
    bool          ts_okay;
    nstime_t      secs_per_block     = NSTIME_INIT_UNSET;
    int           block_cnt          = 0;
    nstime_t      block_next         = NSTIME_INIT_UNSET;
    char         *fprefix            = NULL;
    char         *fsuffix            = NULL;
    uint32_t      change_offset      = 0;
    uint64_t      max_packet_number  = 0;
    GArray       *dsb_types          = NULL;
    GPtrArray    *dsb_filenames      = NULL;
    wtap_rec                     read_rec;
    wtap_dump_params             params = WTAP_DUMP_PARAMS_INIT;
    char                        *shb_user_appl;
    int                          ret = EXIT_SUCCESS;
    bool                         valid_seed = false;
    unsigned int                 seed = 0;
    bool                         edit_option_specified = false;
    ws_compression_type compression_type   = WS_FILE_UNKNOWN_COMPRESSION;
    bool                         sctp_split = false;
    const struct file_extension_info* file_extensions;
    unsigned num_extensions;

    /* Set the program name. */
    g_set_prgname("editcap");

    cmdarg_err_init(stderr_cmdarg_err, stderr_cmdarg_err_cont);
    memset(&read_rec, 0, sizeof read_rec);

    /* Initialize log handler early so we can have proper logging during startup. */
    ws_log_init(vcmdarg_err, "Editcap Debug Console");

    /* Early logging command-line initialization. */
    ws_log_parse_args(&argc, argv, optstring, long_options, vcmdarg_err, WS_EXIT_INVALID_OPTION);

    ws_noisy("Finished log init and parsing command line log arguments");

#ifdef _WIN32
    create_app_running_mutex();
#endif /* _WIN32 */

    /*
     * Get credential information for later use.
     */
    init_process_policies();

    /*
     * Attempt to get the pathname of the directory containing the
     * executable file.
     */
    configuration_init_error = configuration_init(argv[0], "wireshark");
    if (configuration_init_error != NULL) {
        cmdarg_err("Can't get pathname of directory containing the editcap program: %s.",
                configuration_init_error);
        g_free(configuration_init_error);
    }

    /* Initialize the version information. */
    ws_init_version_info("Editcap", NULL, application_get_vcs_version_info, NULL, NULL);

    init_report_failure_message("editcap");

    application_file_extensions(&file_extensions, &num_extensions);
    wtap_init(true, application_configuration_environment_prefix(), file_extensions, num_extensions);


    /* Process the options */
    while ((opt = ws_getopt_long(argc, argv, optstring, long_options, NULL)) != -1) {
        if (opt != LONGOPT_EXTRACT_SECRETS && opt != 'V') {
            edit_option_specified = true;
        }
        switch (opt) {
        case LONGOPT_NO_VLAN:
        {
            rem_vlan = true;
            break;
        }

        case LONGOPT_SKIP_RADIOTAP_HEADER:
        {
            skip_radiotap = true;
            break;
        }

        case LONGOPT_SEED:
        {
            if (sscanf(ws_optarg, "%u", &seed) != 1) {
                cmdarg_err("\"%s\" isn't a valid seed", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            valid_seed = true;
            break;
        }

        case LONGOPT_INJECT_SECRETS:
        {
            uint32_t secrets_type_id = 0;
            const char *secrets_filename = NULL;
            if (strcmp("help", ws_optarg) == 0) {
                list_secrets_types(stdout);
                goto clean_exit;
            }
            char **splitted = g_strsplit(ws_optarg, ",", 2);
            if (splitted[0] && splitted[0][0] != '\0') {
                secrets_type_id = lookup_secrets_type(splitted[0]);
                if (secrets_type_id == 0) {
                    cmdarg_err("\"%s\" isn't a valid secrets type", splitted[0]);
                    g_strfreev(splitted);
                    ret = WS_EXIT_INVALID_OPTION;
                    goto clean_exit;
                }
                secrets_filename = splitted[1];
                if (secrets_filename == NULL || secrets_filename[0] == '\0') {
                    cmdarg_err("no secrets file name was specified for --inject-secrets");
                    g_strfreev(splitted);
                    ret = WS_EXIT_INVALID_OPTION;
                    goto clean_exit;
                }
            } else {
                cmdarg_err("no secrets type was specified for --inject-secrets");
                g_strfreev(splitted);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            if (!dsb_filenames) {
                dsb_types = g_array_new(FALSE, FALSE, sizeof(uint32_t));
                dsb_filenames = g_ptr_array_new_with_free_func(g_free);
            }
            g_array_append_val(dsb_types, secrets_type_id);
            g_ptr_array_add(dsb_filenames, g_strdup(secrets_filename));
            g_strfreev(splitted);
            break;
        }

        case LONGOPT_DISCARD_ALL_SECRETS:
        {
            discard_all_secrets = true;
            break;
        }

        case LONGOPT_DISCARD_NAME_RESOLUTION:
        {
            discard_name_resolution = true;
            break;
        }

        case LONGOPT_DISCARD_PROCESS_INFO:
        {
            discard_process_info = true;
            break;
        }

        case LONGOPT_CAPTURE_COMMENT:
        {
            /*
             * Make sure this would fit in a pcapng option.
             *
             * XXX - 65535 is the maximum size for an option in pcapng;
             * what if another capture file format supports larger
             * comments?
             */
            if (strlen(ws_optarg) > 65535) {
                /* It doesn't fit.  Tell the user and give up. */
                cmdarg_err("Capture comment %u is too large to save in a capture file.",
                           capture_comments->len + 1);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }

            /* pcapng supports multiple comments, so support them here too.
             */
            if (!capture_comments) {
                capture_comments = g_ptr_array_new_with_free_func(g_free);
            }
            g_ptr_array_add(capture_comments, g_strdup(ws_optarg));
            break;
        }

        case LONGOPT_DISCARD_CAPTURE_COMMENT:
        {
            discard_cap_comments = true;
            break;
        }

        case LONGOPT_SET_UNUSED:
        {
            set_unused = true;
            break;
        }

        case LONGOPT_DISCARD_PACKET_COMMENTS:
        {
            discard_pkt_comments = true;
            break;
        }

        case LONGOPT_PRESERVE_PACKET_COMMENTS:
        {
            preserve_pkt_comments = true;
            break;
        }

        case LONGOPT_EXTRACT_SECRETS:
        {
            do_extract_secrets = true;
            /* XXX - Would it make sense to specify what types of secrets
             * to extract (or any)?
             */
            break;
        }

        case LONGOPT_COMPRESS:
        {
            compression_type = ws_name_to_compression_type(ws_optarg);
            if (compression_type == WS_FILE_UNKNOWN_COMPRESSION) {
                cmdarg_err("\"%s\" isn't a valid output compression mode",
                            ws_optarg);
                list_output_compression_types();
                goto clean_exit;
            }
            break;
        }

        case LONGOPT_SCTP_SPLIT:
            sctp_split = true;
            break;

        case 'a':
        {
            uint64_t frame_number;
            int string_start_index = 0;

            if ((sscanf(ws_optarg, "%" SCNu64 ":%n", &frame_number, &string_start_index) < 1) || (string_start_index == 0)) {
                cmdarg_err("\"%s\" isn't a valid <frame>:<comment>", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }

            /*
             * Make sure this would fit in a pcapng option.
             *
             * XXX - 65535 is the maximum size for an option in pcapng;
             * what if another capture file format supports larger
             * comments?
             */
            if (strlen(ws_optarg+string_start_index) > 65535) {
                /* It doesn't fit.  Tell the user and give up. */
                cmdarg_err("A comment for frame %" PRIu64 " is too large to save in a capture file.",
                           frame_number);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }

            /* Lazily create the table */
            if (!frames_user_comments) {
                frames_user_comments = g_tree_new_full(framenum_compare, NULL, g_free, g_free);
            }

            /* Insert this entry (framenum -> comment) */
            uint64_t *frame_p = g_new(uint64_t, 1);
            *frame_p = frame_number;
            g_tree_replace(frames_user_comments, frame_p, g_strdup(ws_optarg+string_start_index));
            break;
        }

        case 'A':
        case 'B':
        {
            nstime_t in_time;

            check_startstop = true;
            if ((NULL != iso8601_to_nstime(&in_time, ws_optarg, ISO8601_DATETIME)) || (NULL != unix_epoch_to_nstime(&in_time, ws_optarg))) {
                if (opt == 'A') {
                    nstime_copy(&starttime, &in_time);
                    have_starttime = true;
                } else {
                    nstime_copy(&stoptime, &in_time);
                    have_stoptime = true;
                }
                break;
            }
            else {
                cmdarg_err("\"%s\" isn't a valid date and time", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
        }

        case 'c':
            if (!get_nonzero_uint64(ws_optarg, "packet count", &split_packet_count)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'C':
        {
            int choplen = 0, chopoff = 0;

            switch (sscanf(ws_optarg, "%d:%d", &chopoff, &choplen)) {
            case 1: /* only the chop length was specified */
                choplen = chopoff;
                chopoff = 0;
                break;

            case 2: /* both an offset and chop length was specified */
                break;

            default:
                cmdarg_err("\"%s\" isn't a valid chop length or offset:length", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
                break;
            }

            if (choplen > 0) {
                chop.len_begin += choplen;
                if (chopoff > 0)
                    chop.off_begin_pos += chopoff;
                else
                    chop.off_begin_neg += chopoff;
            } else if (choplen < 0) {
                chop.len_end += choplen;
                if (chopoff > 0)
                    chop.off_end_pos += chopoff;
                else
                    chop.off_end_neg += chopoff;
            }
            break;
        }

        case 'd':
            dup_detect = true;
            dup_detect_by_time = false;
            dup_window = DEFAULT_DUP_DEPTH;
            break;

        case 'D':
            dup_detect = true;
            dup_detect_by_time = false;
            if (!get_uint32(ws_optarg, "duplicate window", &dup_window)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            if (dup_window > MAX_DUP_DEPTH) {
                cmdarg_err("\"%d\" duplicate window value must be between 0 and %d inclusive.",
                        dup_window, MAX_DUP_DEPTH);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'E':
            err_prob = g_ascii_strtod(ws_optarg, &p);
            if (p == ws_optarg || err_prob < 0.0 || err_prob > 1.0) {
                cmdarg_err("probability \"%s\" must be between 0.0 and 1.0", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'F':
            out_file_type_subtype = wtap_name_to_file_type_subtype(ws_optarg);
            if (out_file_type_subtype < 0) {
                cmdarg_err("\"%s\" isn't a valid capture file type\n", ws_optarg);
                list_capture_types(stderr);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'h':
            show_help_header("Edit and/or translate the format of capture files.");
            print_usage(stdout);
            goto clean_exit;
            break;

        case 'i': /* break capture file based on time interval */
        {
            double spb;
            if (!get_positive_double(ws_optarg, "time interval", &spb)) {
              ret = WS_EXIT_INVALID_OPTION;
              goto clean_exit;
            }
            if (spb == 0.0) {
              cmdarg_err("The specified interval is zero");
              ret = WS_EXIT_INVALID_OPTION;
              goto clean_exit;
            }

            double spb_int, spb_frac;
            spb_frac = modf(spb, &spb_int);
            secs_per_block.secs = (time_t) spb_int;
            secs_per_block.nsecs = (int) (WS_NSECS_PER_SEC * spb_frac);
        }
            break;

        case 'I': /* ignored_bytes at the beginning of the frame for duplications removal */
            if (!get_uint32(ws_optarg, "number of bytes to ignore", &ignored_bytes)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'L':
            adjlen = true;
            break;

        case 'o':
            if (!get_uint32(ws_optarg, "change offset", &change_offset)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'r':
            if (keep_em) {
                cmdarg_err("-r was specified twice");
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            keep_em = true;
            break;

        case 'R':
        {
            uint64_t frame_number;
            int string_start_index = 0;
            nstime_t in_time;

            if ((sscanf(ws_optarg, "%" SCNu64 ":%n", &frame_number, &string_start_index) < 1) || (string_start_index == 0)) {
                cmdarg_err("\"%s\" isn't a valid <frame>:<date-time>", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }

            if ((NULL != iso8601_to_nstime(&in_time, ws_optarg+string_start_index, ISO8601_DATETIME)) || (NULL != unix_epoch_to_nstime(&in_time, ws_optarg+string_start_index))) {
                ;
            }
            else {
                cmdarg_err("\"%s\" isn't a valid date and time", ws_optarg+string_start_index);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }

            /* Lazily create the table */
            if (!frames_replace_timestamp) {
                frames_replace_timestamp = g_tree_new_full(framenum_compare, NULL, g_free, g_free);
            }

            /* Insert this entry (framenum -> timestamp as a string)
             *
             * XXX: We currently choose to use a copy of the timestamp as
             * a string over an nstime_t so that the exact string used for
             * the timestamp can be reported in any stderr messages later.
             */
            uint64_t *frame_p = g_new(uint64_t, 1);
            *frame_p = frame_number;
            g_tree_replace(frames_replace_timestamp, frame_p, g_strdup(ws_optarg+string_start_index));
            break;
        }

        case 's':
            if (!get_nonzero_uint32(ws_optarg, "snapshot length", &snaplen)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'S':
            if (!set_strict_time_adj(ws_optarg)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            do_strict_time_adjustment = true;
            break;

        case 't':
            if (!set_time_adjustment(ws_optarg)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'T':
            out_frame_type = wtap_name_to_encap(ws_optarg);
            if (out_frame_type < 0) {
                cmdarg_err("\"%s\" isn't a valid encapsulation type\n", ws_optarg);
                list_encap_types(stderr);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }

            /*
             * If the new link-layer type requires a pseudo-header
             * when writing a capture, don't allow this, as the
             * incoming pseudo-header will almost certainly be wrong.
             */
            if (wtap_encap_uses_pseudo_header_when_writing(out_frame_type)) {
                cmdarg_err("The \"%s\" encapsulation type isn't supported for -T", ws_optarg);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case 'V':
            if (verbose) {
                cmdarg_err("-V was specified twice");
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            verbose = true;
            break;

        case 'v':
            show_version();
            goto clean_exit;
            break;

        case 'w':
            dup_detect = false;
            dup_detect_by_time = true;
            dup_window = MAX_DUP_DEPTH;
            if (!set_rel_time(ws_optarg)) {
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            break;

        case '?':              /* Bad options - print usage */
        default:
            /* wslog arguments are okay */
            if (ws_log_is_wslog_arg(opt))
                break;

            switch(ws_optopt) {
            case'F':
                list_capture_types(stdout);
                break;
            case'T':
                list_encap_types(stdout);
                break;
            case LONGOPT_COMPRESS:
                    list_output_compression_types();
                    break;
            default:
                print_usage(stderr);
                ret = WS_EXIT_INVALID_OPTION;
                break;
            }
            goto clean_exit;
            break;
        }
    } /* processing command-line options */

#ifdef DEBUG
    fprintf(stderr, "Optind = %i, argc = %i\n", ws_optind, argc);
#endif

    if ((argc - ws_optind) < 2) {
        print_usage(stderr);
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }

    if (out_file_type_subtype == WTAP_FILE_TYPE_SUBTYPE_UNKNOWN) {
      /* default to pcapng   */
      out_file_type_subtype = wtap_pcapng_file_type_subtype();
    }

    if (split_packet_count != 0 || !nstime_is_unset(&secs_per_block)) {
        if (!fileset_extract_prefix_suffix(argv[ws_optind+1], &fprefix, &fsuffix, &compression_type)) {
            ret = CANT_EXTRACT_PREFIX;
            goto clean_exit;
        }
    } else if (compression_type == WS_FILE_UNKNOWN_COMPRESSION) {
        /* An explicitly specified compression type overrides filename
         * magic. (Should we allow specifying "no" compression with, e.g.
         * a ".gz" extension?) */
        const char *sfx = strrchr(argv[ws_optind+1], '.');
        if (sfx) {
            compression_type = ws_extension_to_compression_type(sfx + 1);
        }
    }

    if (compression_type == WS_FILE_UNKNOWN_COMPRESSION) {
        compression_type = WS_FILE_UNCOMPRESSED;
    }

    if (!ws_can_write_compression_type(compression_type)) {
        cmdarg_err("Output files can't be written as %s",
                ws_compression_type_description(compression_type));
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }

    if (compression_type != WS_FILE_UNCOMPRESSED && !wtap_dump_can_compress(out_file_type_subtype)) {
        cmdarg_err("The file format %s can't be written to output compressed format",
            wtap_file_type_subtype_name(out_file_type_subtype));
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }

    if (err_prob >= 0.0) {
        if (!valid_seed) {
            seed = (unsigned int) (time(NULL) + ws_getpid());
        }
        if (verbose) {
            fprintf(stderr, "Using seed %u\n", seed);
        }
        srand(seed);
    }

    if (have_starttime && have_stoptime &&
        nstime_cmp(&starttime, &stoptime) > 0) {
        cmdarg_err("start time is after the stop time");
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }

    if (split_packet_count != 0 && !nstime_is_unset(&secs_per_block)) {
        cmdarg_err("can't split on both packet count and time interval");
        cmdarg_err_cont("at the same time");
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }

    wth = wtap_open_offline(argv[ws_optind], WTAP_TYPE_AUTO, &read_err, &read_err_info, false, application_configuration_environment_prefix());

    if (!wth) {
        report_cfile_open_failure(argv[ws_optind], read_err, read_err_info);
        ret = WS_EXIT_INVALID_FILE;
        goto clean_exit;
    }

    if (verbose) {
        fprintf(stderr, "File %s is a %s capture file.\n", argv[ws_optind],
                wtap_file_type_subtype_description(wtap_file_type_subtype(wth)));
    }

    if (skip_radiotap) {
        if (ignored_bytes != 0) {
            cmdarg_err("can't skip radiotap headers and %d byte(s)", ignored_bytes);
            cmdarg_err_cont("at the start of packet at the same time");
            ret = WS_EXIT_INVALID_OPTION;
            goto clean_exit;
        }

        if (wtap_file_encap(wth) != WTAP_ENCAP_IEEE_802_11_RADIOTAP) {
            cmdarg_err("can't skip radiotap header because input file has non-radiotap packets");
            if (wtap_file_encap(wth) == WTAP_ENCAP_PER_PACKET) {
                cmdarg_err_cont("expected '%s', not all packets are necessarily that type",
                        wtap_encap_description(WTAP_ENCAP_IEEE_802_11_RADIOTAP));
            } else {
                cmdarg_err_cont("expected '%s', packets are '%s'",
                        wtap_encap_description(WTAP_ENCAP_IEEE_802_11_RADIOTAP),
                        wtap_encap_description(wtap_file_encap(wth)));
            }
            ret = WS_EXIT_INVALID_OPTION;
            goto clean_exit;
        }
    }

    if (do_extract_secrets) {
        if (edit_option_specified) {
            cmdarg_err("can't extract secrets and use other options at the same time");
            ret = WS_EXIT_INVALID_OPTION;
            goto clean_exit;
        }
        if (compression_type != WS_FILE_UNCOMPRESSED) {
            cmdarg_err("compression isn't supported for extracting secrets");
            ret = WS_EXIT_INVALID_OPTION;
            goto clean_exit;
        }
        ret = extract_secrets(wth, argv[ws_optind+1], &read_err, &read_err_info);

        if (read_err != 0) {
            /* Print a message noting that the read failed somewhere along the
             * line. */
            report_cfile_read_failure(argv[ws_optind], read_err, read_err_info);
        }
        goto clean_exit;
    }

    wtap_dump_params_init_no_idbs(&params, wth);

    /*
     * Discard any secrets we read in while opening the file.
     */
    if (discard_all_secrets) {
        wtap_dump_params_discard_decryption_secrets(&params);
    }

    if (discard_name_resolution) {
        wtap_dump_params_discard_name_resolution(&params);
    }

    if (discard_process_info) {
        wtap_dump_params_discard_process_info(&params);
    }

    /*
     * Discard capture file comments.
     */
    if (discard_cap_comments) {
        for (unsigned b = 0; b < params.shb_hdrs->len; b++) {
            wtap_block_t shb = g_array_index(params.shb_hdrs, wtap_block_t, b);
            while (WTAP_OPTTYPE_SUCCESS == wtap_block_remove_nth_option_instance(shb, OPT_COMMENT, 0)) {
                ;
            }
        }
    }

    /*
     * Add new capture file comments.
     */
    if (capture_comments != NULL) {
        for (unsigned b = 0; b < params.shb_hdrs->len; b++) {
            wtap_block_t shb = g_array_index(params.shb_hdrs, wtap_block_t, b);
            for (unsigned c = 0; c < capture_comments->len; c++) {
                char *comment = (char *)g_ptr_array_index(capture_comments, c);
                wtap_block_add_string_option(shb, OPT_COMMENT, comment, strlen(comment));
            }
        }
    }

    if (dsb_filenames) {
        for (unsigned k = 0; k < dsb_filenames->len; k++) {
            uint32_t secrets_type_id = g_array_index(dsb_types, uint32_t, k);
            const char *secrets_filename = (const char *)g_ptr_array_index(dsb_filenames, k);
            char *data;
            size_t data_len;
            wtap_block_t block;
            wtapng_dsb_mandatory_t *dsb;
            GError *err = NULL;

            if (!g_file_get_contents(secrets_filename, &data, &data_len, &err)) {
                cmdarg_err("\"%s\" could not be read: %s", secrets_filename, err->message);
                g_clear_error(&err);
                ret = WS_EXIT_INVALID_OPTION;
                goto clean_exit;
            }
            if (data_len == 0) {
                cmdarg_err("\"%s\" is an empty file, ignoring", secrets_filename);
                g_free(data);
                continue;
            }
            if (data_len >= INT_MAX) {
                cmdarg_err("\"%s\" is too large, ignoring", secrets_filename);
                g_free(data);
                continue;
            }

            /* Warn for badly formatted files, but proceed anyway. */
            validate_secrets_file(secrets_filename, secrets_type_id, data);

            block = wtap_block_create(WTAP_BLOCK_DECRYPTION_SECRETS);
            dsb = (wtapng_dsb_mandatory_t *)wtap_block_get_mandatory_data(block);
            dsb->secrets_type = secrets_type_id;
            dsb->secrets_len = (unsigned)data_len;
            dsb->secrets_data = (uint8_t*)data;
            if (params.dsbs_initial == NULL) {
                params.dsbs_initial = g_array_new(FALSE, FALSE, sizeof(wtap_block_t));
            }
            g_array_append_val(params.dsbs_initial, block);
        }
    }

    /*
     * If an encapsulation type was specified, override the encapsulation
     * type of the input file.
     */
    if (out_frame_type != -2)
        params.encap = out_frame_type;

    /*
     * If a snapshot length was specified, and it's less than the snapshot
     * length of the input file, override the snapshot length of the input
     * file.
     */
    if (snaplen != 0 && snaplen < wtap_snapshot_length(wth))
        params.snaplen = snaplen;

    /*
     * Now process the arguments following the input and output file
     * names, if any; they specify packets to include/exclude.
     */
    for (i = ws_optind + 2; i < argc; i++)
        if (add_selection(argv[i], &max_packet_number) == false)
            break;

    if (keep_em && max_selected == 0) {
        cmdarg_err("must specify packets to keep when using -r");
        ret = WS_EXIT_INVALID_OPTION;
        goto clean_exit;
    }

    if (!keep_em)
        max_packet_number = UINT64_MAX;

    if (dup_detect || dup_detect_by_time) {
        for (unsigned u = 0; u < dup_window; u++) {
            memset(&fd_hash[u].digest, 0, 16);
            fd_hash[u].len = 0;
            nstime_set_unset(&fd_hash[u].frame_time);
        }
    }

    /* Set up an array of all IDBs seen */
    idbs_seen = g_array_new(FALSE, FALSE, sizeof(wtap_block_t));

    /* Read all of the packets in turn */
    wtap_rec_init(&read_rec, DEFAULT_INIT_BUFFER_SIZE_2048);
    while (wtap_read(wth, &read_rec, &read_err, &read_err_info, &data_offset)) {
        /*
         * XXX - what about non-packet records in the file after this?
         * NRBs, DSBs, and ISBs are now written when wtap_dump_close() calls
         * pcapng_dump_finish(), and we handle IDBs below, but what about
         * custom blocks?
         */
        if (max_packet_number <= read_count)
            break;

        read_count++;

        /*
         * Remember the time stamp as it was read, to name split files
         * after it even if the time stamp is adjusted before writing.
         */
        const bool orig_has_ts = (read_rec.presence_flags & WTAP_HAS_TS) != 0;
        const nstime_t orig_ts = read_rec.ts;

        /* Extra actions for the first packet */
        if (read_count == 1) {
            if (split_packet_count != 0 || !nstime_is_unset(&secs_per_block)) {
                filename = fileset_get_filename_by_pattern(block_cnt++,
                                                           (read_rec.presence_flags & WTAP_HAS_TS) ? &read_rec.ts : NULL,
                                                           fprefix, fsuffix);
            } else {
                filename = g_strdup(argv[ws_optind+1]);
            }
            ws_assert(filename);

            /* If we don't have an application name add one */
            if (wtap_block_get_string_option_value(g_array_index(params.shb_hdrs, wtap_block_t, 0), OPT_SHB_USERAPPL, &shb_user_appl) != WTAP_OPTTYPE_SUCCESS) {
                wtap_block_add_string_option_format(g_array_index(params.shb_hdrs, wtap_block_t, 0), OPT_SHB_USERAPPL, "%s", get_appname_and_version());
            }

            pdh = editcap_dump_open(filename, &params, idbs_seen, &write_err,
                                    &write_err_info, compression_type);

            if (pdh == NULL) {
                report_cfile_dump_open_failure(filename,
                                               write_err, write_err_info,
                                               out_file_type_subtype);
                ret = WS_EXIT_INVALID_FILE;
                goto clean_exit;
            }
        } /* first packet only handling */

        /*
         * Process whatever IDBs we haven't seen yet.
         */
        if (!process_new_idbs(wth, pdh, idbs_seen, &write_err, &write_err_info)) {
            report_cfile_write_failure(argv[ws_optind], filename,
                                       write_err, write_err_info,
                                       read_count,
                                       out_file_type_subtype);
            ret = DUMP_ERROR;

            /*
             * Close the dump file, but don't report an error
             * or set the exit code, as we've already reported
             * an error.
             */
            wtap_dump_close(pdh, NULL, &write_err, &write_err_info);
            goto clean_exit;
        }

        /*
         * Not all packets have time stamps. Only process the time
         * stamp if we have one.
         */
        if (read_rec.presence_flags & WTAP_HAS_TS) {
            if (!nstime_is_unset(&secs_per_block)) {
                if (nstime_is_unset(&block_next)) {
                    block_next = read_rec.ts;
                    nstime_add(&block_next, &secs_per_block);
                }
                while (nstime_cmp(&read_rec.ts, &block_next) > 0) { /* time for the next file */

                    /* We presumably want to write the DSBs from files given
                     * on the command line to every file.
                     */
                    wtap_block_array_ref(params.dsbs_initial);
                    if (!wtap_dump_close(pdh, NULL, &write_err, &write_err_info)) {
                        report_cfile_close_failure(filename, write_err,
                                                   write_err_info);
                        ret = WRITE_ERROR;
                        goto clean_exit;
                    }
                    g_free(filename);
                    /* Use the interval start time for the filename. */
                    filename = fileset_get_filename_by_pattern(block_cnt++, &block_next, fprefix, fsuffix);
                    ws_assert(filename);
                    nstime_add(&block_next, &secs_per_block); /* reset for next interval */

                    if (verbose)
                        fprintf(stderr, "Continuing writing in file %s\n", filename);

                    pdh = editcap_dump_open(filename, &params, idbs_seen,
                                            &write_err, &write_err_info, compression_type);

                    if (pdh == NULL) {
                        report_cfile_dump_open_failure(filename,
                                                       write_err,
                                                       write_err_info,
                                                       out_file_type_subtype);
                        ret = WS_EXIT_INVALID_FILE;
                        goto clean_exit;
                    }
                }
            }
        }  /* time stamp handling */

        if (check_startstop) {
            ts_okay = false;
            /*
             * Is the packet in the selected timeframe?
             * If the packet has no time stamp, the answer is "no".
             */
            if (read_rec.presence_flags & WTAP_HAS_TS) {
                if (have_starttime && have_stoptime) {
                    ts_okay = nstime_cmp(&read_rec.ts, &starttime) >= 0 &&
                              nstime_cmp(&read_rec.ts, &stoptime) < 0;
                } else if (have_starttime) {
                    ts_okay = nstime_cmp(&read_rec.ts, &starttime) >= 0;
                } else if (have_stoptime) {
                    ts_okay = nstime_cmp(&read_rec.ts, &stoptime) < 0;
                }
            }
        } else {
            /*
             * No selected timeframe, so all packets are "in the
             * selected timeframe".
             */
            ts_okay = true;
        }

        if (ts_okay && ((!selected(count) && !keep_em)
                        || (selected(count) && keep_em))) {
            /* Write the record, possibly after modifying it. */

            if (verbose && !dup_detect && !dup_detect_by_time)
                fprintf(stderr, "Packet: %" PRIu64 "\n", count);

            if (read_rec.presence_flags & WTAP_HAS_TS) {
                /* Do we adjust timestamps to ensure strict chronological
                 * order? */
                if (do_strict_time_adjustment) {
                    if (previous_time.secs || previous_time.nsecs) {
                        if (!strict_time_adj.is_negative) {
                            nstime_t current;
                            nstime_t delta;

                            current = read_rec.ts;

                            nstime_delta(&delta, &current, &previous_time);

                            if (delta.secs < 0 || delta.nsecs < 0) {
                                /*
                                 * A negative delta indicates that the current packet
                                 * has an absolute timestamp less than the previous packet
                                 * that it is being compared to.  This is NOT a normal
                                 * situation since trace files usually have packets in
                                 * chronological order (oldest to newest).
                                 */
                                /* fprintf(stderr, "++out of order, need to adjust this packet!\n"); */
                                read_rec.ts.secs = previous_time.secs + strict_time_adj.tv.secs;
                                read_rec.ts.nsecs = previous_time.nsecs;
                                if (read_rec.ts.nsecs + strict_time_adj.tv.nsecs >= ONE_BILLION) {
                                    /* carry */
                                    read_rec.ts.secs++;
                                    read_rec.ts.nsecs += strict_time_adj.tv.nsecs - ONE_BILLION;
                                } else {
                                    read_rec.ts.nsecs += strict_time_adj.tv.nsecs;
                                }
                            }
                        } else {
                            /*
                             * A negative strict time adjustment is requested.
                             * Unconditionally set each timestamp to previous
                             * packet's timestamp plus delta.
                             */
                            read_rec.ts.secs = previous_time.secs + strict_time_adj.tv.secs;
                            read_rec.ts.nsecs = previous_time.nsecs;
                            if (read_rec.ts.nsecs + strict_time_adj.tv.nsecs >= ONE_BILLION) {
                                /* carry */
                                read_rec.ts.secs++;
                                read_rec.ts.nsecs += strict_time_adj.tv.nsecs - ONE_BILLION;
                            } else {
                                read_rec.ts.nsecs += strict_time_adj.tv.nsecs;
                            }
                        }
                    }
                    previous_time = read_rec.ts;
                }

                if (time_adj.tv.secs != 0) {
                    if (time_adj.is_negative)
                        read_rec.ts.secs -= time_adj.tv.secs;
                    else
                        read_rec.ts.secs += time_adj.tv.secs;
                }

                if (time_adj.tv.nsecs != 0) {
                    if (time_adj.is_negative) { /* subtract */
                        if (read_rec.ts.nsecs < time_adj.tv.nsecs) { /* borrow */
                            read_rec.ts.secs--;
                            read_rec.ts.nsecs += ONE_BILLION;
                        }
                        read_rec.ts.nsecs -= time_adj.tv.nsecs;
                    } else {                  /* add */
                        if (read_rec.ts.nsecs + time_adj.tv.nsecs >= ONE_BILLION) {
                            /* carry */
                            read_rec.ts.secs++;
                            read_rec.ts.nsecs += time_adj.tv.nsecs - ONE_BILLION;
                        } else {
                            read_rec.ts.nsecs += time_adj.tv.nsecs;
                        }
                    }
                }
            } /* time stamp adjustment */

            if (read_rec.rec_type == REC_TYPE_PACKET) {
                if (snaplen != 0) {
                    /* Limit capture length to snaplen */
                    if (read_rec.rec_header.packet_header.caplen > snaplen) {
                        read_rec.rec_header.packet_header.caplen = snaplen;
                    }
                    /* If -L, also set reported length to snaplen */
                    if (adjlen && read_rec.rec_header.packet_header.len > snaplen) {
                        read_rec.rec_header.packet_header.len = snaplen;
                    }
                }

                /*
                 * If an encapsulation type was specified, override the
                 * encapsulation type of the packet.
                 */
                if (out_frame_type != -2) {
                    read_rec.rec_header.packet_header.pkt_encap = out_frame_type;
                }

                /*
                 * CHOP
                 */
                handle_chopping(chop, &read_rec, adjlen);

                /* set unused info */
                if (set_unused) {
                    /* set unused bytes to zero so that duplicates check ignores unused bytes */
                    set_unused_info(&read_rec);
                }

                /* remove vlan info */
                /* XXX - Should this adjust reported length if adjlen is set? */
                if (rem_vlan) {
                    remove_vlan_info(&read_rec);
                }

                /* suppress duplicates by packet window */
                if (dup_detect) {
                    if (is_duplicate(&read_rec)) {
                        if (verbose) {
                            fprintf(stderr, "Skipped: %" PRIu64 ", Len: %u, MD5 Hash: ",
                                    count,
                                    read_rec.rec_header.packet_header.caplen);
                            for (i = 0; i < 16; i++)
                                fprintf(stderr, "%02x",
                                        (unsigned char)fd_hash[cur_dup_entry].digest[i]);
                            fprintf(stderr, "\n");
                        }
                        duplicate_count++;
                        count++;
                        continue;
                    } else {
                        if (verbose) {
                            fprintf(stderr, "Packet: %" PRIu64 ", Len: %u, MD5 Hash: ",
                                    count,
                                    read_rec.rec_header.packet_header.caplen);
                            for (i = 0; i < 16; i++)
                                fprintf(stderr, "%02x",
                                        (unsigned char)fd_hash[cur_dup_entry].digest[i]);
                            fprintf(stderr, "\n");
                        }
                    }
                } /* suppression of duplicates */

                if (read_rec.presence_flags & WTAP_HAS_TS) {
                    /* suppress duplicates by time window */
                    if (dup_detect_by_time) {
                        nstime_t current;

                        current.secs  = read_rec.ts.secs;
                        current.nsecs = read_rec.ts.nsecs;

                        if (is_duplicate_rel_time(&read_rec, &current)) {
                            if (verbose) {
                                fprintf(stderr, "Skipped: %" PRIu64 ", Len: %u, MD5 Hash: ",
                                        count,
                                        read_rec.rec_header.packet_header.caplen);
                                for (i = 0; i < 16; i++)
                                    fprintf(stderr, "%02x",
                                            (unsigned char)fd_hash[cur_dup_entry].digest[i]);
                                fprintf(stderr, "\n");
                            }
                            duplicate_count++;
                            count++;
                            continue;
                        } else {
                            if (verbose) {
                                fprintf(stderr, "Packet: %" PRIu64 ", Len: %u, MD5 Hash: ",
                                        count,
                                        read_rec.rec_header.packet_header.caplen);
                                for (i = 0; i < 16; i++)
                                    fprintf(stderr, "%02x",
                                            (unsigned char)fd_hash[cur_dup_entry].digest[i]);
                                fprintf(stderr, "\n");
                            }
                        }
                    }
                } /* suppress duplicates by time window */
            }

            /*
             * Start a new file only when there is a packet that is about to
             * be written to it.  Doing this earlier, before the packet has
             * been checked against the selection, time range and duplicate
             * filters, would create an empty output file for every skipped
             * packet that follows a full file.
             */
            if (split_packet_count != 0) {
                /* time for the next file? */
                if (written_count > 0 && (written_count % split_packet_count) == 0) {

                    /* We presumably want to write the DSBs from files given
                     * on the command line to every file.
                     */
                    wtap_block_array_ref(params.dsbs_initial);
                    if (!wtap_dump_close(pdh, NULL, &write_err, &write_err_info)) {
                        report_cfile_close_failure(filename, write_err,
                                                   write_err_info);
                        ret = WRITE_ERROR;
                        goto clean_exit;
                    }

                    g_free(filename);
                    filename = fileset_get_filename_by_pattern(block_cnt++,
                                                               orig_has_ts ? &orig_ts : NULL,
                                                               fprefix, fsuffix);
                    ws_assert(filename);

                    if (verbose)
                        fprintf(stderr, "Continuing writing in file %s\n", filename);

                    pdh = editcap_dump_open(filename, &params, idbs_seen,
                                            &write_err, &write_err_info, compression_type);
                    if (pdh == NULL) {
                        report_cfile_dump_open_failure(filename,
                                                       write_err, write_err_info,
                                                       out_file_type_subtype);
                        ret = WS_EXIT_INVALID_FILE;
                        goto clean_exit;
                    }
                }
            } /* split packet handling */

            /* Random error mutation */
            if (err_prob > 0.0) {
                mutate_packet_data(&read_rec, change_offset, count);
            } /* random error mutation */

            /* Discard all packet comments when writing */
            if (discard_pkt_comments) {
                while (WTAP_OPTTYPE_SUCCESS == wtap_block_remove_nth_option_instance(read_rec.block, OPT_COMMENT, 0)) {
                    read_rec.block_was_modified = true;
                }
            }

            /*
             * Discard the process information of the packet when writing:
             * the standard option, and the Darwin ones that refer to a
             * process, as the blocks they refer to are being discarded.
             */
            if (discard_process_info && read_rec.block != NULL) {
                /* The standard option can appear several times, the Darwin ones once. */
                while (WTAP_OPTTYPE_SUCCESS == wtap_block_remove_nth_option_instance(read_rec.block, OPT_PKT_PROCIDTHRDID, 0)) {
                    read_rec.block_was_modified = true;
                }
                if (WTAP_OPTTYPE_SUCCESS == wtap_block_remove_option(read_rec.block, OPT_PKT_DARWIN_PIB_ID)) {
                    read_rec.block_was_modified = true;
                }
                if (WTAP_OPTTYPE_SUCCESS == wtap_block_remove_option(read_rec.block, OPT_PKT_DARWIN_EFFECTIVE_PIB_ID)) {
                    read_rec.block_was_modified = true;
                }
            }

            /* Find a packet comment we may need to write */
            if (frames_user_comments) {
                const char *comment =
                    (const char*)g_tree_lookup(frames_user_comments, &read_count);
                if (comment != NULL) {

                    if(!preserve_pkt_comments) {
                        /* Erase any existing comments before adding the new one */
                        while (WTAP_OPTTYPE_SUCCESS == wtap_block_remove_nth_option_instance(read_rec.block, OPT_COMMENT, 0)) {
                            read_rec.block_was_modified = true;
                        }
                    }

                    wtap_block_add_string_option(read_rec.block, OPT_COMMENT, comment, strlen(comment));
                    read_rec.block_was_modified = true;
                } else {
                    read_rec.block_was_modified = false;
                }
            }

            /* Replace Timestamp */
            if (frames_replace_timestamp) {
                const char *timestamp_string = (const char*)g_tree_lookup(frames_replace_timestamp, &read_count);

                if (timestamp_string != NULL) {
                    if(verbose) {
                        fprintf(stderr, "New timestamp for packet %" PRIu64 ": %s\n", read_count, timestamp_string);
                    }

                    nstime_t new_time;

                    if ((NULL != iso8601_to_nstime(&new_time, timestamp_string, ISO8601_DATETIME)) || (NULL != unix_epoch_to_nstime(&new_time, timestamp_string))) {
                        read_rec.ts.secs = new_time.secs;
                        read_rec.ts.nsecs = new_time.nsecs;
                    }
                    else {
                        fprintf(stderr, "Couldn't use replacement timestamp \"%s\" for packet %" PRIu64 "\n", timestamp_string, read_count);
                    }
                }
            } /* replace timestamp */

            if (discard_all_secrets) {
                /*
                 * Discard any secrets we've read since the last packet
                 * we wrote.
                 */
                wtap_dump_discard_decryption_secrets(pdh);
            }

            /* Attempt to dump out current frame to the output file */
            if (sctp_split) {
                int split_count = sctp_split_and_write(pdh, &read_rec, &write_err, &write_err_info, read_count);
                if (split_count == -1) {
                    report_cfile_write_failure(argv[ws_optind], filename,
                                               write_err, write_err_info,
                                               read_count,
                                               out_file_type_subtype);
                    ret = DUMP_ERROR;
                    wtap_dump_close(pdh, NULL, &write_err, &write_err_info);
                    goto clean_exit;
                }
                if (split_count > 0) {
                    written_count += split_count;
                } else {
                    /* Not an SCTP packet, write as-is */
                    if (!wtap_dump(pdh, &read_rec, &write_err, &write_err_info)) {
                        report_cfile_write_failure(argv[ws_optind], filename,
                                                   write_err, write_err_info,
                                                   read_count,
                                                   out_file_type_subtype);
                        ret = DUMP_ERROR;
                        wtap_dump_close(pdh, NULL, &write_err, &write_err_info);
                        goto clean_exit;
                    }
                    written_count++;
                }
            } else if (!wtap_dump(pdh, &read_rec, &write_err, &write_err_info)) {
                report_cfile_write_failure(argv[ws_optind], filename,
                                           write_err, write_err_info,
                                           read_count,
                                           out_file_type_subtype);
                ret = DUMP_ERROR;

                /*
                 * Close the dump file, but don't report an error
                 * or set the exit code, as we've already reported
                 * an error.
                 */
                wtap_dump_close(pdh, NULL, &write_err, &write_err_info);
                goto clean_exit;
            }
            written_count++;
        }
        count++;
    }

    if (verbose)
        fprintf(stderr, "Total selected: %" PRIu64 "\n", written_count);

    if (read_err != 0) {
        /* Print a message noting that the read failed somewhere along the
         * line. */
        report_cfile_read_failure(argv[ws_optind], read_err, read_err_info);
    }

    if (!pdh) {
        /* No valid packets found, open the outfile so we can write an
         * empty header */
        g_free (filename);
        filename = g_strdup(argv[ws_optind+1]);

        pdh = editcap_dump_open(filename, &params, idbs_seen, &write_err,
                                &write_err_info, compression_type);
        if (pdh == NULL) {
            report_cfile_dump_open_failure(filename,
                                           write_err, write_err_info,
                                           out_file_type_subtype);
            ret = WS_EXIT_INVALID_FILE;
            goto clean_exit;
        }
    }

    /*
     * Process whatever IDBs we haven't seen yet.
     */
    if (!process_new_idbs(wth, pdh, idbs_seen, &write_err, &write_err_info)) {
        report_cfile_write_failure(argv[ws_optind], filename,
                                   write_err, write_err_info,
                                   read_count,
                                   out_file_type_subtype);
        ret = DUMP_ERROR;

        /*
         * Close the dump file, but don't report an error
         * or set the exit code, as we've already reported
         * an error.
         */
        wtap_dump_close(pdh, NULL, &write_err, &write_err_info);
        goto clean_exit;
    }

    if (!wtap_dump_close(pdh, NULL, &write_err, &write_err_info)) {
        report_cfile_close_failure(filename, write_err, write_err_info);
        ret = WRITE_ERROR;
        goto clean_exit;
    }

    if (dup_detect) {
        fprintf(stderr, "%" PRIu64 " packet%s seen, %" PRIu64 " packet%s skipped with duplicate window of %i packets.\n",
                count - 1, plurality(count - 1, "", "s"), duplicate_count,
                plurality(duplicate_count, "", "s"), dup_window);
    } else if (dup_detect_by_time) {
        fprintf(stderr, "%" PRIu64 " packet%s seen, %" PRIu64 " packet%s skipped with duplicate time window equal to or less than %ld.%09ld seconds.\n",
                count - 1, plurality(count - 1, "", "s"), duplicate_count,
                plurality(duplicate_count, "", "s"),
                (long)relative_time_window.secs,
                (long int)relative_time_window.nsecs);
    }

clean_exit:
    g_free(fprefix);
    g_free(fsuffix);

    if (filename) {
        g_free(filename);
    }
    if (frames_user_comments) {
        g_tree_destroy(frames_user_comments);
    }
    if (frames_replace_timestamp) {
        g_tree_destroy(frames_replace_timestamp);
    }
    if (dsb_filenames) {
        g_array_free(dsb_types, TRUE);
        g_ptr_array_free(dsb_filenames, TRUE);
    }
    if (idbs_seen != NULL) {
        for (unsigned b = 0; b < idbs_seen->len; b++) {
            wtap_block_t if_data = g_array_index(idbs_seen, wtap_block_t, b);
            wtap_block_unref(if_data);
        }
        g_array_free(idbs_seen, TRUE);
    }
    g_free(params.idb_inf);
    wtap_dump_params_cleanup(&params);
    if (wth != NULL)
        wtap_close(wth);
    wtap_rec_cleanup(&read_rec);
    wtap_cleanup();
    free_progdirs();
    if (capture_comments != NULL) {
        g_ptr_array_free(capture_comments, TRUE);
        capture_comments = NULL;
    }
    return ret;
}

/* Skip meta-information read from file to return offset of real
 * protocol data */
static unsigned
find_dct2000_real_data(const uint8_t *buf)
{
    unsigned n = 0;

    for (n = 0; buf[n] != '\0'; n++);   /* Context name */
    n++;
    n++;                                /* Context port number */
    for (; buf[n] != '\0'; n++);        /* Timestamp */
    n++;
    for (; buf[n] != '\0'; n++);        /* Protocol name */
    n++;
    for (; buf[n] != '\0'; n++);        /* Variant number (as string) */
    n++;
    for (; buf[n] != '\0'; n++);        /* Outhdr (as string) */
    n++;
    n += 2;                             /* Direction & encap */

    return n;
}

/*
 * We support up to 2 chopping regions in a single pass: one specified by the
 * positive chop length, and one by the negative chop length.
 */
static void
handle_chopping(chop_t chop, wtap_rec *rec, bool adjlen)
{
    wtap_packet_header *phdr = &rec->rec_header.packet_header;

    /* If we're not chopping anything from one side, then the offset for that
     * side is meaningless. */
    if (chop.len_begin == 0)
        chop.off_begin_pos = chop.off_begin_neg = 0;
    if (chop.len_end == 0)
        chop.off_end_pos = chop.off_end_neg = 0;

    if (chop.off_begin_neg < 0) {
        chop.off_begin_pos += phdr->caplen + chop.off_begin_neg;
        chop.off_begin_neg = 0;
    }
    if (chop.off_end_pos > 0) {
        chop.off_end_neg += chop.off_end_pos - phdr->caplen;
        chop.off_end_pos = 0;
    }

    /* If we've crossed chopping regions, swap them */
    if (chop.len_begin && chop.len_end) {
        if (chop.off_begin_pos > ((int)phdr->caplen + chop.off_end_neg)) {
            int tmp_len, tmp_off;

            tmp_off = phdr->caplen + chop.off_end_neg + chop.len_end;
            tmp_len = -chop.len_end;

            chop.off_end_neg = chop.len_begin + chop.off_begin_pos - phdr->caplen;
            chop.len_end = -chop.len_begin;

            chop.len_begin = tmp_len;
            chop.off_begin_pos = tmp_off;
        }
    }

    /* Make sure we don't chop off more than we have available */
    if (phdr->caplen < (uint32_t)(chop.off_begin_pos - chop.off_end_neg)) {
        chop.len_begin = 0;
        chop.len_end = 0;
    }
    if ((uint32_t)(chop.len_begin - chop.len_end) >
        (phdr->caplen - (uint32_t)(chop.off_begin_pos - chop.off_end_neg))) {
        chop.len_begin = phdr->caplen - (chop.off_begin_pos - chop.off_end_neg);
        chop.len_end = 0;
    }

    /* Handle chopping from the beginning.  Note that if a beginning offset
     * was specified, we need to keep that piece */
    if (chop.len_begin > 0) {
        if (chop.off_begin_pos > 0) {
            uint8_t *buf = ws_buffer_start_ptr(&rec->data);

            memmove(buf + chop.off_begin_pos,
                    buf + chop.off_begin_pos + chop.len_begin,
                    phdr->caplen - (chop.off_begin_pos + chop.len_begin));
        } else {
            ws_buffer_remove_start(&rec->data, chop.len_begin);
        }
        phdr->caplen -= chop.len_begin;

        if (adjlen) {
            if (phdr->len > (uint32_t)chop.len_begin)
                phdr->len -= chop.len_begin;
            else
                phdr->len = 0;
        }
     }

    /* Handle chopping from the end.  Note that if an ending offset was
     * specified, we need to keep that piece */
    if (chop.len_end < 0) {
        if (chop.off_end_neg < 0) {
            uint8_t *buf = ws_buffer_start_ptr(&rec->data);

            memmove(buf + (int)phdr->caplen + (chop.len_end + chop.off_end_neg),
                    buf + (int)phdr->caplen + chop.off_end_neg,
                    -chop.off_end_neg);
        }
        phdr->caplen += chop.len_end;

        if (adjlen) {
            if (((signed int) phdr->len + chop.len_end) > 0)
                phdr->len += chop.len_end;
            else
                phdr->len = 0;
        }
    }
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
