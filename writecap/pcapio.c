/* pcapio.c
 * Our own private code for writing libpcap files when capturing.
 *
 * We have these because we want a way to open a stream for output given
 * only a file descriptor.  libpcap 0.9[.x] has "pcap_dump_fopen()", which
 * provides that, but
 *
 *      1) earlier versions of libpcap doesn't have it
 *
 * and
 *
 *      2) WinPcap/Npcap don't have it, because a file descriptor opened
 *         by code built for one version of the MSVC++ C library
 *         can't be used by library routines built for another version
 *         (e.g., threaded vs. unthreaded).
 *
 * Libpcap's pcap_dump() also doesn't return any error indications.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * Derived from code in the Wiretap Library
 * Copyright (c) 1998 by Gilbert Ramirez <gram@alumni.rice.edu>
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif
#ifdef _WIN32
#include <windows.h>
#endif

#include <glib.h>

#include <wsutil/epochs.h>
#include <wsutil/file_util.h>
#include <wsutil/file_compressed.h>
#include <wsutil/ws_padding_to.h>

#include "pcapio.h"
#include <wiretap/file_wrappers.h>

/* Magic numbers in "libpcap" files.

   "libpcap" file records are written in the byte order of the host that
   writes them, and the reader is expected to fix this up.

   PCAP_MAGIC is the magic number, in host byte order; PCAP_SWAPPED_MAGIC
   is a byte-swapped version of that.

   PCAP_NSEC_MAGIC is for Ulf Lamping's modified "libpcap" format,
   which uses the same common file format as PCAP_MAGIC, but the
   timestamps are saved in nanosecond resolution instead of microseconds.
   PCAP_SWAPPED_NSEC_MAGIC is a byte-swapped version of that. */
#define PCAP_MAGIC                      0xa1b2c3d4
#define PCAP_SWAPPED_MAGIC              0xd4c3b2a1
#define PCAP_NSEC_MAGIC                 0xa1b23c4d
#define PCAP_SWAPPED_NSEC_MAGIC         0x4d3cb2a1

/* "libpcap" file header. */
struct pcap_hdr {
    uint32_t magic;          /* magic number */
    uint16_t version_major;  /* major version number */
    uint16_t version_minor;  /* minor version number */
    int32_t  thiszone;       /* GMT to local correction */
    uint32_t sigfigs;        /* accuracy of timestamps */
    uint32_t snaplen;        /* max length of captured packets, in octets */
    uint32_t network;        /* data link type */
};

/* "libpcap" record header. */
struct pcaprec_hdr {
    uint32_t ts_sec;         /* timestamp seconds */
    uint32_t ts_usec;        /* timestamp microseconds (nsecs for PCAP_NSEC_MAGIC) */
    uint32_t incl_len;       /* number of octets of packet saved in file */
    uint32_t orig_len;       /* actual length of packet */
};

/* Magic numbers in ".pcapng" files.
 *
 * .pcapng file records are written in the byte order of the host that
 * writes them, and the reader is expected to fix this up.
 * PCAPNG_MAGIC is the magic number, in host byte order;
 * PCAPNG_SWAPPED_MAGIC is a byte-swapped version of that.
 */
#define PCAPNG_MAGIC         0x1A2B3C4D
#define PCAPNG_SWAPPED_MAGIC 0x4D3C2B1A

/* Currently we are only supporting the initial version of
   the file format. */
#define PCAPNG_MAJOR_VERSION 1
#define PCAPNG_MINOR_VERSION 0

/* Section Header Block without options and trailing Block Total Length */
struct shb {
    uint32_t block_type;
    uint32_t block_total_length;
    uint32_t byte_order_magic;
    uint16_t major_version;
    uint16_t minor_version;
    uint64_t section_length;
};
#define SECTION_HEADER_BLOCK_TYPE 0x0A0D0D0A

/* Interface Description Block without options and trailing Block Total Length */
struct idb {
    uint32_t block_type;
    uint32_t block_total_length;
    uint16_t link_type;
    uint16_t reserved;
    uint32_t snap_len;
};
#define INTERFACE_DESCRIPTION_BLOCK_TYPE 0x00000001

/* Interface Statistics Block without actual packet, options, and trailing
   Block Total Length */
struct isb {
    uint32_t block_type;
    uint32_t block_total_length;
    uint32_t interface_id;
    uint32_t timestamp_high;
    uint32_t timestamp_low;
};
#define INTERFACE_STATISTICS_BLOCK_TYPE 0x00000005

/* Enhanced Packet Block without actual packet, options, and trailing
   Block Total Length */
struct epb {
    uint32_t block_type;
    uint32_t block_total_length;
    uint32_t interface_id;
    uint32_t timestamp_high;
    uint32_t timestamp_low;
    uint32_t captured_len;
    uint32_t packet_len;
};
#define ENHANCED_PACKET_BLOCK_TYPE 0x00000006

struct ws_option_tlv {
    uint16_t type;
    uint16_t value_length;
};
/* A Custom Block that may be copied, with the Wireshark Foundation's PEN. */
#define CUSTOM_BLOCK_TYPE 0x00000BAD
#define PEN_WIRESHARK     32622
#define WIRESHARK_CB_ENTRY_PROCESS_INFORMATION 3

#define OPT_ENDOFOPT      0
#define OPT_COMMENT       1
#define EPB_FLAGS         2
#define EPB_PROCESSID_THREADID 8
#define PIB_NAME          2
#define PIB_PATH          3
#define PIB_CMDLINE       4
#define PIB_PPID          5
#define PIB_UID           6
#define PIB_USER          7
#define PIB_STARTTIME     9
#define SHB_HARDWARE      2 /* currently not used */
#define SHB_OS            3
#define SHB_USERAPPL      4
#define IDB_NAME          2
#define IDB_DESCRIPTION   3
#define IDB_IF_SPEED      8
#define IDB_TSRESOL       9
#define IDB_FILTER       11
#define IDB_OS           12
#define IDB_HARDWARE     15
#define ISB_STARTTIME     2
#define ISB_ENDTIME       3
#define ISB_IFRECV        4
#define ISB_IFDROP        5
#define ISB_FILTERACCEPT  6
#define ISB_OSDROP        7
#define ISB_USRDELIV      8
#define ADD_PADDING(x) ((((x) + 3) >> 2) << 2)

/* Writing pcap files */

/* Write the file header to a dump file.
   Returns true on success, false on failure.
   Sets "*err" to an error code, or 0 for a short write, on failure*/
bool
libpcap_write_file_header(ws_cwstream* pfile, int linktype, unsigned snaplen, bool ts_nsecs, uint64_t *bytes_written, int *err)
{
    struct pcap_hdr file_hdr;

    file_hdr.magic = ts_nsecs ? PCAP_NSEC_MAGIC : PCAP_MAGIC;
    /* current "libpcap" format is 2.4 */
    file_hdr.version_major = 2;
    file_hdr.version_minor = 4;
    file_hdr.thiszone = 0;  /* presumably timezone offset, never used, not in the pcap I-D */
    file_hdr.sigfigs = 0;   /* presumably number of significant figures in the time stamp, never used, not in the pcap I-D */
    file_hdr.snaplen = snaplen;
    file_hdr.network = linktype;

    return ws_cwstream_write(pfile, (const uint8_t*)&file_hdr, sizeof(file_hdr), bytes_written, err);
}

/* Write a record for a packet to a dump file.
   Returns true on success, false on failure. */
bool
libpcap_write_packet(ws_cwstream* pfile,
                     time_t sec, uint32_t usec,
                     uint32_t caplen, uint32_t len,
                     const uint8_t *pd,
                     uint64_t *bytes_written, int *err)
{
    struct pcaprec_hdr rec_hdr;

    rec_hdr.ts_sec = (uint32_t)sec; /* Y2.038K issue in pcap format.... */
    rec_hdr.ts_usec = usec;
    rec_hdr.incl_len = caplen;
    rec_hdr.orig_len = len;
    if (!ws_cwstream_write(pfile, (const uint8_t*)&rec_hdr, sizeof(rec_hdr), bytes_written, err))
        return false;

    return ws_cwstream_write(pfile, pd, caplen, bytes_written, err);
}

/* Writing pcapng files */

static uint32_t
pcapng_count_string_option(const char *option_value)
{
    if ((option_value != NULL) && (strlen(option_value) > 0) && (strlen(option_value) < UINT16_MAX)) {
        /* There's a value to write; get its length */
        return (uint32_t)(sizeof(struct ws_option_tlv) +
                         (uint16_t)ADD_PADDING(strlen(option_value)));
    }
    return 0; /* nothing to write */
}

static bool
pcapng_write_string_option(ws_cwstream* pfile,
                           uint16_t option_type, const char *option_value,
                           uint64_t *bytes_written, int *err)
{
    size_t option_value_length;
    struct ws_option_tlv option;
    const uint32_t padding = 0;
    unsigned option_padding_length;

    if (option_value == NULL)
        return true; /* nothing to write */
    option_value_length = strlen(option_value);
    if ((option_value_length > 0) && (option_value_length < UINT16_MAX)) {
        /* something to write */
        option.type = option_type;
        option.value_length = (uint16_t)option_value_length;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)option_value, (int) option_value_length, bytes_written, err))
            return false;

        option_padding_length = WS_PADDING_TO_4(option_value_length);
        if (option_padding_length != 0) {
            if (!ws_cwstream_write(pfile, (const uint8_t*)&padding, option_padding_length, bytes_written, err))
                return false;
        }
    }
    return true;
}

/* Write a pre-formatted pcapng block directly to the output file */
bool
pcapng_write_block(ws_cwstream* pfile,
                   const uint8_t *data,
                   uint32_t length,
                   uint64_t *bytes_written,
                   int *err)
{
    uint32_t block_length, end_length;
    /* Check
     * - length and data are aligned to 4 bytes
     * - block_total_length field is the same at the start and end of the block
     *
     * The block_total_length is not checked against the provided length but
     * getting the trailing block_total_length from the length argument gives
     * us an implicit check of correctness without needing to do an endian swap
     */
    if (((length & 3) != 0) || (((intptr_t)data & 3) != 0)) {
        *err = EINVAL;
        return false;
    }
    block_length = *(const uint32_t *) (data+sizeof(uint32_t));
    end_length = *(const uint32_t *) (data+length-sizeof(uint32_t));
    if (block_length != end_length) {
        *err = EBADMSG;
        return false;
    }
    return ws_cwstream_write(pfile, data, length, bytes_written, err);
}

bool
pcapng_write_section_header_block(ws_cwstream* pfile,
                                  GPtrArray *comments,
                                  const char *hw,
                                  const char *os,
                                  const char *appname,
                                  uint64_t section_length,
                                  uint64_t *bytes_written,
                                  int *err)
{
    struct shb shb;
    struct ws_option_tlv option;
    uint32_t block_total_length;
    uint32_t options_length;

    /* Size of base header */
    block_total_length = sizeof(struct shb) + sizeof(uint32_t);
    options_length = 0;
    if (comments != NULL) {
        for (unsigned i = 0; i < comments->len; i++) {
            options_length += pcapng_count_string_option((char *)g_ptr_array_index(comments, i));
        }
    }
    options_length += pcapng_count_string_option(hw);
    options_length += pcapng_count_string_option(os);
    options_length += pcapng_count_string_option(appname);
    /* If we have options add size of end-of-options */
    if (options_length != 0) {
        options_length += (uint32_t)sizeof(struct ws_option_tlv);
    }
    block_total_length += options_length;

    /* write shb header */
    shb.block_type = SECTION_HEADER_BLOCK_TYPE;
    shb.block_total_length = block_total_length;
    shb.byte_order_magic = PCAPNG_MAGIC;
    shb.major_version = PCAPNG_MAJOR_VERSION;
    shb.minor_version = PCAPNG_MINOR_VERSION;
    shb.section_length = section_length;

    if (!ws_cwstream_write(pfile, (const uint8_t*)&shb, sizeof(struct shb), bytes_written, err))
        return false;

    if (comments != NULL) {
        for (unsigned i = 0; i < comments->len; i++) {
            if (!pcapng_write_string_option(pfile, OPT_COMMENT,
                                            (char *)g_ptr_array_index(comments, i),
                                            bytes_written, err))
                return false;
        }
    }
    if (!pcapng_write_string_option(pfile, SHB_HARDWARE, hw,
                                    bytes_written, err))
        return false;
    if (!pcapng_write_string_option(pfile, SHB_OS, os,
                                    bytes_written, err))
        return false;
    if (!pcapng_write_string_option(pfile, SHB_USERAPPL, appname,
                                    bytes_written, err))
        return false;
    if (options_length != 0) {
        /* write end of options */
        option.type = OPT_ENDOFOPT;
        option.value_length = 0;
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;
    }

    /* write the trailing block total length */
    return ws_cwstream_write(pfile, (const uint8_t*)&block_total_length, sizeof(uint32_t), bytes_written, err);
}

bool
pcapng_write_interface_description_block(ws_cwstream* pfile,
                                         const char *comment,  /* OPT_COMMENT        1 */
                                         const char *name,     /* IDB_NAME           2 */
                                         const char *descr,    /* IDB_DESCRIPTION    3 */
                                         const char *filter,   /* IDB_FILTER        11 */
                                         const char *os,       /* IDB_OS            12 */
                                         const char *hardware, /* IDB_HARDWARE      15 */
                                         int link_type,
                                         unsigned snap_len,
                                         uint64_t *bytes_written,
                                         uint64_t if_speed,     /* IDB_IF_SPEED       8 */
                                         uint8_t tsresol,       /* IDB_TSRESOL        9 */
                                         int *err)
{
    struct idb idb;
    struct ws_option_tlv option;
    uint32_t block_total_length;
    uint32_t options_length;
    const uint32_t padding = 0;
    unsigned option_padding_length;

    block_total_length = (uint32_t)(sizeof(struct idb) + sizeof(uint32_t));
    options_length = 0;
    /* 01 - OPT_COMMENT */
    options_length += pcapng_count_string_option(comment);

    /* 02 - IDB_NAME */
    options_length += pcapng_count_string_option(name);

    /* 03 - IDB_DESCRIPTION */
    options_length += pcapng_count_string_option(descr);

    /* 08 - IDB_IF_SPEED */
    if (if_speed != 0) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(uint64_t));
    }

    /* 09 - IDB_TSRESOL */
    if (tsresol != 0) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(struct ws_option_tlv));
    }

    /* 11 - IDB_FILTER */
    if ((filter != NULL) && (strlen(filter) > 0) && (strlen(filter) < UINT16_MAX - 1)) {
        /* No, this isn't a string, it has an extra type byte */
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    (uint16_t)(ADD_PADDING(strlen(filter)+ 1)));
    }

    /* 12 - IDB_OS */
    options_length += pcapng_count_string_option(os);

    /* 15 - IDB_HARDWARE */
    options_length += pcapng_count_string_option(hardware);

    /* If we have options add size of end-of-options */
    if (options_length != 0) {
        options_length += (uint32_t)sizeof(struct ws_option_tlv);
    }
    block_total_length += options_length;

    /* write block header */
    idb.block_type = INTERFACE_DESCRIPTION_BLOCK_TYPE;
    idb.block_total_length = block_total_length;
    idb.link_type = link_type;
    idb.reserved = 0;
    idb.snap_len = snap_len;
    if (!ws_cwstream_write(pfile, (const uint8_t*)&idb, sizeof(struct idb), bytes_written, err))
        return false;

    /* 01 - OPT_COMMENT - write comment string if applicable */
    if (!pcapng_write_string_option(pfile, OPT_COMMENT, comment,
                                    bytes_written, err))
        return false;

    /* 02 - IDB_NAME - write interface name string if applicable */
    if (!pcapng_write_string_option(pfile, IDB_NAME, name,
                                    bytes_written, err))
        return false;

    /* 03 - IDB_DESCRIPTION */
    /* write interface description string if applicable */
    if (!pcapng_write_string_option(pfile, IDB_DESCRIPTION, descr,
                                    bytes_written, err))
        return false;

    /* 08 - IDB_IF_SPEED */
    if (if_speed != 0) {
        option.type = IDB_IF_SPEED;
        option.value_length = sizeof(uint64_t);

        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&if_speed, sizeof(uint64_t), bytes_written, err))
            return false;
    }

    /* 09 - IDB_TSRESOL */
    if (tsresol != 0) {
        option.type = IDB_TSRESOL;
        option.value_length = sizeof(uint8_t);

        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&tsresol, sizeof(uint8_t), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&padding, 3, bytes_written, err))
            return false;
    }

    /* 11 - IDB_FILTER - write filter string if applicable
     * We write out the libpcap filter expression, not the
     * generated BPF code.
     */
    if ((filter != NULL) && (strlen(filter) > 0) && (strlen(filter) < UINT16_MAX - 1)) {
        option.type = IDB_FILTER;
        option.value_length = (uint16_t)(strlen(filter) + 1 );
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        /* The first byte of the Option Data keeps a code of the filter used, 0 = libpcap filter string */
        if (!ws_cwstream_write(pfile, (const uint8_t*)&padding, 1, bytes_written, err))
            return false;
        if (!ws_cwstream_write(pfile, (const uint8_t*)filter, (int) strlen(filter), bytes_written, err))
            return false;
        option_padding_length = WS_PADDING_TO_4(strlen(filter) + 1);
        if (option_padding_length != 0) {
            if (!ws_cwstream_write(pfile, (const uint8_t*)&padding, option_padding_length, bytes_written, err))
                return false;
        }
    }

    /* 12 - IDB_OS - write os string if applicable */
    if (!pcapng_write_string_option(pfile, IDB_OS, os,
                                    bytes_written, err))
        return false;

    /* 15 - IDB_HARDWARE - write hardware string if applicable */
    if (!pcapng_write_string_option(pfile, IDB_HARDWARE, hardware,
                                    bytes_written, err))
        return false;

    if (options_length != 0) {
        /* write end of options */
        option.type = OPT_ENDOFOPT;
        option.value_length = 0;
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;
    }

    /* write the trailing Block Total Length */
    return ws_cwstream_write(pfile, (const uint8_t*)&block_total_length, sizeof(uint32_t), bytes_written, err);
}

/* Write a record for a packet to a dump file.
   Returns true on success, false on failure. */
bool
pcapng_write_enhanced_packet_block(ws_cwstream* pfile,
                                   const char *comment,
                                   time_t sec, uint32_t usec,
                                   uint32_t caplen, uint32_t len,
                                   uint32_t interface_id,
                                   unsigned ts_mul,
                                   const uint8_t *pd,
                                   uint32_t flags,
                                   const uint32_t *process_ids,
                                   unsigned num_process_ids,
                                   uint64_t *bytes_written,
                                   int *err)
{
    struct epb epb;
    struct ws_option_tlv option;
    uint32_t block_total_length;
    uint64_t timestamp;
    uint32_t options_length;
    const uint32_t padding = 0;
    uint8_t buff[8];
    uint8_t i;
    uint8_t pad_len;

    block_total_length = (uint32_t)(sizeof(struct epb) +
                                    ADD_PADDING((size_t)caplen) +
                                    sizeof(uint32_t));
    options_length = 0;
    options_length += pcapng_count_string_option(comment);
    if (flags != 0) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(uint32_t));
    }
    if (process_ids == NULL)
        num_process_ids = 0;
    options_length += num_process_ids * (uint32_t)(sizeof(struct ws_option_tlv) +
                                                   2 * sizeof(uint32_t));
    /* If we have options add size of end-of-options */
    if (options_length != 0) {
        options_length += (uint32_t)sizeof(struct ws_option_tlv);
    }
    block_total_length += options_length;
    timestamp = (uint64_t)sec * ts_mul + (uint64_t)usec;
    epb.block_type = ENHANCED_PACKET_BLOCK_TYPE;
    epb.block_total_length = block_total_length;
    epb.interface_id = interface_id;
    epb.timestamp_high = (uint32_t)((timestamp>>32) & 0xffffffff);
    epb.timestamp_low = (uint32_t)(timestamp & 0xffffffff);
    epb.captured_len = caplen;
    epb.packet_len = len;
    if (!ws_cwstream_write(pfile, (const uint8_t*)&epb, sizeof(struct epb), bytes_written, err))
        return false;
    if (!ws_cwstream_write(pfile, pd, caplen, bytes_written, err))
        return false;
    /* Use more efficient write in case of no "extras" */
    pad_len = WS_PADDING_TO_4(caplen);
    /*
     * If we have no options to write, just write out the padding and
     * the block total length with one fwrite() call.
     */
    if(!comment && flags == 0 && options_length==0){
        /* Put padding in the buffer */
        for (i = 0; i < pad_len; i++) {
            buff[i] = 0;
        }
        /* Write the total length */
        memcpy(&buff[i], &block_total_length, sizeof(uint32_t));
        i += sizeof(uint32_t);
        return ws_cwstream_write(pfile, (const uint8_t*)&buff, i, bytes_written, err);
    }
    if (pad_len) {
        if (!ws_cwstream_write(pfile, (const uint8_t*)&padding, pad_len, bytes_written, err))
            return false;
    }
    if (!pcapng_write_string_option(pfile, OPT_COMMENT, comment,
                                    bytes_written, err))
        return false;
    if (flags != 0) {
        option.type = EPB_FLAGS;
        option.value_length = sizeof(uint32_t);
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;
        if (!ws_cwstream_write(pfile, (const uint8_t*)&flags, sizeof(uint32_t), bytes_written, err))
            return false;
    }
    for (unsigned n = 0; n < num_process_ids; n++) {
        /* The process ID, then the thread ID, which is not known. */
        const uint32_t procid_threadid[2] = { process_ids[n], 0 };

        option.type = EPB_PROCESSID_THREADID;
        option.value_length = sizeof procid_threadid;
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;
        if (!ws_cwstream_write(pfile, (const uint8_t*)procid_threadid, sizeof procid_threadid, bytes_written, err))
            return false;
    }
    if (options_length != 0) {
        /* write end of options */
        option.type = OPT_ENDOFOPT;
        option.value_length = 0;
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;
    }

    return ws_cwstream_write(pfile, (const uint8_t*)&block_total_length, sizeof(uint32_t), bytes_written, err);
}

/*
 * Append an option of a process information block body to the block being
 * built: everything in it is little-endian, and the value is padded to a
 * multiple of 4 bytes. Nothing is appended for an empty or oversized value.
 */
static void
pib_append_option(GByteArray *block, uint16_t type, const void *value, size_t length)
{
    struct ws_option_tlv option;
    static const uint8_t padding[4] = { 0, 0, 0, 0 };

    if (value == NULL || length == 0 || length > UINT16_MAX)
        return;
    option.type = GUINT16_TO_LE(type);
    option.value_length = GUINT16_TO_LE((uint16_t)length);
    g_byte_array_append(block, (const uint8_t*)&option, sizeof option);
    g_byte_array_append(block, (const uint8_t*)value, (unsigned)length);
    g_byte_array_append(block, padding, WS_PADDING_TO_4(length));
}

bool
pcapng_write_process_information_block(ws_cwstream* pfile,
                                       const ws_process_info_t *process,
                                       uint64_t *bytes_written,
                                       int *err)
{
    GByteArray *block;
    const uint32_t block_type = CUSTOM_BLOCK_TYPE;
    const uint32_t pen = PEN_WIRESHARK;
    uint32_t block_total_length, entry_type, entry_length, value32;
    uint64_t value64;
    unsigned entry_length_offset, entry_offset;
    struct ws_option_tlv option;
    bool successful;

    /*
     * The block header and the PEN are in the byte order of the section,
     * that is ours; the block entry type and length and the entry itself,
     * the body of a process information block, are little-endian.
     */
    block = g_byte_array_new();
    g_byte_array_append(block, (const uint8_t*)&block_type, sizeof block_type);
    g_byte_array_set_size(block, block->len + sizeof block_total_length);  /* filled in below */
    g_byte_array_append(block, (const uint8_t*)&pen, sizeof pen);
    entry_type = GUINT32_TO_LE(WIRESHARK_CB_ENTRY_PROCESS_INFORMATION);
    g_byte_array_append(block, (const uint8_t*)&entry_type, sizeof entry_type);
    entry_length_offset = block->len;
    g_byte_array_set_size(block, block->len + sizeof entry_length);         /* filled in below */

    entry_offset = block->len;
    value32 = GUINT32_TO_LE(process->pid);
    g_byte_array_append(block, (const uint8_t*)&value32, sizeof value32);
    pib_append_option(block, PIB_NAME, process->name,
                      process->name != NULL ? strlen(process->name) : 0);
    pib_append_option(block, PIB_PATH, process->path,
                      process->path != NULL ? strlen(process->path) : 0);
    pib_append_option(block, PIB_CMDLINE, process->cmdline, process->cmdline_len);
    if (process->has_ppid) {
        value32 = GUINT32_TO_LE(process->ppid);
        pib_append_option(block, PIB_PPID, &value32, sizeof value32);
    }
    if (process->has_uid) {
        value32 = GUINT32_TO_LE(process->uid);
        pib_append_option(block, PIB_UID, &value32, sizeof value32);
    }
    pib_append_option(block, PIB_USER, process->user,
                      process->user != NULL ? strlen(process->user) : 0);
    if (process->start_time_ns != 0) {
        value64 = GUINT64_TO_LE(process->start_time_ns);
        pib_append_option(block, PIB_STARTTIME, &value64, sizeof value64);
    }
    if (block->len > entry_offset + sizeof value32) {
        /* There are options; end them. */
        option.type = OPT_ENDOFOPT;
        option.value_length = 0;
        g_byte_array_append(block, (const uint8_t*)&option, sizeof option);
    }
    entry_length = GUINT32_TO_LE(block->len - entry_offset);
    memcpy(block->data + entry_length_offset, &entry_length, sizeof entry_length);

    block_total_length = block->len + (uint32_t)sizeof block_total_length;
    memcpy(block->data + sizeof block_type, &block_total_length, sizeof block_total_length);
    g_byte_array_append(block, (const uint8_t*)&block_total_length, sizeof block_total_length);

    successful = ws_cwstream_write(pfile, block->data, block->len, bytes_written, err);
    g_byte_array_free(block, TRUE);
    return successful;
}

bool
pcapng_write_interface_statistics_block(ws_cwstream* pfile,
                                        uint32_t interface_id,
                                        uint64_t *bytes_written,
                                        const char *comment,    /* OPT_COMMENT           1 */
                                        uint64_t isb_starttime, /* ISB_STARTTIME         2 */
                                        uint64_t isb_endtime,   /* ISB_ENDTIME           3 */
                                        uint64_t isb_ifrecv,    /* ISB_IFRECV            4 */
                                        uint64_t isb_ifdrop,    /* ISB_IFDROP            5 */
                                        int *err)
{
    struct isb isb;
#ifdef _WIN32
    FILETIME now;
#else
    struct timeval now;
#endif
    struct ws_option_tlv option;
    uint32_t block_total_length;
    uint32_t options_length;
    uint64_t timestamp;

#ifdef _WIN32
    /*
     * Current time, represented as 100-nanosecond intervals since
     * January 1, 1601, 00:00:00 UTC.
     *
     * I think DWORD might be signed, so cast both parts of "now"
     * to uint32_t so that the sign bit doesn't get treated specially.
     *
     * Windows 8 provides GetSystemTimePreciseAsFileTime which we
     * might want to use instead.
     */
    GetSystemTimeAsFileTime(&now);
    timestamp = (((uint64_t)(uint32_t)now.dwHighDateTime) << 32) +
                (uint32_t)now.dwLowDateTime;

    /*
     * Convert to same thing but as 1-microsecond, i.e. 1000-nanosecond,
     * intervals.
     */
    timestamp /= 10;

    /*
     * Subtract difference, in microseconds, between January 1, 1601
     * 00:00:00 UTC and January 1, 1970, 00:00:00 UTC.
     */
    timestamp -= EPOCH_DELTA_1601_01_01_00_00_00_UTC*1000000;
#else
    /*
     * Current time, represented as seconds and microseconds since
     * January 1, 1970, 00:00:00 UTC.
     */
    gettimeofday(&now, NULL);

    /*
     * Convert to delta in microseconds.
     */
    timestamp = (uint64_t)(now.tv_sec) * 1000000 +
                (uint64_t)(now.tv_usec);
#endif
    block_total_length = (uint32_t)(sizeof(struct isb) + sizeof(uint32_t));
    options_length = 0;
    if (isb_ifrecv != UINT64_MAX) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(uint64_t));
    }
    if (isb_ifdrop != UINT64_MAX) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(uint64_t));
    }
    /* OPT_COMMENT */
    options_length += pcapng_count_string_option(comment);
    if (isb_starttime !=0) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(uint64_t)); /* ISB_STARTTIME */
    }
    if (isb_endtime !=0) {
        options_length += (uint32_t)(sizeof(struct ws_option_tlv) +
                                    sizeof(uint64_t)); /* ISB_ENDTIME */
    }
    /* If we have options add size of end-of-options */
    if (options_length != 0) {
        options_length += (uint32_t)sizeof(struct ws_option_tlv);
    }
    block_total_length += options_length;

    isb.block_type = INTERFACE_STATISTICS_BLOCK_TYPE;
    isb.block_total_length = block_total_length;
    isb.interface_id = interface_id;
    isb.timestamp_high = (uint32_t)((timestamp>>32) & 0xffffffff);
    isb.timestamp_low = (uint32_t)(timestamp & 0xffffffff);
    if (!ws_cwstream_write(pfile, (const uint8_t*)&isb, sizeof(struct isb), bytes_written, err))
        return false;

    /* write comment string if applicable */
    if (!pcapng_write_string_option(pfile, OPT_COMMENT, comment,
                                    bytes_written, err))
        return false;

    if (isb_starttime !=0) {
        uint32_t high, low;

        option.type = ISB_STARTTIME;
        option.value_length = sizeof(uint64_t);
        high = (uint32_t)((isb_starttime>>32) & 0xffffffff);
        low = (uint32_t)(isb_starttime & 0xffffffff);
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&high, sizeof(uint32_t), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&low, sizeof(uint32_t), bytes_written, err))
            return false;
    }
    if (isb_endtime !=0) {
        uint32_t high, low;

        option.type = ISB_ENDTIME;
        option.value_length = sizeof(uint64_t);
        high = (uint32_t)((isb_endtime>>32) & 0xffffffff);
        low = (uint32_t)(isb_endtime & 0xffffffff);
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&high, sizeof(uint32_t), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&low, sizeof(uint32_t), bytes_written, err))
            return false;
    }
    if (isb_ifrecv != UINT64_MAX) {
        option.type = ISB_IFRECV;
        option.value_length = sizeof(uint64_t);
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&isb_ifrecv, sizeof(uint64_t), bytes_written, err))
            return false;
    }
    if (isb_ifdrop != UINT64_MAX) {
        option.type = ISB_IFDROP;
        option.value_length = sizeof(uint64_t);
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;

        if (!ws_cwstream_write(pfile, (const uint8_t*)&isb_ifdrop, sizeof(uint64_t), bytes_written, err))
            return false;
    }
    if (options_length != 0) {
        /* write end of options */
        option.type = OPT_ENDOFOPT;
        option.value_length = 0;
        if (!ws_cwstream_write(pfile, (const uint8_t*)&option, sizeof(struct ws_option_tlv), bytes_written, err))
            return false;
    }

    return ws_cwstream_write(pfile, (const uint8_t*)&block_total_length, sizeof(uint32_t), bytes_written, err);
}
