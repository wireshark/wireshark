/** @file
 *
 * Support for Kismet custom pcapng blocks and options
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 2001 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <string.h>

#include <glib.h>

#include "wtap_module.h"
#include "file_wrappers.h"
#include "wtap_opttypes.h"
#include "pcapng.h"
#include "pcapng_module.h"
#include "pcapng-kismet-custom.h"

#include <wsutil/bits_count_ones.h>
#include <wsutil/ws_padding_to.h>

/*
 * Kismet tags packets with a GPS entry in a custom binary option with
 * its PEN, 55922, and writes locations without a packet as Custom Blocks
 * with that PEN whose custom data is a GPS entry:
 *
 *      0                   1                   2                   3
 *      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *     +---------------------------------------------------------------+
 *   0 |  Magic = 0x47 |  Version = 1  |            Length             |
 *     +---------------------------------------------------------------+
 *   4 |                        Fields Present                         |
 *     +---------------------------------------------------------------+
 *   8 /                 Fields, 4 octets each, in the                 /
 *     /                order of their bits in Fields Present          /
 *     +---------------------------------------------------------------+
 *
 * Length is the length of the fields, without the 8-octet header.  The
 * fields are those of a PPI-GPS tag, except that bit 1 is the longitude
 * and bit 2 the latitude, and bits 10 and 11 are the upper and lower 32
 * bits of a time stamp in microseconds since the epoch; Kismet puts that
 * time stamp in Custom Blocks, which have no time stamp of their own.
 *
 * Kismet writes the entry in its host's byte order, which is the byte
 * order of the section.  We hand the entry to dissectors in our host's
 * byte order, swapping it if the section has the other byte order, and,
 * as we write sections in our host's byte order, write it as it is.
 * A custom block that isn't a valid entry is left as it is; an option
 * with an entry header is swapped a word at a time, so that a dissector
 * can report what's wrong with it.
 */

/*
 * Get the length of the fields of a GPS entry, if the entry is valid
 * and fits in entry_length octets.  The length has to match the fields
 * present, as what follows them in a custom block is read as options; we
 * don't know the size of unknown fields, so with those it only has to be
 * large enough for the others.
 */
static bool
kismet_gps_fields_length(const uint8_t *entry, size_t entry_length,
                         bool byte_swapped, uint32_t *fields_length)
{
    uint16_t length;
    uint32_t present, known_length;

    if (entry_length < KISMET_GPS_HEADER_LEN ||
        entry[0] != KISMET_GPS_MAGIC || entry[1] != KISMET_GPS_VERSION)
        return false;
    memcpy(&length, entry + 2, sizeof length);
    if (byte_swapped)
        length = GUINT16_SWAP_LE_BE(length);
    if (length % 4 != 0 || length > entry_length - KISMET_GPS_HEADER_LEN)
        return false;
    memcpy(&present, entry + 4, sizeof present);
    if (byte_swapped)
        present = GUINT32_SWAP_LE_BE(present);
    known_length = 4 * (uint32_t)ws_count_ones(present & KISMET_GPS_KNOWN_FIELDS);
    if (length < known_length ||
        (length != known_length && (present & ~KISMET_GPS_KNOWN_FIELDS) == 0))
        return false;
    *fields_length = length;
    return true;
}

/*
 * Swap the length, the fields present and the fields of a GPS entry of
 * entry_length octets; any octets after the last whole field are left
 * as they are.
 */
static void
kismet_gps_swap_entry(uint8_t *entry, size_t entry_length)
{
    uint16_t u16;
    uint32_t u32;

    memcpy(&u16, entry + 2, sizeof u16);
    u16 = GUINT16_SWAP_LE_BE(u16);
    memcpy(entry + 2, &u16, sizeof u16);
    for (size_t offset = 4; offset + 4 <= entry_length; offset += 4) {
        memcpy(&u32, entry + offset, sizeof u32);
        u32 = GUINT32_SWAP_LE_BE(u32);
        memcpy(entry + offset, &u32, sizeof u32);
    }
}

/*
 * Get the time stamp, in microseconds, of a GPS entry in host byte order,
 * if it has one.
 */
static bool
kismet_gps_timestamp(const uint8_t *entry, uint32_t fields_length,
                     uint64_t *timestamp)
{
    uint32_t present, offset, high, low;

    memcpy(&present, entry + 4, sizeof present);
    if ((present & (KISMET_GPS_FLAG_TS_HIGH|KISMET_GPS_FLAG_TS_LOW)) !=
        (KISMET_GPS_FLAG_TS_HIGH|KISMET_GPS_FLAG_TS_LOW))
        return false;

    /* Every field before the time stamp is 4 octets long. */
    offset = 4 * (uint32_t)ws_count_ones(present & (KISMET_GPS_FLAG_TS_HIGH - 1));
    if (offset + 8 > fields_length)
        return false;
    memcpy(&high, entry + KISMET_GPS_HEADER_LEN + offset, sizeof high);
    memcpy(&low, entry + KISMET_GPS_HEADER_LEN + offset + 4, sizeof low);
    *timestamp = ((uint64_t)high << 32) | low;
    return true;
}

static bool
pcapng_read_kismet_custom_block(FILE_T fh, section_info_t *section_info,
                                wtapng_block_t *wblock,
                                int *err, char **err_info)
{
    uint32_t payload_length = wblock->rec->rec_header.custom_block_header.length;
    uint8_t header[KISMET_GPS_HEADER_LEN];
    uint32_t fields_length;
    uint8_t *entry;
    uint64_t timestamp;

    if (payload_length < KISMET_GPS_HEADER_LEN)
        return wtap_read_bytes_buffer(fh, &wblock->rec->data, payload_length,
                                      err, err_info);

    if (!wtap_read_bytes(fh, header, sizeof header, err, err_info)) {
        ws_debug("failed to read GPS entry header");
        return false;
    }
    ws_buffer_append(&wblock->rec->data, header, sizeof header);
    if (!kismet_gps_fields_length(header, payload_length,
                                  section_info->byte_swapped, &fields_length)) {
        /*
         * Not a GPS entry we know about; keep the whole payload as
         * it is, so that it can be copied to a new file.
         */
        ws_debug("Kismet custom block isn't a valid GPS entry");
        return wtap_read_bytes_buffer(fh, &wblock->rec->data,
                                      payload_length - KISMET_GPS_HEADER_LEN,
                                      err, err_info);
    }

    if (!wtap_read_bytes_buffer(fh, &wblock->rec->data, fields_length,
                                err, err_info))
        return false;
    entry = ws_buffer_start_ptr(&wblock->rec->data);
    if (section_info->byte_swapped)
        kismet_gps_swap_entry(entry, KISMET_GPS_HEADER_LEN + fields_length);

    wblock->rec->rec_type_name = "Kismet GPS Block";
    wblock->rec->rec_header.custom_block_header.length = KISMET_GPS_HEADER_LEN + fields_length;
    if (kismet_gps_timestamp(entry, fields_length, &timestamp)) {
        wblock->rec->presence_flags = WTAP_HAS_TS;
        wblock->rec->tsprec = WTAP_TSPREC_USEC;
        wblock->rec->ts.secs = (time_t)(timestamp / 1000000);
        wblock->rec->ts.nsecs = (int)(timestamp % 1000000) * 1000;
    }
    ws_debug("Kismet GPS entry, fields length %u", fields_length);

    /*
     * Options, in the byte order of the section.
     *
     * This block type supports only comments and custom options,
     * so it doesn't need a callback.
     */
    return pcapng_process_options(fh, wblock, section_info,
                                  payload_length - KISMET_GPS_HEADER_LEN - fields_length,
                                  NULL, OPT_SECTION_BYTE_ORDER, err, err_info);
}

static bool
pcapng_process_kismet_custom_option(wtapng_block_t *wblock,
                                    section_info_t *section_info,
                                    uint16_t option_code,
                                    const uint8_t *value, uint16_t length)
{
    uint8_t *entry;
    bool ret;

    if (!section_info->byte_swapped || length < KISMET_GPS_HEADER_LEN ||
        value[0] != KISMET_GPS_MAGIC || value[1] != KISMET_GPS_VERSION)
        return wtap_block_add_custom_binary_option_from_data(wblock->block, option_code, PEN_KISMET, value, length) == WTAP_OPTTYPE_SUCCESS;

    entry = (uint8_t *)g_memdup2(value, length);
    kismet_gps_swap_entry(entry, length);
    ret = wtap_block_add_custom_binary_option_from_data(wblock->block, option_code, PEN_KISMET, entry, length) == WTAP_OPTTYPE_SUCCESS;
    g_free(entry);
    return ret;
}

/*
 * Write a Kismet custom block record: the custom data, and the options
 * of a GPS entry, which were read into the block; the options of
 * anything else were kept in the custom data.
 */
static bool
pcapng_write_kismet_custom_block(wtap_dumper *wdh, const wtap_rec *rec,
                                 int *err, char **err_info)
{
    uint32_t data_length = rec->rec_header.custom_block_header.length;
    uint32_t pad_len, options_size, block_content_length;
    uint32_t pen;

    /* Don't write anything we're not willing to read. */
    if (data_length > WTAP_MAX_PACKET_SIZE_STANDARD) {
        *err = WTAP_ERR_PACKET_TOO_LARGE;
        return false;
    }
    pad_len = WS_PADDING_TO_4(data_length);
    options_size = rec->block != NULL ? pcapng_compute_options_size(rec->block, NULL) : 0;

    block_content_length = (uint32_t)sizeof pen + data_length + pad_len + options_size;
    ws_debug("writing %u bytes, PEN %u", block_content_length, PEN_KISMET);
    if (!pcapng_write_block_header(wdh, BLOCK_TYPE_CB_COPY,
                                   block_content_length, err))
        return false;

    pen = PEN_KISMET;
    if (!wtap_dump_file_write(wdh, &pen, sizeof pen, err))
        return false;

    if (!wtap_dump_file_write(wdh, ws_buffer_start_ptr(&rec->data), data_length, err))
        return false;
    if (!pcapng_write_padding(wdh, pad_len, err))
        return false;

    if (options_size != 0) {
        /*
         * This block type supports only comments and custom options,
         * so it doesn't need a callback.
         */
        if (!pcapng_write_options(wdh, OPT_SECTION_BYTE_ORDER, rec->block,
                                  NULL, err, err_info))
            return false;
    }

    return pcapng_write_block_footer(wdh, block_content_length, err);
}

void register_kismet_custom(void)
{
    static const pcapng_custom_block_enterprise_handler_t enterprise_kismet =
    {
        pcapng_read_kismet_custom_block,
        pcapng_process_kismet_custom_option,
        pcapng_write_kismet_custom_block
    };

    register_pcapng_custom_block_enterprise_handler(PEN_KISMET, &enterprise_kismet);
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
