/* packet-kismet-gps.c
 * Routines for Kismet GPS entries in pcapng files
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * Kismet tags packets with a GPS entry in a custom binary option with
 * its PEN, and writes locations without a packet as Custom Blocks with
 * a GPS entry.  wiretap/pcapng-kismet-custom.c describes the entry and
 * hands it to us in host byte order.
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/unit_strings.h>

#include <wiretap/wtap.h>
#include <wiretap/pcapng-kismet-custom.h>

#include "packet-frame.h"
#include "packet-ppi-geolocation-common.h"

void proto_register_kismet_gps(void);
void proto_reg_handoff_kismet_gps(void);

static dissector_handle_t kismet_gps_block_handle;
static dissector_handle_t kismet_gps_option_handle;

static int proto_kismet_gps;

static int hf_kismet_gps_magic;
static int hf_kismet_gps_version;
static int hf_kismet_gps_length;
static int hf_kismet_gps_present;
static int hf_kismet_gps_present_lon;
static int hf_kismet_gps_present_lat;
static int hf_kismet_gps_present_alt;
static int hf_kismet_gps_present_alt_g;
static int hf_kismet_gps_present_gpstime;
static int hf_kismet_gps_present_fractime;
static int hf_kismet_gps_present_eph;
static int hf_kismet_gps_present_epv;
static int hf_kismet_gps_present_ept;
static int hf_kismet_gps_present_ts_high;
static int hf_kismet_gps_present_ts_low;
static int hf_kismet_gps_lon;
static int hf_kismet_gps_lat;
static int hf_kismet_gps_alt;
static int hf_kismet_gps_alt_g;
static int hf_kismet_gps_gpstime;
static int hf_kismet_gps_fractime;
static int hf_kismet_gps_eph;
static int hf_kismet_gps_epv;
static int hf_kismet_gps_ept;
static int hf_kismet_gps_ts_high;
static int hf_kismet_gps_ts_low;
static int hf_kismet_gps_timestamp;
static int hf_kismet_gps_unknown;

static int ett_kismet_gps;
static int ett_kismet_gps_present;

static expert_field ei_kismet_gps_version;
static expert_field ei_kismet_gps_length;
static expert_field ei_kismet_gps_unknown_field;

static int
dissect_kismet_gps_entry(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                         bool is_block)
{
    proto_item *ti, *version_item, *length_item;
    proto_tree *gps_tree;
    uint32_t version, length, present, bits, bit, value;
    unsigned offset, end;
    uint32_t ts_high = 0;
    bool have_ts_high = false;
    bool truncated = false;
    nstime_t ts;
    double lat = 0.0, lon = 0.0, alt = 0.0;
    bool have_lat = false, have_lon = false, have_alt = false;

    static int * const present_flags[] = {
        &hf_kismet_gps_present_lon,
        &hf_kismet_gps_present_lat,
        &hf_kismet_gps_present_alt,
        &hf_kismet_gps_present_alt_g,
        &hf_kismet_gps_present_gpstime,
        &hf_kismet_gps_present_fractime,
        &hf_kismet_gps_present_eph,
        &hf_kismet_gps_present_epv,
        &hf_kismet_gps_present_ept,
        &hf_kismet_gps_present_ts_high,
        &hf_kismet_gps_present_ts_low,
        NULL
    };

    ti = proto_tree_add_item(tree, proto_kismet_gps, tvb, 0, -1, ENC_NA);
    gps_tree = proto_item_add_subtree(ti, ett_kismet_gps);

    proto_tree_add_item(gps_tree, hf_kismet_gps_magic, tvb, 0, 1, ENC_NA);
    version_item = proto_tree_add_item_ret_uint(gps_tree, hf_kismet_gps_version, tvb, 1, 1, ENC_NA, &version);
    length_item = proto_tree_add_item_ret_uint(gps_tree, hf_kismet_gps_length, tvb, 2, 2, ENC_HOST_ENDIAN, &length);
    present = tvb_get_uint32(tvb, 4, ENC_HOST_ENDIAN);
    proto_tree_add_bitmask(gps_tree, tvb, 4, hf_kismet_gps_present, ett_kismet_gps_present, present_flags, ENC_HOST_ENDIAN);

    if (version != KISMET_GPS_VERSION) {
        expert_add_info(pinfo, version_item, &ei_kismet_gps_version);
        return tvb_captured_length(tvb);
    }

    offset = KISMET_GPS_HEADER_LEN;
    if (length > tvb_reported_length_remaining(tvb, offset)) {
        expert_add_info_format(pinfo, length_item, &ei_kismet_gps_length,
                               "Length %u is larger than the %u octets after the header",
                               length, tvb_reported_length_remaining(tvb, offset));
        length = tvb_reported_length_remaining(tvb, offset);
        truncated = true;
    }
    end = offset + length;

    for (bits = present; bits != 0; bits &= bits - 1) {
        bit = bits & ~(bits - 1);
        if (!(bit & KISMET_GPS_KNOWN_FIELDS)) {
            /* We don't know its size, so we can't go on. */
            expert_add_info_format(pinfo, ti, &ei_kismet_gps_unknown_field,
                                   "Unknown field 0x%08x present", bit);
            if (offset < end)
                proto_tree_add_item(gps_tree, hf_kismet_gps_unknown, tvb, offset, end - offset, ENC_NA);
            offset = end;
            break;
        }
        if (end - offset < 4) {
            if (!truncated)
                expert_add_info_format(pinfo, length_item, &ei_kismet_gps_length,
                                       "Length %u is too short for the fields present", length);
            offset = end;
            break;
        }
        value = tvb_get_uint32(tvb, offset, ENC_HOST_ENDIAN);
        switch (bit) {
        case KISMET_GPS_FLAG_LON:
            lon = ppi_fixed3_7_to_double(value);
            have_lon = true;
            proto_tree_add_double(gps_tree, hf_kismet_gps_lon, tvb, offset, 4, lon);
            break;
        case KISMET_GPS_FLAG_LAT:
            lat = ppi_fixed3_7_to_double(value);
            have_lat = true;
            proto_tree_add_double(gps_tree, hf_kismet_gps_lat, tvb, offset, 4, lat);
            break;
        case KISMET_GPS_FLAG_ALT:
            alt = ppi_fixed6_4_to_double(value);
            have_alt = true;
            proto_tree_add_double(gps_tree, hf_kismet_gps_alt, tvb, offset, 4, alt);
            break;
        case KISMET_GPS_FLAG_ALT_G:
            proto_tree_add_double(gps_tree, hf_kismet_gps_alt_g, tvb, offset, 4, ppi_fixed6_4_to_double(value));
            break;
        case KISMET_GPS_FLAG_GPSTIME:
            ts.secs = value;
            ts.nsecs = 0;
            proto_tree_add_time(gps_tree, hf_kismet_gps_gpstime, tvb, offset, 4, &ts);
            break;
        case KISMET_GPS_FLAG_FRACTIME:
            proto_tree_add_item(gps_tree, hf_kismet_gps_fractime, tvb, offset, 4, ENC_HOST_ENDIAN);
            break;
        case KISMET_GPS_FLAG_EPH:
            proto_tree_add_double(gps_tree, hf_kismet_gps_eph, tvb, offset, 4, ppi_fixed3_6_to_double(value));
            break;
        case KISMET_GPS_FLAG_EPV:
            proto_tree_add_double(gps_tree, hf_kismet_gps_epv, tvb, offset, 4, ppi_fixed3_6_to_double(value));
            break;
        case KISMET_GPS_FLAG_EPT:
            proto_tree_add_double(gps_tree, hf_kismet_gps_ept, tvb, offset, 4, ppi_ns_counter_to_double(value));
            break;
        case KISMET_GPS_FLAG_TS_HIGH:
            ts_high = value;
            have_ts_high = true;
            proto_tree_add_item(gps_tree, hf_kismet_gps_ts_high, tvb, offset, 4, ENC_HOST_ENDIAN);
            break;
        case KISMET_GPS_FLAG_TS_LOW:
            proto_tree_add_item(gps_tree, hf_kismet_gps_ts_low, tvb, offset, 4, ENC_HOST_ENDIAN);
            if (have_ts_high) {
                uint64_t usecs = ((uint64_t)ts_high << 32) | value;
                proto_item *ts_item;

                ts.secs = (time_t)(usecs / 1000000);
                ts.nsecs = (int)(usecs % 1000000) * 1000;
                ts_item = proto_tree_add_time(gps_tree, hf_kismet_gps_timestamp, tvb, offset - 4, 8, &ts);
                proto_item_set_generated(ts_item);
            }
            break;
        default:
            break;
        }
        offset += 4;
    }
    if (offset < end && !truncated)
        expert_add_info_format(pinfo, length_item, &ei_kismet_gps_length,
                               "Length %u is larger than the fields present", length);

    if (have_lat && have_lon) {
        proto_item_append_text(ti, ", Lat: %f, Lon: %f", lat, lon);
        if (is_block)
            col_add_fstr(pinfo->cinfo, COL_INFO, "Lat %f, Lon %f", lat, lon);
        if (have_alt) {
            proto_item_append_text(ti, ", Alt: %f m", alt);
            if (is_block)
                col_append_fstr(pinfo->cinfo, COL_INFO, ", Alt %f m", alt);
        }
    }

    return tvb_captured_length(tvb);
}

static bool
kismet_gps_is_entry(tvbuff_t *tvb)
{
    return tvb_captured_length(tvb) >= KISMET_GPS_HEADER_LEN &&
           tvb_get_uint8(tvb, 0) == KISMET_GPS_MAGIC;
}

static int
dissect_kismet_gps_block(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    /* Other Kismet custom blocks are left to the frame dissector. */
    if (!kismet_gps_is_entry(tvb))
        return 0;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Kismet GPS");
    col_set_str(pinfo->cinfo, COL_INFO, "GPS");
    return dissect_kismet_gps_entry(tvb, pinfo, tree, true);
}

static int
dissect_kismet_gps_option(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    struct custom_binary_opt_data *cbo_data = (struct custom_binary_opt_data *)data;
    size_t custom_data_len;
    const uint8_t *custom_data;
    tvbuff_t *gps_tvb;

    if (cbo_data == NULL || cbo_data->optval == NULL)
        return 0;

    custom_data_len = cbo_data->optval->custom_binaryval.data.custom_data_len;
    custom_data = cbo_data->optval->custom_binaryval.data.custom_data;
    if (custom_data_len < KISMET_GPS_HEADER_LEN || custom_data_len > UINT16_MAX ||
        custom_data[0] != KISMET_GPS_MAGIC)
        return 0;

    gps_tvb = tvb_new_child_real_data(tvb,
                                      (const uint8_t *)wmem_memdup(pinfo->pool, custom_data, custom_data_len),
                                      (unsigned)custom_data_len, (int)custom_data_len);
    add_new_data_source(pinfo, gps_tvb, "Kismet GPS");
    dissect_kismet_gps_entry(gps_tvb, pinfo, tree, false);
    return (int)custom_data_len;
}

void
proto_register_kismet_gps(void)
{
    static hf_register_info hf[] = {
        { &hf_kismet_gps_magic,
          { "Magic", "kismet_gps.magic",
            FT_UINT8, BASE_HEX, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_version,
          { "Version", "kismet_gps.version",
            FT_UINT8, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_length,
          { "Length", "kismet_gps.length",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            "Length of the fields", HFILL }},

        { &hf_kismet_gps_present,
          { "Fields Present", "kismet_gps.present",
            FT_UINT32, BASE_HEX, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_present_lon,
          { "Longitude", "kismet_gps.present.lon",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_LON,
            NULL, HFILL }},

        { &hf_kismet_gps_present_lat,
          { "Latitude", "kismet_gps.present.lat",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_LAT,
            NULL, HFILL }},

        { &hf_kismet_gps_present_alt,
          { "Altitude", "kismet_gps.present.alt",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_ALT,
            NULL, HFILL }},

        { &hf_kismet_gps_present_alt_g,
          { "Altitude above ground", "kismet_gps.present.alt_g",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_ALT_G,
            NULL, HFILL }},

        { &hf_kismet_gps_present_gpstime,
          { "GPS time", "kismet_gps.present.gpstime",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_GPSTIME,
            NULL, HFILL }},

        { &hf_kismet_gps_present_fractime,
          { "Fractional GPS time", "kismet_gps.present.fractime",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_FRACTIME,
            NULL, HFILL }},

        { &hf_kismet_gps_present_eph,
          { "Horizontal error", "kismet_gps.present.eph",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_EPH,
            NULL, HFILL }},

        { &hf_kismet_gps_present_epv,
          { "Vertical error", "kismet_gps.present.epv",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_EPV,
            NULL, HFILL }},

        { &hf_kismet_gps_present_ept,
          { "Time error", "kismet_gps.present.ept",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_EPT,
            NULL, HFILL }},

        { &hf_kismet_gps_present_ts_high,
          { "Timestamp (high)", "kismet_gps.present.ts_high",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_TS_HIGH,
            NULL, HFILL }},

        { &hf_kismet_gps_present_ts_low,
          { "Timestamp (low)", "kismet_gps.present.ts_low",
            FT_BOOLEAN, 32, NULL, KISMET_GPS_FLAG_TS_LOW,
            NULL, HFILL }},

        { &hf_kismet_gps_lon,
          { "Longitude", "kismet_gps.lon",
            FT_DOUBLE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_lat,
          { "Latitude", "kismet_gps.lat",
            FT_DOUBLE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_alt,
          { "Altitude", "kismet_gps.alt",
            FT_DOUBLE, BASE_NONE|BASE_UNIT_STRING, UNS(&units_meters), 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_alt_g,
          { "Altitude above ground", "kismet_gps.alt_g",
            FT_DOUBLE, BASE_NONE|BASE_UNIT_STRING, UNS(&units_meters), 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_gpstime,
          { "GPS time", "kismet_gps.gpstime",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_fractime,
          { "Fractional GPS time", "kismet_gps.fractime",
            FT_UINT32, BASE_DEC|BASE_UNIT_STRING, UNS(&units_nanoseconds), 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_eph,
          { "Horizontal error", "kismet_gps.eph",
            FT_DOUBLE, BASE_NONE|BASE_UNIT_STRING, UNS(&units_meters), 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_epv,
          { "Vertical error", "kismet_gps.epv",
            FT_DOUBLE, BASE_NONE|BASE_UNIT_STRING, UNS(&units_meters), 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_ept,
          { "Time error", "kismet_gps.ept",
            FT_DOUBLE, BASE_NONE|BASE_UNIT_STRING, UNS(&units_seconds), 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_ts_high,
          { "Timestamp (high)", "kismet_gps.ts_high",
            FT_UINT32, BASE_HEX, NULL, 0x0,
            "Upper 32 bits of the time stamp in microseconds", HFILL }},

        { &hf_kismet_gps_ts_low,
          { "Timestamp (low)", "kismet_gps.ts_low",
            FT_UINT32, BASE_HEX, NULL, 0x0,
            "Lower 32 bits of the time stamp in microseconds", HFILL }},

        { &hf_kismet_gps_timestamp,
          { "Timestamp", "kismet_gps.timestamp",
            FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0x0,
            NULL, HFILL }},

        { &hf_kismet_gps_unknown,
          { "Unknown fields", "kismet_gps.unknown",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},
    };

    static int *ett[] = {
        &ett_kismet_gps,
        &ett_kismet_gps_present,
    };

    static ei_register_info ei[] = {
        { &ei_kismet_gps_version,
          { "kismet_gps.version.unknown", PI_PROTOCOL, PI_WARN,
            "Unknown version", EXPFILL }},
        { &ei_kismet_gps_length,
          { "kismet_gps.length.invalid", PI_MALFORMED, PI_ERROR,
            "Invalid length", EXPFILL }},
        { &ei_kismet_gps_unknown_field,
          { "kismet_gps.unknown_field", PI_UNDECODED, PI_WARN,
            "Unknown field present", EXPFILL }},
    };

    expert_module_t *expert_kismet_gps;

    proto_kismet_gps = proto_register_protocol("Kismet GPS", "Kismet GPS", "kismet_gps");
    proto_register_field_array(proto_kismet_gps, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_kismet_gps = expert_register_protocol(proto_kismet_gps);
    expert_register_field_array(expert_kismet_gps, ei, array_length(ei));

    kismet_gps_block_handle = register_dissector("kismet_gps", dissect_kismet_gps_block, proto_kismet_gps);
    kismet_gps_option_handle = create_dissector_handle(dissect_kismet_gps_option, proto_kismet_gps);
}

void
proto_reg_handoff_kismet_gps(void)
{
    dissector_add_uint("pcapng_custom_block", PEN_KISMET, kismet_gps_block_handle);
    dissector_add_uint("pcapng_custom_binary_option", PEN_KISMET, kismet_gps_option_handle);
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
