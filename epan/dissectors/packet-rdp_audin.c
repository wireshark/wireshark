/* packet-rdp_audin.c
 * RDP Audio Input Redirection Virtual Channel Extension [MS-RDPEAI]
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-rdpeai/
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/expert.h>
#include <epan/packet.h>
#include <epan/unit_strings.h>

#include "packet-dcom.h"
#include "packet-rdpudp.h"

void proto_register_rdp_audin(void);

#define MSG_SNDIN_VERSION       0x01
#define MSG_SNDIN_FORMATS       0x02
#define MSG_SNDIN_OPEN          0x03
#define MSG_SNDIN_OPEN_REPLY    0x04
#define MSG_SNDIN_DATA_INCOMING 0x05
#define MSG_SNDIN_DATA          0x06
#define MSG_SNDIN_FORMATCHANGE  0x07

#define AUDIO_FORMAT_SIZE       18
#define WAVE_FORMAT_EXTENSIBLE  0xfffe
#define WAVE_EXTENSIBLE_SIZE    22

static int proto_rdp_audin;
static int hf_audin_id;
static int hf_audin_version;
static int hf_audin_num_formats;
static int hf_audin_formats_size;
static int hf_audin_reserved;
static int hf_audin_extra_data;
static int hf_audin_frames_per_packet;
static int hf_audin_initial_format;
static int hf_audin_format_tag;
static int hf_audin_channels;
static int hf_audin_sample_rate;
static int hf_audin_avg_bytes_per_sec;
static int hf_audin_block_align;
static int hf_audin_bits_per_sample;
static int hf_audin_extra_size;
static int hf_audin_format_data;
static int hf_audin_valid_bits;
static int hf_audin_channel_mask;
static int hf_audin_subformat;
static int hf_audin_result;
static int hf_audin_new_format;
static int hf_audin_audio;
static int hf_audin_data;

static int ett_audin;
static int ett_audin_format;

static expert_field ei_audin_length;
static expert_field ei_audin_num_formats;
static expert_field ei_audin_unknown_id;

static const value_string audin_id_vals[] = {
    { MSG_SNDIN_VERSION,       "Version" },
    { MSG_SNDIN_FORMATS,       "Sound Formats" },
    { MSG_SNDIN_OPEN,          "Open" },
    { MSG_SNDIN_OPEN_REPLY,    "Open Reply" },
    { MSG_SNDIN_DATA_INCOMING, "Incoming Data" },
    { MSG_SNDIN_DATA,          "Audio Data" },
    { MSG_SNDIN_FORMATCHANGE,  "Format Change" },
    { 0, NULL }
};

/* [MS-RDPEAI] Appendix A */
static const value_string audin_format_vals[] = {
    { 0x0001,                 "PCM" },
    { 0x0002,                 "Microsoft ADPCM" },
    { 0x0006,                 "A-law" },
    { 0x0007,                 "Mu-law" },
    { 0x0031,                 "GSM 6.10" },
    { 0x0042,                 "Microsoft G.723" },
    { 0xa106,                 "Microsoft AAC" },
    { WAVE_FORMAT_EXTENSIBLE, "Extensible" },
    { 0, NULL }
};

/* [MS-RDPEA] 2.2.2.1.1 AUDIO_FORMAT, also used for the recording format in Open. */
static unsigned
dissect_audin_format(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned offset, int index)
{
    unsigned remaining = tvb_reported_length_remaining(tvb, offset);
    if (remaining < AUDIO_FORMAT_SIZE) {
        proto_tree_add_expert_format(tree, pinfo, &ei_audin_length, tvb, offset, remaining,
                                     "Audio format requires at least %u bytes, found %u", AUDIO_FORMAT_SIZE, remaining);
        return 0;
    }

    uint32_t tag, rate, size;
    proto_item *item;
    proto_tree *format = proto_tree_add_subtree(tree, tvb, offset, AUDIO_FORMAT_SIZE, ett_audin_format,
                                                &item, index < 0 ? "Recording Format" : "Audio Format");
    if (index >= 0) {
        proto_item_append_text(item, " %d", index);
    }
    proto_tree_add_item_ret_uint(format, hf_audin_format_tag, tvb, offset, 2, ENC_LITTLE_ENDIAN, &tag);
    proto_tree_add_item(format, hf_audin_channels, tvb, offset + 2, 2, ENC_LITTLE_ENDIAN);
    proto_tree_add_item_ret_uint(format, hf_audin_sample_rate, tvb, offset + 4, 4, ENC_LITTLE_ENDIAN, &rate);
    proto_item_append_text(item, ": %s, %u Hz", val_to_str_const(tag, audin_format_vals, "Unknown"), rate);
    proto_tree_add_item(format, hf_audin_avg_bytes_per_sec, tvb, offset + 8, 4, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(format, hf_audin_block_align, tvb, offset + 12, 2, ENC_LITTLE_ENDIAN);
    proto_tree_add_item(format, hf_audin_bits_per_sample, tvb, offset + 14, 2, ENC_LITTLE_ENDIAN);
    proto_item *size_item = proto_tree_add_item_ret_uint(format, hf_audin_extra_size, tvb, offset + 16, 2,
                                                        ENC_LITTLE_ENDIAN, &size);
    offset += AUDIO_FORMAT_SIZE;
    if (size > remaining - AUDIO_FORMAT_SIZE) {
        expert_add_info_format(pinfo, size_item, &ei_audin_length, "Format data requires %u bytes, only %u remain",
                               size, remaining - AUDIO_FORMAT_SIZE);
        return 0;
    }
    proto_item_set_len(item, AUDIO_FORMAT_SIZE + size);
    if (tag == WAVE_FORMAT_EXTENSIBLE) {
        /* [MS-RDPEAI] 2.2.2.3.1 WAVEFORMAT_EXTENSIBLE */
        if (size != WAVE_EXTENSIBLE_SIZE) {
            expert_add_info_format(pinfo, size_item, &ei_audin_length,
                                   "Extensible format requires %u extra bytes, found %u", WAVE_EXTENSIBLE_SIZE, size);
            return 0;
        }
        proto_tree_add_item(format, hf_audin_valid_bits, tvb, offset, 2, ENC_LITTLE_ENDIAN);
        proto_tree_add_item(format, hf_audin_channel_mask, tvb, offset + 2, 4, ENC_LITTLE_ENDIAN);
        proto_tree_add_item(format, hf_audin_subformat, tvb, offset + 6, 16, ENC_LITTLE_ENDIAN);
    } else if (size) {
        proto_tree_add_item(format, hf_audin_format_data, tvb, offset, size, ENC_NA);
    }
    return AUDIO_FORMAT_SIZE + size;
}

/* [MS-RDPEAI] 2.2.2.2 Sound Formats */
static void
dissect_audin_formats(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    uint32_t count, size = 0;
    unsigned offset = 9;
    bool from_client = rdp_isServerAddressTarget(pinfo);
    proto_item *count_item = proto_tree_add_item_ret_uint(tree, hf_audin_num_formats, tvb, 1, 4, ENC_LITTLE_ENDIAN, &count);
    proto_item *size_item = NULL;

    /* cbSizeFormatsPacket is arbitrary in the server's offer. */
    if (from_client) {
        size_item = proto_tree_add_item_ret_uint(tree, hf_audin_formats_size, tvb, 5, 4, ENC_LITTLE_ENDIAN, &size);
    } else {
        proto_tree_add_item(tree, hf_audin_reserved, tvb, 5, 4, ENC_NA);
    }

    if (count > tvb_reported_length_remaining(tvb, offset) / AUDIO_FORMAT_SIZE) {
        expert_add_info_format(pinfo, count_item, &ei_audin_num_formats, "Not enough data for %u audio formats", count);
        return;
    }
    for (unsigned i = 0; i < count; i++) {
        unsigned length = dissect_audin_format(tvb, pinfo, tree, offset, i);
        if (!length) {
            return;
        }
        offset += length;
    }

    /* The client's size includes the header but excludes optional trailing data. */
    if (from_client && size != offset) {
        expert_add_info_format(pinfo, size_item, &ei_audin_length, "Sound Formats packet size is %u, expected %u", size, offset);
    }
    if (tvb_reported_length_remaining(tvb, offset)) {
        proto_tree_add_item(tree, hf_audin_extra_data, tvb, offset, -1, ENC_NA);
    }
}

static int
dissect_rdp_audin(tvbuff_t *tvb, packet_info *pinfo, proto_tree *parent_tree, void *data _U_)
{
    uint32_t id;
    unsigned reported = tvb_reported_length(tvb);
    proto_item *item = proto_tree_add_item(proto_tree_get_root(parent_tree), proto_rdp_audin, tvb, 0, -1, ENC_NA);
    proto_tree *tree = proto_item_add_subtree(item, ett_audin);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "RDPEAI");
    if (!reported) {
        expert_add_info(pinfo, item, &ei_audin_length);
        return tvb_captured_length(tvb);
    }

    proto_item *id_item = proto_tree_add_item_ret_uint(tree, hf_audin_id, tvb, 0, 1, ENC_NA, &id);
    const char *name = val_to_str_const(id, audin_id_vals, "Unknown Audio Input PDU");
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", name);

    if ((id == MSG_SNDIN_VERSION || id == MSG_SNDIN_OPEN_REPLY || id == MSG_SNDIN_FORMATCHANGE) && reported != 5) {
        expert_add_info_format(pinfo, item, &ei_audin_length, "%s requires 5 bytes, found %u", name, reported);
        return tvb_captured_length(tvb);
    }
    if ((id == MSG_SNDIN_FORMATS || id == MSG_SNDIN_OPEN) && reported < 9) {
        expert_add_info_format(pinfo, item, &ei_audin_length, "%s requires at least 9 bytes, found %u", name, reported);
        return tvb_captured_length(tvb);
    }

    switch (id) {
    case MSG_SNDIN_VERSION:
        proto_tree_add_item(tree, hf_audin_version, tvb, 1, 4, ENC_LITTLE_ENDIAN);
        break;
    case MSG_SNDIN_FORMATS:
        dissect_audin_formats(tvb, pinfo, tree);
        break;
    case MSG_SNDIN_OPEN: {
        /* The index selects the wire encoding. The following format is for recording. */
        proto_tree_add_item(tree, hf_audin_frames_per_packet, tvb, 1, 4, ENC_LITTLE_ENDIAN);
        proto_tree_add_item(tree, hf_audin_initial_format, tvb, 5, 4, ENC_LITTLE_ENDIAN);
        unsigned length = dissect_audin_format(tvb, pinfo, tree, 9, -1);
        if (length && reported != 9 + length) {
            expert_add_info_format(pinfo, item, &ei_audin_length, "Open requires %u bytes, found %u", 9 + length, reported);
        }
        break;
    }
    case MSG_SNDIN_OPEN_REPLY:
        proto_tree_add_item(tree, hf_audin_result, tvb, 1, 4, ENC_LITTLE_ENDIAN);
        break;
    case MSG_SNDIN_DATA_INCOMING:
        if (reported != 1) {
            expert_add_info_format(pinfo, item, &ei_audin_length, "Incoming Data requires 1 byte, found %u", reported);
        }
        break;
    case MSG_SNDIN_DATA:
        proto_tree_add_item(tree, hf_audin_audio, tvb, 1, -1, ENC_NA);
        break;
    case MSG_SNDIN_FORMATCHANGE:
        proto_tree_add_item(tree, hf_audin_new_format, tvb, 1, 4, ENC_LITTLE_ENDIAN);
        break;
    default:
        expert_add_info_format(pinfo, id_item, &ei_audin_unknown_id, "Unknown Audio Input message ID 0x%02x", id);
        proto_tree_add_item(tree, hf_audin_data, tvb, 1, -1, ENC_NA);
        break;
    }

    return tvb_captured_length(tvb);
}

void
proto_register_rdp_audin(void)
{
    static hf_register_info hf[] = {
        { &hf_audin_id,
          { "Message ID", "rdp_audin.id",
            FT_UINT8, BASE_HEX, VALS(audin_id_vals), 0x0, NULL, HFILL } },
        { &hf_audin_version,
          { "Version", "rdp_audin.version",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_num_formats,
          { "Number of Formats", "rdp_audin.num_formats",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_formats_size,
          { "Sound Formats Packet Size", "rdp_audin.formats_size",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL } },
        { &hf_audin_reserved,
          { "Reserved", "rdp_audin.reserved",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_extra_data,
          { "Extra Data", "rdp_audin.extra_data",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_frames_per_packet,
          { "Frames per Packet", "rdp_audin.frames_per_packet",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_initial_format,
          { "Initial Format Index", "rdp_audin.initial_format",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_format_tag,
          { "Format Tag", "rdp_audin.format_tag",
            FT_UINT16, BASE_HEX, VALS(audin_format_vals), 0x0, NULL, HFILL } },
        { &hf_audin_channels,
          { "Channels", "rdp_audin.channels",
            FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_sample_rate,
          { "Sample Rate", "rdp_audin.sample_rate",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_hz), 0x0, NULL, HFILL } },
        { &hf_audin_avg_bytes_per_sec,
          { "Average Data Rate", "rdp_audin.avg_bytes_per_sec",
            FT_UINT32, BASE_DEC | BASE_UNIT_STRING, UNS(&units_byte_bytespsecond), 0x0, NULL, HFILL } },
        { &hf_audin_block_align,
          { "Block Alignment", "rdp_audin.block_align",
            FT_UINT16, BASE_DEC | BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL } },
        { &hf_audin_bits_per_sample,
          { "Bits per Sample", "rdp_audin.bits_per_sample",
            FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_extra_size,
          { "Extra Format Data Size", "rdp_audin.extra_size",
            FT_UINT16, BASE_DEC | BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL } },
        { &hf_audin_format_data,
          { "Extra Format Data", "rdp_audin.format_data",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_valid_bits,
          { "Valid Bits per Sample", "rdp_audin.valid_bits",
            FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_channel_mask,
          { "Channel Mask", "rdp_audin.channel_mask",
            FT_UINT32, BASE_HEX, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_subformat,
          { "Subformat", "rdp_audin.subformat",
            FT_GUID, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_result,
          { "Result", "rdp_audin.result",
            FT_UINT32, BASE_HEX, VALS(dcom_hresult_vals), 0x0, NULL, HFILL } },
        { &hf_audin_new_format,
          { "New Format Index", "rdp_audin.new_format",
            FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_audio,
          { "Audio Data", "rdp_audin.audio",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_audin_data,
          { "Data", "rdp_audin.data",
            FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL } },
    };
    static int *ett[] = {
        &ett_audin,
        &ett_audin_format
    };
    static ei_register_info ei[] = {
        { &ei_audin_length,
          { "rdp_audin.invalid_length", PI_MALFORMED, PI_ERROR, "Invalid Audio Input PDU length", EXPFILL } },
        { &ei_audin_num_formats,
          { "rdp_audin.invalid_num_formats", PI_MALFORMED, PI_ERROR, "Invalid number of audio formats", EXPFILL } },
        { &ei_audin_unknown_id,
          { "rdp_audin.unknown_id", PI_UNDECODED, PI_WARN, "Unknown Audio Input message ID", EXPFILL } },
    };

    proto_rdp_audin = proto_register_protocol("RDP Audio Input Redirection Virtual Channel Extension", "RDPEAI", "rdp_audin");
    proto_register_field_array(proto_rdp_audin, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_module_t *expert_audin = expert_register_protocol(proto_rdp_audin);
    expert_register_field_array(expert_audin, ei, array_length(ei));

    register_dissector("rdp_audin", dissect_rdp_audin, proto_rdp_audin);
}
