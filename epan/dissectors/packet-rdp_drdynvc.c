/* packet-rdp_drdynvc.c
 * Routines for Dynamic Virtual channel RDP packet dissection
 * Copyright 2021, David Fort
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/proto_data.h>
#include <epan/conversation.h>
#include <epan/crc32-tvb.h>
#include <epan/tvbuff_rdp.h>
#include "packet-rdp.h"
#include "packet-rdpudp.h"

void proto_register_rdp_drdynvc(void);
void proto_reg_handoff_drdynvc(void);

static int proto_rdp_drdynvc;

static int hf_rdp_drdynvc_cbId;
static int hf_rdp_drdynvc_sp;
static int hf_rdp_drdynvc_pri;
static int hf_rdp_drdynvc_cmd;
static int hf_rdp_drdynvc_capa_version;
static int hf_rdp_drdynvc_capa_prio0;
static int hf_rdp_drdynvc_capa_prio1;
static int hf_rdp_drdynvc_capa_prio2;
static int hf_rdp_drdynvc_capa_prio3;
static int hf_rdp_drdynvc_channelId;
static int hf_rdp_drdynvc_pad;
static int hf_rdp_drdynvc_channelName;
static int hf_rdp_drdynvc_creationStatus;
static int hf_rdp_drdynvc_createresp_channelname;
static int hf_rdp_drdynvc_length;
static int hf_rdp_drdynvc_softsync_req_length;
static int hf_rdp_drdynvc_softsync_req_flags;
static int hf_rdp_drdynvc_softsync_req_ntunnels;
static int hf_rdp_drdynvc_softsync_req_channel_tunnelType;
static int hf_rdp_drdynvc_softsync_req_channel_ndvc;
static int hf_rdp_drdynvc_softsync_req_channel_dvcid;
static int hf_rdp_drdynvc_softsync_resp_ntunnels;
static int hf_rdp_drdynvc_softsync_resp_tunnel;
static int hf_rdp_drdynvc_data;
static int hf_rdp_drdynvc_data_progress;
static int hf_rdp_drdynvc_createreq_frameid;
static int hf_rdp_drdynvc_createresp_frameid;


static int ett_rdp_drdynvc;
static int ett_rdp_drdynvc_softsync_channels;
static int ett_rdp_drdynvc_softsync_channel;
static int ett_rdp_drdynvc_softsync_dvc;

static dissector_handle_t egfx_handle;
static dissector_handle_t rail_handle;
static dissector_handle_t cliprdr_handle;
static dissector_handle_t rdpdr_handle;
static dissector_handle_t snd_handle;
static dissector_handle_t audin_handle;
static dissector_handle_t ear_handle;
static dissector_handle_t ecam_handle;
static dissector_handle_t edisp_handle;
static dissector_handle_t telemetry_handle;

enum {
	DRDYNVC_CREATE_REQUEST_PDU = 0x01,
	DRDYNVC_DATA_FIRST_PDU = 0x02,
	DRDYNVC_DATA_PDU = 0x03,
	DRDYNVC_CLOSE_REQUEST_PDU = 0x04,
	DRDYNVC_CAPABILITY_REQUEST_PDU = 0x05,
	DRDYNVC_DATA_FIRST_COMPRESSED_PDU = 0x06,
	DRDYNVC_DATA_COMPRESSED_PDU = 0x07,
	DRDYNVC_SOFT_SYNC_REQUEST_PDU = 0x08,
	DRDYNVC_SOFT_SYNC_RESPONSE_PDU = 0x09
};

typedef enum {
	DRDYNVC_CHANNEL_UNKNOWN,
	DRDYNVC_CHANNEL_EGFX, /* MS-RDPEGX */
	DRDYNVC_CHANNEL_TELEMETRY, /* MS-RDPET */
	DRDYNVC_CHANNEL_AUDIOUT, /* MS-RDPEA */
	DRDYNVC_CHANNEL_AUDIN, /* MS-RDPEAI */
	DRDYNVC_CHANNEL_VIDEO_CTL, /*MS-RDPEVOR */
	DRDYNVC_CHANNEL_VIDEO_DATA, /*MS-RDPEVOR */
	DRDYNVC_CHANNEL_CAM,	/* MS-RDPECAM */
	DRDYNVC_CHANNEL_DISPLAY, /* MS-RDPEDISP */
	DRDYNVC_CHANNEL_GEOMETRY,/* MS-RDPEGT */
	DRDYNVC_CHANNEL_MULTITOUCH, /* MS-RDPEI */
	DRDYNVC_CHANNEL_AUTH_REDIR, /* MS-RDPEAR */

	DRDYNVC_CHANNEL_RAIL, /* MS-RDPERP */
	DRDYNVC_CHANNEL_CLIPRDR, /* MS-RDPECLIP */
	DRDYNVC_CHANNEL_DR, /* MS-RDPDR */
} drdynvc_known_channel_t;

enum {
	DRDYNVC_CHANNEL_PDUS_KEY = 1,
};


typedef struct {
	bool reassembled;
	bool decodePayload;
	uint32_t progressStart;
	uint32_t progressEnd;
	uint32_t packetLen;
	uint32_t startReassemblyFrame;
	uint32_t endReassemblyFrame;
	/* reassembled or decompressed payload (file scope), NULL to use the packet data */
	const uint8_t *data;
	unsigned data_len;
} drdynvc_pdu_info_t;

/* Remember the payload of a reassembled or decompressed tvb for later passes. */
static void
drdynvc_pdu_info_set_data(drdynvc_pdu_info_t *pduInfo, tvbuff_t *payload)
{
	pduInfo->data_len = tvb_captured_length(payload);
	pduInfo->data = pduInfo->data_len ? tvb_get_ptr(payload, 0, pduInfo->data_len) : NULL;
}

typedef struct {
	wmem_tree_t *pdus;
} drdynvc_pinfo_t;

/** @brief context for tracking a list of packet chunks */
typedef struct {
	wmem_array_t *currentPacket;
	uint32_t packetLen;
	uint32_t pendingLen;
	uint32_t startFrame;
	uint32_t endReassemblyFrame;
	wmem_array_t *chunks;
} drdynvc_pending_packet_t;

/** @brief context associated with a dynamic channel */
typedef struct {
	drdynvc_known_channel_t type;
	char *name;
	uint32_t channelId;
	uint32_t createFrameId;
	uint32_t createConfirmFrameId;

	drdynvc_pending_packet_t pending_cs;
	drdynvc_pending_packet_t pending_sc;
	zgfx_context_t *zgfx_cs;
	zgfx_context_t *zgfx_sc;
} drdynvc_channel_def_t;

typedef struct _drdynvc_conv_info_t {
  wmem_multimap_t *channels;
} drdynvc_conv_info_t;


typedef struct {
	const char *name;
	const char *shortName;
	drdynvc_known_channel_t type;
} drdynvc_know_channel_def;

static drdynvc_know_channel_def knownChannels[] = {
	{"AUDIO_INPUT", "audin",						DRDYNVC_CHANNEL_AUDIN},
	{"AUDIO_PLAYBACK_DVC", "audiout",				DRDYNVC_CHANNEL_AUDIOUT},
	{"AUDIO_PLAYBACK_LOSSY_DVC", "audiout lossy",	DRDYNVC_CHANNEL_AUDIOUT},
	{"RDCamera_Device_Enumerator", "cam",			DRDYNVC_CHANNEL_CAM},
	{"Microsoft::Windows::RDS::Video::Control::v08.01", "videoctl", DRDYNVC_CHANNEL_VIDEO_CTL},
	{"Microsoft::Windows::RDS::Video::Data::v08.01", "videodata", DRDYNVC_CHANNEL_VIDEO_DATA},
	{"Microsoft::Windows::RDS::AuthRedirection", "authredir", DRDYNVC_CHANNEL_AUTH_REDIR},
	{"Microsoft::Windows::RDS::Telemetry", "telemetry",	DRDYNVC_CHANNEL_TELEMETRY},
	{"Microsoft::Windows::RDS::Graphics", "egfx", DRDYNVC_CHANNEL_EGFX},
	{"Microsoft::Windows::RDS::DisplayControl", "display", DRDYNVC_CHANNEL_DISPLAY},
	{"Microsoft::Windows::RDS::Geometry::v08.01", "geometry", DRDYNVC_CHANNEL_GEOMETRY},
	{"Microsoft::Windows::RDS::Input", "input",	DRDYNVC_CHANNEL_MULTITOUCH},
	{"Microsoft::Windows::RDS::RAIL", "rail", DRDYNVC_CHANNEL_RAIL},

	/* static channels that can be reopened on the dynamic channel */
	{"rail", "rail", DRDYNVC_CHANNEL_RAIL},
	{"cliprdr", "cliprdr", DRDYNVC_CHANNEL_CLIPRDR},
	{"rdpdr", "rdpdr", DRDYNVC_CHANNEL_DR},
};

static const value_string drdynvc_tunneltype_vals[] = {
	{   0x1, 	"reliable" },
	{   0x3, 	"lossy" },
	{   0x0, NULL},
};

static const value_string rdp_drdynvc_cbId_vals[] = {
	{   0x0, "1 byte" },
	{   0x1, "2 bytes" },
	{   0x2, "4 bytes" },
	{   0x0, NULL},
};

static const value_string rdp_drdynvc_prio_vals[] = {
	{   0x0, "PriorityCharge0" },
	{   0x1, "PriorityCharge1" },
	{   0x2, "PriorityCharge2" },
	{   0x3, "PriorityCharge3" },
	{   0x0, NULL},
};

static const value_string rdp_drdynvc_cmd_vals[] = {
	{   DRDYNVC_CREATE_REQUEST_PDU, 	"Create PDU" },
	{   DRDYNVC_DATA_FIRST_PDU, 		"Data first PDU" },
	{   DRDYNVC_DATA_PDU, 			"Data PDU" },
	{   DRDYNVC_CLOSE_REQUEST_PDU, 	"Close PDU" },
	{   DRDYNVC_CAPABILITY_REQUEST_PDU, "Capabilities PDU" },
	{   DRDYNVC_DATA_FIRST_COMPRESSED_PDU, "Data first compressed PDU" },
	{   DRDYNVC_DATA_COMPRESSED_PDU, 	"Data compressed PDU" },
	{   DRDYNVC_SOFT_SYNC_REQUEST_PDU,"Soft-Sync request PDU" },
	{   DRDYNVC_SOFT_SYNC_RESPONSE_PDU,"Soft-Sync response PDU" },
	{   0x0, NULL},
};

static unsigned channel_hashFunc(const void *key) {
	uint32_t *intPtr = (uint32_t *)key;

	return *intPtr;
}

static gboolean channel_equalFunc(const void *a, const void *b) {
	uint32_t *aPtr = (uint32_t *)a;
	uint32_t *bPtr = (uint32_t *)b;

	return (*aPtr == *bPtr);
}


static void
drdynvc_pending_packet_init(drdynvc_pending_packet_t *pending, uint32_t startFrame)
{
	pending->packetLen = 0;
	pending->pendingLen = 0;
	pending->startFrame = startFrame;
	pending->endReassemblyFrame = 0;
	pending->currentPacket = NULL;
	pending->chunks = NULL;
}

static drdynvc_known_channel_t
drdynvc_find_channel_type(const char *name)
{
	unsigned i;

	for (i = 0; i < array_length(knownChannels); i++)
	{
		if (strcmp(knownChannels[i].name, name) == 0)
			return knownChannels[i].type;
	}

	// TODO: replace with proper registration of announced ecam sub channels
	if (strstr(name, "RDCamera_Device_") == name)
		return DRDYNVC_CHANNEL_CAM;

	return DRDYNVC_CHANNEL_UNKNOWN;
}

static drdynvc_conv_info_t *
drdynvc_get_conversation_data(packet_info *pinfo)
{
	conversation_t *conversation = rdp_find_main_conversation(pinfo);
	if (!conversation)
		return NULL;

	drdynvc_conv_info_t *info = (drdynvc_conv_info_t *)conversation_get_proto_data(conversation, proto_rdp_drdynvc);
	if (info == NULL) {
		info = wmem_new0(wmem_file_scope(), drdynvc_conv_info_t);
		info->channels = wmem_multimap_new(wmem_file_scope(), channel_hashFunc, channel_equalFunc);
		conversation_add_proto_data(conversation, proto_rdp_drdynvc, info);
	}

	return info;
}


static int
dissect_rdp_vlength(tvbuff_t *tvb, int hf_index, int offset, uint8_t vlen, proto_tree *tree, uint32_t *ret)
{
	int len;
	uint32_t value = 0;

	switch (vlen) {
	case 0:
		value = tvb_get_uint8(tvb, offset);
		len = 1;
		break;
	case 1:
		value = tvb_get_uint16(tvb, offset, ENC_LITTLE_ENDIAN);
		len = 2;
		break;
	case 2:
		value = tvb_get_uint32(tvb, offset, ENC_LITTLE_ENDIAN);
		len = 4;
		break;
	default:
		if (ret)
			*ret = 0;
		return 0;
	}

	proto_tree_add_uint(tree, hf_index, tvb, offset, len, value);
	if (ret)
		*ret = value;
	return len;
}

static const char *
find_channel_name_by_id(packet_info *pinfo, drdynvc_conv_info_t *dyninfo, uint32_t dvcId) {
	drdynvc_channel_def_t *dynChannel = wmem_multimap_lookup32_le(dyninfo->channels, &dvcId, pinfo->num);
	if (dynChannel)
		return dynChannel->name;

	return NULL;
}

static drdynvc_pinfo_t *getDrDynPacketInfo(packet_info *pinfo)
{
	drdynvc_pinfo_t *ret = p_get_proto_data(wmem_file_scope(), pinfo, proto_rdp_drdynvc, DRDYNVC_CHANNEL_PDUS_KEY);
	if (ret)
		return ret;

	ret = wmem_alloc(wmem_file_scope(), sizeof(*ret));
	ret->pdus = wmem_tree_new(wmem_file_scope());

	p_set_proto_data(wmem_file_scope(), pinfo, proto_rdp_drdynvc, DRDYNVC_CHANNEL_PDUS_KEY, ret);
	return ret;
}

static int
dissect_rdp_drdynvc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *parent_tree, void *data _U_)
{
	proto_item *item;
	proto_tree *tree;
	unsigned offset = 0;
	uint8_t cbIdSpCmd, cmdId;
	uint8_t cbId, Len;
	bool haveChannelId, havePri, haveLen;
	bool isServerTarget = rdp_isServerAddressTarget(pinfo);
	uint32_t channelId = 0;
	uint32_t fullPduLen = 0;
	drdynvc_conv_info_t *info;
	drdynvc_channel_def_t *channel = NULL;

	col_set_str(pinfo->cinfo, COL_PROTOCOL, "DRDYNVC");
	col_clear(pinfo->cinfo, COL_INFO);

	parent_tree = proto_tree_get_root(parent_tree);
	item = proto_tree_add_item(parent_tree, proto_rdp_drdynvc, tvb, 0, -1, ENC_NA);
	tree = proto_item_add_subtree(item, ett_rdp_drdynvc);

	cbIdSpCmd = tvb_get_uint8(tvb, offset);
	cmdId = (cbIdSpCmd >> 4) & 0xf;
	cbId = (cbIdSpCmd & 0x3);

	haveChannelId = true;
	havePri = false;
	haveLen = false;
	switch (cmdId) {
		case DRDYNVC_CREATE_REQUEST_PDU:
			havePri = true;
			break;
		case DRDYNVC_DATA_FIRST_PDU:
			haveLen = true;
			break;
		case DRDYNVC_DATA_FIRST_COMPRESSED_PDU:
			haveLen = true;
			break;
		case DRDYNVC_CAPABILITY_REQUEST_PDU:
		case DRDYNVC_SOFT_SYNC_REQUEST_PDU:
		case DRDYNVC_SOFT_SYNC_RESPONSE_PDU:
			haveChannelId = false;
			break;
		default:
			break;
	}

	proto_tree_add_item(tree, hf_rdp_drdynvc_cbId, tvb, offset, 1, ENC_NA);
	if (havePri)
            proto_tree_add_item(tree, hf_rdp_drdynvc_pri, tvb, offset, 1, ENC_NA);
	else
            proto_tree_add_item(tree, hf_rdp_drdynvc_sp, tvb, offset, 1, ENC_NA);
	proto_tree_add_item(tree, hf_rdp_drdynvc_cmd, tvb, offset, 1, ENC_NA);

	offset++;

	info = drdynvc_get_conversation_data(pinfo);
	if (!info)
		return offset;

	if (haveChannelId) {
            offset += dissect_rdp_vlength(tvb, hf_rdp_drdynvc_channelId, offset, cbId, tree, &channelId);

            channel = wmem_multimap_lookup32_le(info->channels, &channelId, pinfo->num);
#if 0
            if (channel)
                    printf("%d: channels=%p haveChannelId and channel (0x%x) %s\n", pinfo->num, info->channels, channelId, channel->name);
            else
                    printf("%d: channels=%p haveChannelId and no channel for 0x%x\n", pinfo->num, info->channels, channelId);
#endif
	}

	if (haveLen) {
            Len = (cbIdSpCmd >> 2) & 0x3;
            offset += dissect_rdp_vlength(tvb, hf_rdp_drdynvc_length, offset, Len, tree, &fullPduLen);
	}

	switch (cmdId) {
		case DRDYNVC_CREATE_REQUEST_PDU:
			if (!isServerTarget) {
				unsigned nameLen = tvb_strsize(tvb, offset);

				char *channelName = NULL;
				proto_tree_add_item_ret_display_string(tree, hf_rdp_drdynvc_channelName, tvb, offset, -1, ENC_ASCII, pinfo->pool, &channelName);

				col_append_sep_fstr(pinfo->cinfo, COL_INFO, ",", "CreateChannel Request(%s)", channelName);

				if (!PINFO_FD_VISITED(pinfo)) {
					channel = wmem_alloc(wmem_file_scope(), sizeof(*channel));
					channel->channelId = channelId;
					channel->name = (char*)tvb_get_string_enc(wmem_file_scope(), tvb, offset, nameLen, ENC_ASCII);
					channel->type = drdynvc_find_channel_type(channel->name);
					channel->createFrameId = pinfo->num;
					channel->createConfirmFrameId = 0;
					drdynvc_pending_packet_init(&channel->pending_cs, pinfo->num);
					drdynvc_pending_packet_init(&channel->pending_sc, pinfo->num);
					/* the zgfx contexts are large, create them on the first compressed PDU */
					channel->zgfx_cs = NULL;
					channel->zgfx_sc = NULL;

					wmem_multimap_insert32(info->channels, &channel->channelId, pinfo->num, channel);
#if 0
					printf("%d: adding new channel %s 0x%x, channels=%p\n", pinfo->num, channel->name, channelId, info->channels);
#endif
				}

				if (channel && channel->createConfirmFrameId) {
					proto_item_set_generated(
							proto_tree_add_uint(tree, hf_rdp_drdynvc_createresp_frameid, tvb, 0, 0, channel->createConfirmFrameId)
					);
				}

			} else {
				char *channelName = "unknown";
				proto_tree_add_item(tree, hf_rdp_drdynvc_creationStatus, tvb, offset, 4, ENC_LITTLE_ENDIAN);

				if (channel) {
					proto_item_set_generated(
						proto_tree_add_string_format_value(tree, hf_rdp_drdynvc_createresp_channelname, tvb, offset, 0, NULL, "%s", channel->name)
					);

					if (!PINFO_FD_VISITED(pinfo)) {
						if (!channel->createConfirmFrameId)
							channel->createConfirmFrameId = pinfo->num;
					}

					if (channel->createFrameId) {
						proto_item_set_generated(
								proto_tree_add_uint(tree, hf_rdp_drdynvc_createreq_frameid, tvb, 0, 0, channel->createFrameId)
						);
					}
					channelName = channel->name;
				}
				col_append_sep_fstr(pinfo->cinfo, COL_INFO, ",", "CreateChannel Response(%s)", channelName);

			}
			break;
		case DRDYNVC_CAPABILITY_REQUEST_PDU: {
			/* Pad */
			proto_tree_add_item(tree, hf_rdp_drdynvc_pad, tvb, offset, 1, ENC_NA);
			offset++;

			uint32_t version;
			proto_tree_add_item_ret_uint(tree, hf_rdp_drdynvc_capa_version, tvb, offset, 2, ENC_LITTLE_ENDIAN, &version);
			offset += 2;

			if (!isServerTarget) {
				col_append_sep_str(pinfo->cinfo, COL_INFO, ",", "Capabilities request");

				if (version > 1) {
					proto_tree_add_item(tree, hf_rdp_drdynvc_capa_prio0, tvb, offset, 2, ENC_LITTLE_ENDIAN);
					offset += 2;
					proto_tree_add_item(tree, hf_rdp_drdynvc_capa_prio1, tvb, offset, 2, ENC_LITTLE_ENDIAN);
					offset += 2;
					proto_tree_add_item(tree, hf_rdp_drdynvc_capa_prio2, tvb, offset, 2, ENC_LITTLE_ENDIAN);
					offset += 2;
					proto_tree_add_item(tree, hf_rdp_drdynvc_capa_prio3, tvb, offset, 2, ENC_LITTLE_ENDIAN);
					offset += 2;
				}
			} else {
				col_append_sep_str(pinfo->cinfo, COL_INFO, ",", "Capabilities response");
			}
			break;
		}
		case DRDYNVC_DATA_FIRST_PDU:
		case DRDYNVC_DATA_FIRST_COMPRESSED_PDU: {
			col_append_sep_str(pinfo->cinfo, COL_INFO, ",", (cmdId == DRDYNVC_DATA_FIRST_PDU) ? "Data first" : "Data compressed first");

			if (channel) {
				drdynvc_pdu_info_t *pduInfo = NULL;
				drdynvc_pending_packet_t *pendingPacket = isServerTarget ? &channel->pending_cs : &channel->pending_sc;
				int payloadLen = tvb_reported_length_remaining(tvb, offset);
				bool isSinglePacket = (fullPduLen <= (uint32_t)payloadLen);
				drdynvc_pinfo_t *drdynvcPinfo = getDrDynPacketInfo(pinfo);
				uint32_t key = crc32_ccitt_tvb_offset(tvb, offset, payloadLen);

				proto_item_set_generated(
					proto_tree_add_string_format_value(tree, hf_rdp_drdynvc_createresp_channelname, tvb, offset, 0, NULL, "%s", channel->name)
				);

				proto_item_set_generated(
					proto_tree_add_string_format_value(tree, hf_rdp_drdynvc_data_progress, tvb, offset, 0, NULL, "0-%d/%d", payloadLen, fullPduLen)
				);

				if (!PINFO_FD_VISITED(pinfo)) {
					tvbuff_t *input = tvb;
					int offset2 = offset;

					if (cmdId == DRDYNVC_DATA_FIRST_COMPRESSED_PDU) {
						zgfx_context_t **compressorp = isServerTarget ? &channel->zgfx_cs : &channel->zgfx_sc;
						zgfx_context_t *compressor;
						if (!*compressorp)
							*compressorp = zgfx_context_new(wmem_file_scope());
						compressor = *compressorp;
						input = rdp8_decompress(compressor, wmem_file_scope(), tvb, offset);
						if (input) {
							/* free the tvb with this packet; the data is file scope */
							tvb_set_child_real_data_tvbuff(tvb, input);
							offset2 = 0;
							add_new_data_source(pinfo, input, "decompressed dynvc");
						} else {
							/* decompression failed, keep the raw data */
							input = tvb;
						}
					}

					if (!isSinglePacket) {
						if (pendingPacket->chunks)
							wmem_destroy_array(pendingPacket->chunks);
						pendingPacket->chunks = wmem_array_new(wmem_file_scope(), sizeof(drdynvc_pdu_info_t*));

						pduInfo = wmem_new0(wmem_file_scope(), drdynvc_pdu_info_t);
						pduInfo->reassembled = true;
						pduInfo->startReassemblyFrame = pinfo->num;
						pduInfo->progressStart = 0;
						pduInfo->progressEnd = fullPduLen;
						if (input != tvb)
							drdynvc_pdu_info_set_data(pduInfo, input);

						wmem_tree_insert32(drdynvcPinfo->pdus, key, pduInfo);
						wmem_array_append(pendingPacket->chunks, &pduInfo, 1);

						pendingPacket->packetLen = fullPduLen;
						pendingPacket->pendingLen = fullPduLen - payloadLen;
						pendingPacket->startFrame = pinfo->num;
						pendingPacket->currentPacket = wmem_array_new(wmem_file_scope(), 1);
						wmem_array_append(pendingPacket->currentPacket, tvb_get_ptr(input, offset2, payloadLen), payloadLen);
					} else {
#if 0
						if (pendingPacket->pendingLen || pendingPacket->chunks)
							printf("(%u) looks like we have a non completed packet...\n", pinfo->num);
#endif
						if (pendingPacket->chunks)
							wmem_destroy_array(pendingPacket->chunks);
						memset(pendingPacket, 0, sizeof(*pendingPacket));
					}
				} else {
					pduInfo = (drdynvc_pdu_info_t*)wmem_tree_lookup32(drdynvcPinfo->pdus, key);
				}

				if (isSinglePacket) {
					switch (channel->type) {
					case DRDYNVC_CHANNEL_EGFX:
						call_dissector(egfx_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_RAIL:
						call_dissector(rail_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_CLIPRDR:
						call_dissector(cliprdr_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_AUDIOUT:
						call_dissector(snd_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_AUDIN:
						call_dissector(audin_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_AUTH_REDIR:
						call_dissector(ear_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_CAM:
						call_dissector(ecam_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_DISPLAY:
						call_dissector(edisp_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_DR:
						call_dissector(rdpdr_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_TELEMETRY:
						if (isServerTarget) {
							call_dissector(telemetry_handle, tvb_new_subset_remaining(tvb, offset), pinfo, tree);
							break;
						}
						/* fall through */
					default:
						proto_tree_add_item(tree, hf_rdp_drdynvc_data, tvb, offset, -1, ENC_NA);
						break;
					}

					offset += payloadLen;
					return offset;
				}

			}

			proto_tree_add_item(tree, hf_rdp_drdynvc_data, tvb, offset, -1, ENC_NA);
			break;
		}
		case DRDYNVC_DATA_PDU:
		case DRDYNVC_DATA_COMPRESSED_PDU: {
			col_append_sep_str(pinfo->cinfo, COL_INFO, ",", (cmdId == DRDYNVC_DATA_PDU) ? "Data" : "Data compressed");

			if (channel) {
				tvbuff_t *targetTvb = NULL;

				proto_item_set_generated(
					proto_tree_add_string_format_value(tree, hf_rdp_drdynvc_createresp_channelname, tvb, offset, 0, NULL, "%s", channel->name)
				);

				drdynvc_pinfo_t *drdynvcPinfo = getDrDynPacketInfo(pinfo);
				drdynvc_pdu_info_t *pduInfo = NULL;
				int payloadLen = tvb_reported_length_remaining(tvb, offset);
				uint32_t key = crc32_ccitt_tvb_offset(tvb, offset, payloadLen);

				if (!PINFO_FD_VISITED(pinfo)) {
					drdynvc_pending_packet_t *pendingPacket = isServerTarget ? &channel->pending_cs : &channel->pending_sc;

					tvbuff_t *input = tvb;
					int offset2 = offset;

					if (cmdId == DRDYNVC_DATA_COMPRESSED_PDU) {
						zgfx_context_t **compressorp = isServerTarget ? &channel->zgfx_cs : &channel->zgfx_sc;
						zgfx_context_t *compressor;
						if (!*compressorp)
							*compressorp = zgfx_context_new(wmem_file_scope());
						compressor = *compressorp;
						input = rdp8_decompress(compressor, wmem_file_scope(), tvb, offset);
						if (input) {
							/* free the tvb with this packet; the data is file scope */
							tvb_set_child_real_data_tvbuff(tvb, input);
							offset2 = 0;
							add_new_data_source(pinfo, input, "decompressed dynvc");
						} else {
							/* decompression failed, keep the raw data */
							input = tvb;
						}
					}

					pduInfo = wmem_new0(wmem_file_scope(), drdynvc_pdu_info_t);

					if (pendingPacket->pendingLen) {
						/* we have a fragmented packet in progress */
						if ((uint32_t)payloadLen > pendingPacket->pendingLen) {
							// TODO: error
#if 0
							printf("num=%u error payload too big\n", pinfo->num);
#endif
							return offset;
						}

						pduInfo->reassembled = true;
						pduInfo->decodePayload = false;
						pduInfo->progressStart = pendingPacket->packetLen - pendingPacket->pendingLen;
						pduInfo->progressEnd = pduInfo->progressStart + payloadLen;
						pduInfo->packetLen = pendingPacket->packetLen;

						wmem_array_append(pendingPacket->chunks, &pduInfo, 1);

						pendingPacket->pendingLen -= payloadLen;
						wmem_array_append(pendingPacket->currentPacket, tvb_get_ptr(input, offset2, payloadLen), payloadLen);

						if (!pendingPacket->pendingLen) {
							/* last packet of the reassembly */
							int reassembled_len = wmem_array_get_count(pendingPacket->currentPacket);
							pduInfo->data = reassembled_len ? (const uint8_t *)wmem_array_get_raw(pendingPacket->currentPacket) : NULL;
							pduInfo->data_len = reassembled_len;
							pduInfo->decodePayload = true;
							pendingPacket->currentPacket = NULL;

							for (unsigned i = 0; i < wmem_array_get_count(pendingPacket->chunks); i++) {
								drdynvc_pdu_info_t *chunk = *(drdynvc_pdu_info_t **)wmem_array_index(pendingPacket->chunks, i);
								chunk->endReassemblyFrame = pinfo->num;
							}
							wmem_destroy_array(pendingPacket->chunks);
							pendingPacket->chunks = NULL;
						}
						wmem_tree_insert32(drdynvcPinfo->pdus, key, pduInfo);
					} else {
						/* single data packet */
						wmem_tree_insert32(drdynvcPinfo->pdus, key, pduInfo);
						pduInfo->reassembled = false;
						pduInfo->decodePayload = true;
						pduInfo->progressStart = 0;
						pduInfo->progressEnd = payloadLen;
						pduInfo->packetLen = payloadLen;
						if (input != tvb)
							drdynvc_pdu_info_set_data(pduInfo, input);
						pduInfo->startReassemblyFrame = pduInfo->endReassemblyFrame = pinfo->num;
					}
				} else {
					pduInfo = (drdynvc_pdu_info_t*)wmem_tree_lookup32(drdynvcPinfo->pdus, key);
				}

				if (pduInfo) {
					proto_item_set_generated(
						proto_tree_add_string_format_value(tree, hf_rdp_drdynvc_data_progress, tvb, offset, 0, NULL, "%d-%d/%d",
							pduInfo->progressStart, pduInfo->progressEnd, pduInfo->packetLen)
					);

					if (pduInfo->data) {
						targetTvb = tvb_new_child_real_data(tvb, pduInfo->data, pduInfo->data_len, pduInfo->data_len);
						add_new_data_source(pinfo, targetTvb, "Reassembled/decompressed DRDYNVC");
					} else {
						targetTvb = tvb_new_subset_remaining(tvb, offset);
					}

					if (pduInfo->endReassemblyFrame && (pduInfo->endReassemblyFrame != pinfo->num)) {
						// TODO: show a link to the end frame ?
					}
				}

				if (pduInfo && pduInfo->decodePayload) {
					switch (channel->type) {
					case DRDYNVC_CHANNEL_EGFX:
						call_dissector(egfx_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_RAIL:
						call_dissector(rail_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_CLIPRDR:
						call_dissector(cliprdr_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_AUDIOUT:
						call_dissector(snd_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_AUDIN:
						call_dissector(audin_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_AUTH_REDIR:
						call_dissector(ear_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_CAM:
						call_dissector(ecam_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_DISPLAY:
						call_dissector(edisp_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_DR:
						call_dissector(rdpdr_handle, targetTvb, pinfo, tree);
						break;
					case DRDYNVC_CHANNEL_TELEMETRY:
						if (isServerTarget) {
							call_dissector(telemetry_handle, targetTvb, pinfo, tree);
							break;
						}
						/* fall through */
					default:
						proto_tree_add_item(tree, hf_rdp_drdynvc_data, targetTvb, 0, -1, ENC_NA);
						break;
					}
					return tvb_reported_length(tvb);
				}
			}

			proto_tree_add_item(tree, hf_rdp_drdynvc_data, tvb, offset, -1, ENC_NA);
			return tvb_reported_length(tvb);
		}
		case DRDYNVC_SOFT_SYNC_REQUEST_PDU: {
			uint32_t ntunnels;
			uint32_t flags;

			col_set_str(pinfo->cinfo, COL_INFO, "SoftSync Request");

			/* Pad */
			proto_tree_add_item(tree, hf_rdp_drdynvc_pad, tvb, offset, 1, ENC_NA);
			offset++;

			proto_tree_add_item(tree, hf_rdp_drdynvc_softsync_req_length, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			offset += 4;

			proto_tree_add_item_ret_uint(tree, hf_rdp_drdynvc_softsync_req_flags, tvb, offset, 2, ENC_LITTLE_ENDIAN, &flags);
			offset += 2;
			// XXX: TODO should decode flags but they are always set to SOFT_SYNC_TCP_FLUSHED|SOFT_SYNC_CHANNEL_LIST_PRESENT

			proto_tree_add_item_ret_uint(tree, hf_rdp_drdynvc_softsync_req_ntunnels, tvb, offset, 2, ENC_LITTLE_ENDIAN, &ntunnels);
			offset += 2;

			if (flags & 0x02) { /* SOFT_SYNC_CHANNEL_LIST_PRESENT */
				proto_tree *tunnels_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_rdp_drdynvc_softsync_channels, NULL, "Channels");

				for (unsigned i = 0; i < ntunnels; i++) {
					uint16_t j;
					uint32_t tunnelType = tvb_get_uint32(tvb, offset, ENC_LITTLE_ENDIAN);
					uint16_t ndvcs = tvb_get_uint16(tvb, offset + 4, ENC_LITTLE_ENDIAN);
					int channelSz = 4 + 2 + (ndvcs * 4);
					proto_tree *channel_tree;
					const char *label = (tunnelType == 0x1) ? "Reliable channels" : "Lossy channels";

					channel_tree = proto_tree_add_subtree(tunnels_tree, tvb, offset, channelSz, ett_rdp_drdynvc_softsync_channel, NULL, label);

					proto_tree_add_item(channel_tree, hf_rdp_drdynvc_softsync_req_channel_tunnelType, tvb, offset, 4, ENC_LITTLE_ENDIAN);
					offset += 4;

					proto_tree_add_item(channel_tree, hf_rdp_drdynvc_softsync_req_channel_ndvc, tvb, offset, 2, ENC_LITTLE_ENDIAN);
					offset += 2;

					for (j = 0; j < ndvcs; j++, offset += 4) {
						proto_tree *dvc_tree;
						uint32_t dvcId;
						const char *showLabel;

						dvcId = tvb_get_uint32(tvb, offset, ENC_LITTLE_ENDIAN);
						showLabel = label = find_channel_name_by_id(pinfo, info, dvcId);
						if (!label)
							showLabel = "DVC";
						dvc_tree = proto_tree_add_subtree(channel_tree, tvb, offset, 4, ett_rdp_drdynvc_softsync_dvc, NULL, showLabel);
						proto_tree_add_item(dvc_tree, hf_rdp_drdynvc_softsync_req_channel_dvcid, tvb, offset, 4, ENC_LITTLE_ENDIAN);

						if (label) {
							proto_item *pi = proto_tree_add_string_format(dvc_tree, hf_rdp_drdynvc_channelName, tvb, offset, 4, label, "%s", label);
							proto_item_set_generated(pi);
						}
					}
				}
			}
			break;
		}
		case DRDYNVC_SOFT_SYNC_RESPONSE_PDU: {
			uint32_t ntunnels, i;

			col_set_str(pinfo->cinfo, COL_INFO, "SoftSync Response");

			/* Pad */
			proto_tree_add_item(tree, hf_rdp_drdynvc_pad, tvb, offset, 1, ENC_NA);
			offset++;

			proto_tree_add_item_ret_uint(tree, hf_rdp_drdynvc_softsync_resp_ntunnels, tvb, offset, 4, ENC_LITTLE_ENDIAN, &ntunnels);
			offset += 4;

			if (ntunnels) {
				proto_tree *tunnels_tree = proto_tree_add_subtree(tree, tvb, offset, 4, ett_rdp_drdynvc_softsync_dvc, NULL, "TunnelsToSwitch");
				for (i = 0; i < ntunnels; i++, offset += 4) {
					proto_tree_add_item(tunnels_tree, hf_rdp_drdynvc_softsync_resp_tunnel, tvb, offset, 4, ENC_LITTLE_ENDIAN);
				}
			}
			break;
		}
		case DRDYNVC_CLOSE_REQUEST_PDU: {
			col_set_str(pinfo->cinfo, COL_INFO, "Close request");
			if (channel) {
				proto_item_set_generated(
					proto_tree_add_string_format_value(tree, hf_rdp_drdynvc_channelName, tvb, offset, 0, NULL, "%s", channel->name)
				);
			}
			break;
		}
		default:
			break;
	}
	return offset;
}

void proto_register_rdp_drdynvc(void) {

	/* List of fields */
	static hf_register_info hf[] = {
		{ &hf_rdp_drdynvc_cbId,
		  { "ChannelId length", "rdp_drdynvc.cbid",
		    FT_UINT8, BASE_HEX, VALS(rdp_drdynvc_cbId_vals), 0x3,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_sp,
		  { "Sp", "rdp_drdynvc.sp",
			FT_UINT8, BASE_HEX, NULL, 0xc,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_pri,
		  { "Pri", "rdp_drdynvc.pri",
			FT_UINT8, BASE_HEX, VALS(rdp_drdynvc_prio_vals), 0xc,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_cmd,
		  { "PDU type", "rdp_drdynvc.cmd",
			FT_UINT8, BASE_HEX, VALS(rdp_drdynvc_cmd_vals), 0xf0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_capa_version,
		  { "Version", "rdp_drdynvc.capabilities.version",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_capa_prio0,
		  { "Priority charge 0", "rdp_drdynvc.capabilities.prioritycharge0",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_capa_prio1,
		  { "Priority charge 1", "rdp_drdynvc.capabilities.prioritycharge1",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_capa_prio2,
		  { "Priority charge 2", "rdp_drdynvc.capabilities.prioritycharge2",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_capa_prio3,
		  { "Priority charge 3", "rdp_drdynvc.capabilities.prioritycharge3",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_pad,
		  { "Padding", "rdp_drdynvc.pad",
			FT_UINT8, BASE_HEX, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_channelId,
		  { "Channel Id", "rdp_drdynvc.channelId",
			FT_UINT32, BASE_HEX, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_length,
		  { "Length", "rdp_drdynvc.length",
			FT_UINT32, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_channelName,
		  { "Channel Name", "rdp_drdynvc.channelName",
			FT_STRINGZ, BASE_NONE, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_creationStatus,
		  { "Creation status", "rdp_drdynvc.createresponse.status",
			FT_INT32, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_req_length,
		  { "Length", "rdp_drdynvc.softsyncreq.length",
			FT_UINT32, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_req_flags,
		  { "Flags", "rdp_drdynvc.softsyncreq.flags",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_req_ntunnels,
		  { "NumberOfTunnels", "rdp_drdynvc.softsyncreq.ntunnels",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_req_channel_tunnelType,
		  { "Tunnel type", "rdp_drdynvc.softsyncreq.channel.tunnelType",
			FT_UINT32, BASE_HEX, VALS(drdynvc_tunneltype_vals), 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_req_channel_ndvc,
		  { "Number of DVCs", "rdp_drdynvc.softsyncreq.channel.ndvcid",
			FT_UINT16, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_req_channel_dvcid,
		  { "DVC Id", "rdp_drdynvc.softsyncreq.channel.dvcid",
			FT_UINT32, BASE_HEX, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_resp_ntunnels,
		  { "Number of tunnels", "rdp_drdynvc.softsyncresp.ntunnels",
			FT_UINT32, BASE_DEC, NULL, 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_softsync_resp_tunnel,
		  { "Number of tunnels", "rdp_drdynvc.softsyncresp.tunnel",
			FT_UINT32, BASE_DEC, VALS(drdynvc_tunneltype_vals), 0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_createreq_frameid,
		  { "Created at framed id", "rdp_drdynvc.createreqframeid",
			FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_REQUEST), 0x0,
			NULL, HFILL }
		},
		{ &hf_rdp_drdynvc_createresp_frameid,
		  { "Create response at framed id", "rdp_drdynvc.createrespframeid",
			FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_RESPONSE), 0x0,
			NULL, HFILL }
		},
		{ &hf_rdp_drdynvc_createresp_channelname,
		  { "ChannelName", "rdp_drdynvc.createresp",
			FT_STRINGZ, BASE_NONE, NULL, 0x0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_data_progress,
		  { "DataProgress", "rdp_drdynvc.data_progress",
			FT_STRINGZ, BASE_NONE, NULL, 0x0,
			NULL, HFILL }},
		{ &hf_rdp_drdynvc_data,
		  { "Data", "rdp_drdynvc.data",
			FT_BYTES, BASE_NONE, NULL, 0,
			NULL, HFILL }},
	};

	/* List of subtrees */
	static int *ett[] = {
		&ett_rdp_drdynvc,
		&ett_rdp_drdynvc_softsync_channels,
		&ett_rdp_drdynvc_softsync_channel,
		&ett_rdp_drdynvc_softsync_dvc
	};

	proto_rdp_drdynvc = proto_register_protocol("RDP Dynamic Channel Protocol", "DRDYNVC", "rdp_drdynvc");
	/* Register fields and subtrees */
	proto_register_field_array(proto_rdp_drdynvc, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));

	register_dissector("rdp_drdynvc", dissect_rdp_drdynvc, proto_rdp_drdynvc);
}

void proto_reg_handoff_drdynvc(void) {
	egfx_handle = find_dissector("rdp_egfx");
	rail_handle = find_dissector("rdp_rail");
	rdpdr_handle = find_dissector("rdpdr");
	cliprdr_handle = find_dissector("rdp_cliprdr");
	snd_handle = find_dissector("rdp_snd");
	audin_handle = find_dissector("rdp_audin");
	ear_handle = find_dissector("rdp_ear");
	ecam_handle = find_dissector("rdp_ecam");
	edisp_handle = find_dissector("rdp_edisp");
	telemetry_handle = find_dissector("rdp_telemetry");
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local Variables:
 * c-basic-offset: 2
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * ex: set shiftwidth=2 tabstop=8 expandtab:
 * :indentSize=2:tabSize=8:noTabs=true:
 */
