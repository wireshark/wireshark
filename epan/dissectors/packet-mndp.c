/* packet-mndp.c
 * Routines for the disassembly of the Mikrotik Neighbor Discovery Protocol
 *
 * Copyright 2011 Joerg Mayer (see AUTHORS file)
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
  https://help.mikrotik.com/docs/spaces/ROS/pages/24805517/Neighbor+discovery

  The meaning of the header and of the TLVs 2-4, 6, 9, 14, 18 and 19 was
  found by sending messages to RouterOS 7.25.3 and comparing the neighbor
  table it shows, and by observing the messages sent by RouterOS 6.38-7.25
  and SwOS 2.7-2.20.

  The header is a 32-bit counter of the messages sent, in the byte order
  of the CPU of the sender (big-endian on MIPS, little-endian on x86 and
  ARM). A message made of a header only, or of a header and a request TLV,
  asks the receivers to send their announcement.

  TLVs 2-4 and 9 are sent when the unpacking of IP packing (/ip packing)
  is enabled: TLV 9 is the aggregated size.

  TODO:
  - Find out about TLV 13 (empty, sent by SwOS), which RouterOS ignores
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/tfs.h>
#include <epan/unit_strings.h>
void proto_register_mndp(void);
void proto_reg_handoff_mndp(void);

static dissector_handle_t mndp_handle;

/* protocol handles */
static int proto_mndp;

/* ett handles */
static int ett_mndp;
static int ett_mndp_tlv_header;
static int ett_mndp_running;

/* expert info */
static expert_field ei_mndp_tlv_length_invalid;

/* hf elements */
/* tlv generic */
static int hf_mndp_tlv_type;
static int hf_mndp_tlv_length;
static int hf_mndp_tlv_data;
/* header */
static int hf_mndp_counter;
/* tlvs */
static int hf_mndp_mac;
static int hf_mndp_softwareid;
static int hf_mndp_version;
static int hf_mndp_identity;
static int hf_mndp_uptime;
static int hf_mndp_platform;
static int hf_mndp_board;
static int hf_mndp_unpack_simple;
static int hf_mndp_unpack_uncompress_headers;
static int hf_mndp_unpack_uncompress_all;
static int hf_mndp_aggregated_size;
static int hf_mndp_request;
static int hf_mndp_ipv6;
static int hf_mndp_running;
static int hf_mndp_running_capsman;
static int hf_mndp_running_cmr;
static int hf_mndp_running_legacy_capsman;
static int hf_mndp_running_reserved;
static int hf_mndp_ttl;
static int hf_mndp_ipv6address;
static int hf_mndp_interfacename;
static int hf_mndp_ipv4address;

#define PORT_MNDP	5678 /* Not IANA registered */

/* ============= copy/paste/modify from value_string.[hc] ============== */
#define MNDP_LENGTH_VARIABLE -1

typedef struct _ext_value_string {
	uint32_t value;
	const char    *strptr;
	int length; /* expected length of the value, or MNDP_LENGTH_VARIABLE */
	unsigned encoding;
	int* hf_element;
	int (*specialfunction)(tvbuff_t *, packet_info *, proto_tree *, uint32_t,
			       uint32_t);
} ext_value_string;


static const char*
match_strextval_idx(uint32_t val, const ext_value_string *vs, int *idx) {
	int i = 0;

	if(vs) {
		while (vs[i].strptr) {
			if (vs[i].value == val) {
				if (idx)
					*idx = i;
				return vs[i].strptr;
			}
			i++;
		}
	}

	if (idx)
		*idx = -1;
	return NULL;
}

static const char*
extval_to_str_idx(wmem_allocator_t *pool, uint32_t val, const ext_value_string *vs, int *idx, const char *fmt) {
	const char *ret;

	if (!fmt)
		fmt="Unknown";

	ret = match_strextval_idx(val, vs, idx);
	if (ret != NULL)
		return ret;

	return wmem_strdup_printf(pool, fmt, val);
}
/* ============= end copy/paste/modify  ============== */

/* Forward decls needed by mndp_tunnel_tlv_vals et al */
static int dissect_tlv(tvbuff_t *tvb, packet_info *pinfo, proto_tree *mndp_tree,
	uint32_t offset, uint32_t length, const ext_value_string *value_array);

static int dissect_running(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	uint32_t offset, uint32_t length);

static const ext_value_string mndp_body_tlv_vals[] = {
	{  1, "MAC-Address",	6, ENC_NA, &hf_mndp_mac, NULL },
	{  2, "Unpack: simple",	0, ENC_NA, &hf_mndp_unpack_simple, NULL },
	{  3, "Unpack: uncompress-headers", 0, ENC_NA, &hf_mndp_unpack_uncompress_headers, NULL },
	{  4, "Unpack: uncompress-all", 0, ENC_NA, &hf_mndp_unpack_uncompress_all, NULL },
	{  5, "Identity",	MNDP_LENGTH_VARIABLE, ENC_ASCII, &hf_mndp_identity, NULL },
	{  6, "Request",	0, ENC_NA, &hf_mndp_request, NULL },
	{  7, "Version",	MNDP_LENGTH_VARIABLE, ENC_ASCII, &hf_mndp_version, NULL },
	{  8, "Platform",	MNDP_LENGTH_VARIABLE, ENC_ASCII, &hf_mndp_platform, NULL },
	{  9, "Aggregated size", 4, ENC_LITTLE_ENDIAN, &hf_mndp_aggregated_size, NULL },
	{ 10, "Uptime",		4, ENC_TIME_SECS|ENC_LITTLE_ENDIAN, &hf_mndp_uptime, NULL },
	{ 11, "Software-ID",	MNDP_LENGTH_VARIABLE, ENC_ASCII, &hf_mndp_softwareid, NULL },
	{ 12, "Board",		MNDP_LENGTH_VARIABLE, ENC_ASCII, &hf_mndp_board, NULL },
	{ 14, "IPv6",		1, ENC_BIG_ENDIAN, &hf_mndp_ipv6, NULL },
	{ 15, "IPv6-Address",	16, ENC_NA, &hf_mndp_ipv6address, NULL },
	{ 16, "Interface name", MNDP_LENGTH_VARIABLE, ENC_ASCII, &hf_mndp_interfacename, NULL },
	{ 17, "IPv4-Address",	4, ENC_BIG_ENDIAN, &hf_mndp_ipv4address, NULL },
	{ 18, "Running",	1, ENC_NA, NULL, dissect_running },
	{ 19, "TTL",		1, ENC_BIG_ENDIAN, &hf_mndp_ttl, NULL },

	{ 0, NULL, 0, 0, NULL, NULL }
};

static void
mndp_fmt_ttl(char *buf, uint32_t value)
{
	if (value == 0)
		snprintf(buf, ITEM_LABEL_LENGTH, "0 (shutdown)");
	else
		snprintf(buf, ITEM_LABEL_LENGTH, "%u%s", value,
			unit_name_string_get_value(value, &units_second_seconds));
}

static int
dissect_running(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree,
	uint32_t offset, uint32_t length)
{
	static int * const running_fields[] = {
		&hf_mndp_running_capsman,
		&hf_mndp_running_cmr,
		&hf_mndp_running_legacy_capsman,
		&hf_mndp_running_reserved,
		NULL
	};

	proto_tree_add_bitmask(tree, tvb, offset, hf_mndp_running,
		ett_mndp_running, running_fields, ENC_NA);
	return offset + length;
}

static int
dissect_tlv(tvbuff_t *tvb, packet_info *pinfo, proto_tree *mndp_tree,
	uint32_t offset, uint32_t length _U_, const ext_value_string *value_array)
{
	uint32_t    tlv_type;
	uint32_t    tlv_length;
	proto_item *tlv_tree;
	proto_item *type_item;
	int         type_index;
	uint32_t    tlv_end;

	tlv_type = tvb_get_ntohs(tvb, offset);
	tlv_length = tvb_get_ntohs(tvb, offset + 2);
	tlv_tree = proto_tree_add_subtree_format(mndp_tree, tvb,
		offset, tlv_length+4, ett_mndp_tlv_header, NULL,
		"T %d, L %d: %s",
		tlv_type,
		tlv_length,
		extval_to_str_idx(pinfo->pool, tlv_type, value_array, NULL, "Unknown"));

	type_item = proto_tree_add_item(tlv_tree, hf_mndp_tlv_type,
		tvb, offset, 2, ENC_BIG_ENDIAN);
	proto_item_append_text(type_item, " = %s",
		extval_to_str_idx(pinfo->pool, tlv_type, value_array,
			&type_index, "Unknown"));
	offset += 2;
	proto_tree_add_item(tlv_tree, hf_mndp_tlv_length,
		tvb, offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	tlv_end = offset + tlv_length;

	if (type_index != -1 &&
	    value_array[type_index].length != MNDP_LENGTH_VARIABLE &&
	    (unsigned)value_array[type_index].length != tlv_length) {
		proto_tree_add_expert_format(tlv_tree, pinfo,
			&ei_mndp_tlv_length_invalid, tvb, offset, tlv_length,
			"Invalid length %u for %s, expected %d", tlv_length,
			value_array[type_index].strptr,
			value_array[type_index].length);
		if (tlv_length > 0)
			proto_tree_add_item(tlv_tree, hf_mndp_tlv_data,
				tvb, offset, tlv_length, ENC_NA);
		return tlv_end;
	}

	if ( type_index != -1 && value_array[type_index].hf_element) {
		proto_tree_add_item(tlv_tree,
			*(value_array[type_index].hf_element),
			tvb, offset, tlv_length, value_array[type_index].encoding);
	} else if (tlv_length > 0 &&
		   (type_index == -1 || !value_array[type_index].specialfunction)) {
		proto_tree_add_item(tlv_tree, hf_mndp_tlv_data,
			tvb, offset, tlv_length, ENC_NA);
	}
	if ( type_index != -1 && value_array[type_index].specialfunction ) {
		uint32_t newoffset;

		while (offset < tlv_end) {
			newoffset = value_array[type_index].specialfunction (
				tvb, pinfo, tlv_tree, offset, tlv_length);
			DISSECTOR_ASSERT(newoffset > offset);
			offset = newoffset;
		}
	}
	return tlv_end;
}

/* A request is a header only or a header and an empty request TLV. It is
 * only accepted on the MNDP port, as it is too short for the heuristic. */
static bool
test_mndp_request(tvbuff_t *tvb)
{
	unsigned length = tvb_reported_length(tvb);

	if (tvb_captured_length(tvb) != length)
		return false;
	if (length == 4)
		return true;
	return length == 8 && tvb_get_ntohs(tvb, 4) == 6 &&
	    tvb_get_ntohs(tvb, 6) == 0;
}

static int
dissect_mndp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
	proto_item *ti;
	proto_tree *mndp_tree;
	uint32_t    offset = 0;
	uint32_t    packet_length;

	col_set_str(pinfo->cinfo, COL_PROTOCOL, "MNDP");

	packet_length = tvb_reported_length(tvb);

	/* Header dissection */
	ti = proto_tree_add_item(tree, proto_mndp, tvb, offset, -1,
				 ENC_NA);
	mndp_tree = proto_item_add_subtree(ti, ett_mndp);

	proto_tree_add_item(mndp_tree, hf_mndp_counter, tvb, offset, 4, ENC_NA);
	offset += 4;

	if (test_mndp_request(tvb))
		col_set_str(pinfo->cinfo, COL_INFO, "Request");

	while (offset < packet_length) {
		offset = dissect_tlv(tvb, pinfo, mndp_tree,
				     offset, 0, mndp_body_tlv_vals);
	}

	return offset;
}

static bool
test_mndp(tvbuff_t *tvb)
{
	/* Observed captures of MNDP always seem to have port 5678 as both
	 * the source and destination port, and have a broadcast destination IP
	 * and destination MAC address (if we have those layers.)
	 * The TLVs are mostly transmitted in increasing type order, but
	 * RouterOS 7 sends the IPv6-Address after the TTL.
	 * TLV type 1 (MAC-Address) appears to be mandatory (and thus first),
	 * and always has length 6.
	 * We could also step through all the TLVs to see if the types and
	 * lengths are reasonable.
	 * Any of these could be used to strengthen the heuristic further.
	 */
	unsigned offset = 0;
	unsigned type, length;
	/* Minimum of 8 bytes, 4 Bytes header + 1 TLV-header */
	if ( tvb_captured_length(tvb) < 8) {
		return false;
	}
	offset += 4;
	type = tvb_get_uint16(tvb, offset, ENC_BIG_ENDIAN);
	if (type != 1) {
		return false;
	}
	offset += 2;
	length = tvb_get_uint16(tvb, offset, ENC_BIG_ENDIAN);
	if (length != 6) {
		return false;
	}
	offset += 2;
	/* Length does *not* include the type and length fields. */
	if (tvb_reported_length_remaining(tvb, offset) < length) {
		return false;
	}
	offset += length;
	/* If there's more data left, it should be another TLV. */
	if (tvb_reported_length_remaining(tvb, offset) > 0 &&
	    tvb_reported_length_remaining(tvb, offset) < 4) {
		return false;
	}
	return true;
}

static bool
dissect_mndp_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
	if ( !test_mndp(tvb) ) {
		return false;
	}
	dissect_mndp(tvb, pinfo, tree);
	return true;
}

static int
dissect_mndp_static(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
	if ( !test_mndp(tvb) && !test_mndp_request(tvb) ) {
		return 0;
	}
	return dissect_mndp(tvb, pinfo, tree);
}

void
proto_register_mndp(void)
{
	static hf_register_info hf[] = {

	/* TLV fields */
		{ &hf_mndp_tlv_type,
		{ "TlvType",	"mndp.tlv.type", FT_UINT16, BASE_DEC, NULL,
			0x0, NULL, HFILL }},

		{ &hf_mndp_tlv_length,
		{ "TlvLength",	"mndp.tlv.length", FT_UINT16, BASE_DEC, NULL,
			0x0, NULL, HFILL }},

		{ &hf_mndp_tlv_data,
		{ "TlvData",   "mndp.tlv.data", FT_BYTES, BASE_NONE, NULL,
			0x0, NULL, HFILL }},

	/* MNDP header */
		{ &hf_mndp_counter,
		{ "Counter",	"mndp.counter", FT_BYTES, BASE_NONE, NULL,
			0x0, "Counter of the messages sent, 32 bits in the byte order of the sender", HFILL }},

	/* MNDP tunnel data */
		{ &hf_mndp_mac,
		{ "MAC-Address",	"mndp.mac", FT_ETHER, BASE_NONE, NULL,
			0x0, NULL, HFILL }},

		{ &hf_mndp_softwareid,
		{ "Software-ID", "mndp.softwareid", FT_STRING, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_version,
		{ "Version", "mndp.version", FT_STRING, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_identity,
		{ "Identity", "mndp.identity", FT_STRING, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_uptime,
		{ "Uptime", "mndp.uptime", FT_RELATIVE_TIME, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_aggregated_size,
		{ "Aggregated size", "mndp.aggregated_size", FT_UINT32, BASE_DEC|BASE_UNIT_STRING, UNS(&units_byte_bytes),
				0x0, "Maximum size of the packets aggregated by IP packing", HFILL }},

		{ &hf_mndp_platform,
		{ "Platform", "mndp.platform", FT_STRING, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_board,
		{ "Board", "mndp.board", FT_STRING, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_unpack_simple,
		{ "Unpack: simple", "mndp.unpack.simple", FT_NONE, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_unpack_uncompress_headers,
		{ "Unpack: uncompress-headers", "mndp.unpack.uncompress_headers", FT_NONE, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_unpack_uncompress_all,
		{ "Unpack: uncompress-all", "mndp.unpack.uncompress_all", FT_NONE, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_request,
		{ "Request", "mndp.request", FT_NONE, BASE_NONE, NULL,
				0x0, "Asks the receivers to send their announcement", HFILL }},

		{ &hf_mndp_ipv6,
		{ "IPv6", "mndp.ipv6", FT_BOOLEAN, BASE_NONE, TFS(&tfs_enabled_disabled),
				0x0, NULL, HFILL }},

		{ &hf_mndp_running,
		{ "Running", "mndp.running", FT_UINT8, BASE_HEX, NULL,
				0x0, "Wireless controllers running on the sender", HFILL }},

		{ &hf_mndp_running_capsman,
		{ "CAPsMAN", "mndp.running.capsman", FT_BOOLEAN, 8, NULL,
				0x01, NULL, HFILL }},

		{ &hf_mndp_running_cmr,
		{ "CMR", "mndp.running.cmr", FT_BOOLEAN, 8, NULL,
				0x02, NULL, HFILL }},

		{ &hf_mndp_running_legacy_capsman,
		{ "Legacy CAPsMAN", "mndp.running.legacy_capsman", FT_BOOLEAN, 8, NULL,
				0x04, NULL, HFILL }},

		{ &hf_mndp_running_reserved,
		{ "Reserved", "mndp.running.reserved", FT_UINT8, BASE_HEX, NULL,
				0xf8, NULL, HFILL }},

		{ &hf_mndp_ttl,
		{ "TTL", "mndp.ttl", FT_UINT8, BASE_CUSTOM, CF_FUNC(mndp_fmt_ttl),
				0x0, "Time to live of the neighbor, 0 when the sender shuts down", HFILL }},

		{ &hf_mndp_ipv6address,
		{ "IPv6-Address", "mndp.ipv6address", FT_IPv6, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_interfacename,
		{ "Interface name", "mndp.interfacename", FT_STRING, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

		{ &hf_mndp_ipv4address,
		{ "IPv4-Address", "mndp.ipv4address", FT_IPv4, BASE_NONE, NULL,
				0x0, NULL, HFILL }},

	};
	static int *ett[] = {
		&ett_mndp,
		&ett_mndp_tlv_header,
		&ett_mndp_running,
	};
	static ei_register_info ei[] = {
		{ &ei_mndp_tlv_length_invalid,
		{ "mndp.tlv.length.invalid", PI_MALFORMED, PI_ERROR,
			"Invalid TLV length", EXPFILL }},
	};
	expert_module_t *expert_mndp;

	proto_mndp = proto_register_protocol("Mikrotik Neighbor Discovery Protocol", "MNDP", "mndp");
	proto_register_field_array(proto_mndp, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));
	expert_mndp = expert_register_protocol(proto_mndp);
	expert_register_field_array(expert_mndp, ei, array_length(ei));

	mndp_handle = register_dissector("mndp", dissect_mndp_static, proto_mndp);
}

void
proto_reg_handoff_mndp(void)
{
	dissector_add_uint_with_preference("udp.port", PORT_MNDP, mndp_handle);
	heur_dissector_add("udp", dissect_mndp_heur, "MNDP over UDP", "mndp_udp", proto_mndp, HEURISTIC_DISABLE);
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
