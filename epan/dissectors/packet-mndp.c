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

#include <limits.h>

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

enum mndp_tlv_type {
	MNDP_TLV_MAC_ADDRESS			= 1,
	MNDP_TLV_UNPACK_SIMPLE			= 2,
	MNDP_TLV_UNPACK_UNCOMPRESS_HEADERS	= 3,
	MNDP_TLV_UNPACK_UNCOMPRESS_ALL		= 4,
	MNDP_TLV_IDENTITY			= 5,
	MNDP_TLV_REQUEST			= 6,
	MNDP_TLV_VERSION			= 7,
	MNDP_TLV_PLATFORM			= 8,
	MNDP_TLV_AGGREGATED_SIZE		= 9,
	MNDP_TLV_UPTIME				= 10,
	MNDP_TLV_SOFTWARE_ID			= 11,
	MNDP_TLV_BOARD				= 12,
	MNDP_TLV_IPV6				= 14,
	MNDP_TLV_IPV6_ADDRESS			= 15,
	MNDP_TLV_INTERFACE_NAME			= 16,
	MNDP_TLV_IPV4_ADDRESS			= 17,
	MNDP_TLV_RUNNING			= 18,
	MNDP_TLV_TTL				= 19,
};

static const value_string mndp_tlv_type_vals[] = {
	{ MNDP_TLV_MAC_ADDRESS,			"MAC-Address" },
	{ MNDP_TLV_UNPACK_SIMPLE,		"Unpack: simple" },
	{ MNDP_TLV_UNPACK_UNCOMPRESS_HEADERS,	"Unpack: uncompress-headers" },
	{ MNDP_TLV_UNPACK_UNCOMPRESS_ALL,	"Unpack: uncompress-all" },
	{ MNDP_TLV_IDENTITY,			"Identity" },
	{ MNDP_TLV_REQUEST,			"Request" },
	{ MNDP_TLV_VERSION,			"Version" },
	{ MNDP_TLV_PLATFORM,			"Platform" },
	{ MNDP_TLV_AGGREGATED_SIZE,		"Aggregated size" },
	{ MNDP_TLV_UPTIME,			"Uptime" },
	{ MNDP_TLV_SOFTWARE_ID,			"Software-ID" },
	{ MNDP_TLV_BOARD,			"Board" },
	{ MNDP_TLV_IPV6,			"IPv6" },
	{ MNDP_TLV_IPV6_ADDRESS,		"IPv6-Address" },
	{ MNDP_TLV_INTERFACE_NAME,		"Interface name" },
	{ MNDP_TLV_IPV4_ADDRESS,		"IPv4-Address" },
	{ MNDP_TLV_RUNNING,			"Running" },
	{ MNDP_TLV_TTL,				"TTL" },
	{ 0, NULL }
};

/* The TLVs are dissected by the dissectors registered in this table, keyed
 * by the TLV type. A dissector gets the value of the TLV as its tvb and no
 * data. */
static dissector_table_t mndp_tlv_table;

#define MNDP_LENGTH_VARIABLE	UINT_MAX

static void
mndp_fmt_ttl(char *buf, uint32_t value)
{
	if (value == 0)
		snprintf(buf, ITEM_LABEL_LENGTH, "0 (shutdown)");
	else
		snprintf(buf, ITEM_LABEL_LENGTH, "%u%s", value,
			unit_name_string_get_value(value, &units_second_seconds));
}

/* Checks the length of a TLV, unless it is MNDP_LENGTH_VARIABLE. If it is
 * invalid, adds an expert info and the value as data. */
static bool
mndp_check_tlv_length(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	uint32_t tlv_type, unsigned expected)
{
	unsigned length = tvb_reported_length(tvb);

	if (expected == MNDP_LENGTH_VARIABLE || length == expected)
		return true;

	proto_tree_add_expert_format(tree, pinfo, &ei_mndp_tlv_length_invalid,
		tvb, 0, length, "Invalid length %u for %s, expected %u", length,
		val_to_str_const(tlv_type, mndp_tlv_type_vals, "Unknown"),
		expected);
	if (length > 0)
		proto_tree_add_item(tree, hf_mndp_tlv_data, tvb, 0, length, ENC_NA);
	return false;
}

/* Adds a TLV made of a single field, after checking its length. */
static int
mndp_add_tlv_field(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	uint32_t tlv_type, int hf, unsigned length, unsigned encoding)
{
	if (mndp_check_tlv_length(tvb, pinfo, tree, tlv_type, length))
		proto_tree_add_item(tree, hf, tvb, 0, tvb_reported_length(tvb),
			encoding);
	return tvb_captured_length(tvb);
}

static int
dissect_mndp_tlv_mac_address(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_MAC_ADDRESS,
		hf_mndp_mac, 6, ENC_NA);
}

static int
dissect_mndp_tlv_unpack_simple(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_UNPACK_SIMPLE,
		hf_mndp_unpack_simple, 0, ENC_NA);
}

static int
dissect_mndp_tlv_unpack_uncompress_headers(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_UNPACK_UNCOMPRESS_HEADERS,
		hf_mndp_unpack_uncompress_headers, 0, ENC_NA);
}

static int
dissect_mndp_tlv_unpack_uncompress_all(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_UNPACK_UNCOMPRESS_ALL,
		hf_mndp_unpack_uncompress_all, 0, ENC_NA);
}

static int
dissect_mndp_tlv_identity(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_IDENTITY,
		hf_mndp_identity, MNDP_LENGTH_VARIABLE, ENC_ASCII);
}

static int
dissect_mndp_tlv_request(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_REQUEST,
		hf_mndp_request, 0, ENC_NA);
}

static int
dissect_mndp_tlv_version(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_VERSION,
		hf_mndp_version, MNDP_LENGTH_VARIABLE, ENC_ASCII);
}

static int
dissect_mndp_tlv_platform(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_PLATFORM,
		hf_mndp_platform, MNDP_LENGTH_VARIABLE, ENC_ASCII);
}

static int
dissect_mndp_tlv_aggregated_size(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_AGGREGATED_SIZE,
		hf_mndp_aggregated_size, 4, ENC_LITTLE_ENDIAN);
}

static int
dissect_mndp_tlv_uptime(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_UPTIME,
		hf_mndp_uptime, 4, ENC_TIME_SECS|ENC_LITTLE_ENDIAN);
}

static int
dissect_mndp_tlv_software_id(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_SOFTWARE_ID,
		hf_mndp_softwareid, MNDP_LENGTH_VARIABLE, ENC_ASCII);
}

static int
dissect_mndp_tlv_board(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_BOARD,
		hf_mndp_board, MNDP_LENGTH_VARIABLE, ENC_ASCII);
}

static int
dissect_mndp_tlv_ipv6(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_IPV6,
		hf_mndp_ipv6, 1, ENC_BIG_ENDIAN);
}

static int
dissect_mndp_tlv_ipv6_address(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_IPV6_ADDRESS,
		hf_mndp_ipv6address, 16, ENC_NA);
}

static int
dissect_mndp_tlv_interface_name(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_INTERFACE_NAME,
		hf_mndp_interfacename, MNDP_LENGTH_VARIABLE, ENC_ASCII);
}

static int
dissect_mndp_tlv_ipv4_address(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_IPV4_ADDRESS,
		hf_mndp_ipv4address, 4, ENC_BIG_ENDIAN);
}

static int
dissect_mndp_tlv_running(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	static int * const running_fields[] = {
		&hf_mndp_running_capsman,
		&hf_mndp_running_cmr,
		&hf_mndp_running_legacy_capsman,
		&hf_mndp_running_reserved,
		NULL
	};

	if (mndp_check_tlv_length(tvb, pinfo, tree, MNDP_TLV_RUNNING, 1))
		proto_tree_add_bitmask(tree, tvb, 0, hf_mndp_running,
			ett_mndp_running, running_fields, ENC_NA);
	return tvb_captured_length(tvb);
}

static int
dissect_mndp_tlv_ttl(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
	void *data _U_)
{
	return mndp_add_tlv_field(tvb, pinfo, tree, MNDP_TLV_TTL,
		hf_mndp_ttl, 1, ENC_BIG_ENDIAN);
}

static unsigned
dissect_tlv(tvbuff_t *tvb, packet_info *pinfo, proto_tree *mndp_tree,
	unsigned offset)
{
	uint32_t    tlv_type;
	uint32_t    tlv_length;
	proto_tree *tlv_tree;
	tvbuff_t   *value_tvb;

	tlv_type = tvb_get_ntohs(tvb, offset);
	tlv_length = tvb_get_ntohs(tvb, offset + 2);
	tlv_tree = proto_tree_add_subtree_format(mndp_tree, tvb,
		offset, tlv_length+4, ett_mndp_tlv_header, NULL,
		"T %u, L %u: %s", tlv_type, tlv_length,
		val_to_str_const(tlv_type, mndp_tlv_type_vals, "Unknown"));

	proto_tree_add_item(tlv_tree, hf_mndp_tlv_type,
		tvb, offset, 2, ENC_BIG_ENDIAN);
	offset += 2;
	proto_tree_add_item(tlv_tree, hf_mndp_tlv_length,
		tvb, offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	/* A dissector returns 0 for an empty TLV, even if it has added an
	 * item, so the data is only added to a TLV that is not empty. */
	value_tvb = tvb_new_subset_length(tvb, offset, tlv_length);
	if (!dissector_try_uint(mndp_tlv_table, tlv_type, value_tvb,
	    pinfo, tlv_tree) && tlv_length > 0)
		proto_tree_add_item(tlv_tree, hf_mndp_tlv_data,
			value_tvb, 0, tlv_length, ENC_NA);

	return offset + tlv_length;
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
	unsigned    offset = 0;
	unsigned    packet_length;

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
		offset = dissect_tlv(tvb, pinfo, mndp_tree, offset);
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
		{ "TlvType",	"mndp.tlv.type", FT_UINT16, BASE_DEC, VALS(mndp_tlv_type_vals),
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
	mndp_tlv_table = register_dissector_table("mndp.tlv.type",
		"MNDP TLV type", proto_mndp, FT_UINT16, BASE_DEC);
}

void
proto_reg_handoff_mndp(void)
{
	dissector_add_uint_with_preference("udp.port", PORT_MNDP, mndp_handle);
	heur_dissector_add("udp", dissect_mndp_heur, "MNDP over UDP", "mndp_udp", proto_mndp, HEURISTIC_DISABLE);

	dissector_add_uint("mndp.tlv.type", MNDP_TLV_MAC_ADDRESS,
		create_dissector_handle(dissect_mndp_tlv_mac_address, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_UNPACK_SIMPLE,
		create_dissector_handle(dissect_mndp_tlv_unpack_simple, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_UNPACK_UNCOMPRESS_HEADERS,
		create_dissector_handle(dissect_mndp_tlv_unpack_uncompress_headers, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_UNPACK_UNCOMPRESS_ALL,
		create_dissector_handle(dissect_mndp_tlv_unpack_uncompress_all, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_IDENTITY,
		create_dissector_handle(dissect_mndp_tlv_identity, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_REQUEST,
		create_dissector_handle(dissect_mndp_tlv_request, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_VERSION,
		create_dissector_handle(dissect_mndp_tlv_version, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_PLATFORM,
		create_dissector_handle(dissect_mndp_tlv_platform, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_AGGREGATED_SIZE,
		create_dissector_handle(dissect_mndp_tlv_aggregated_size, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_UPTIME,
		create_dissector_handle(dissect_mndp_tlv_uptime, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_SOFTWARE_ID,
		create_dissector_handle(dissect_mndp_tlv_software_id, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_BOARD,
		create_dissector_handle(dissect_mndp_tlv_board, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_IPV6,
		create_dissector_handle(dissect_mndp_tlv_ipv6, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_IPV6_ADDRESS,
		create_dissector_handle(dissect_mndp_tlv_ipv6_address, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_INTERFACE_NAME,
		create_dissector_handle(dissect_mndp_tlv_interface_name, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_IPV4_ADDRESS,
		create_dissector_handle(dissect_mndp_tlv_ipv4_address, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_RUNNING,
		create_dissector_handle(dissect_mndp_tlv_running, proto_mndp));
	dissector_add_uint("mndp.tlv.type", MNDP_TLV_TTL,
		create_dissector_handle(dissect_mndp_tlv_ttl, proto_mndp));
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
