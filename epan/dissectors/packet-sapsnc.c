/* packet-sapsnc.c
 * Routines for SAP SNC (Secure Network Connection) dissection
 * Copyright 2022, Martin Gallo <martin.gallo [AT] gmail.com>
 * Code contributed by SecureAuth Corp.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * This is a basic dissector for the SAP Secure Network Connection protocol. It dissects the basic
 * SNC frame fields, and if the QoP (quality of protection) is only set to wrap/seal but not encrypt,
 * it can be used to extract the content and further dissect it on an upper layer.
 * Standard GSS tokens are handed to the matching GSS-API dissector. SAP's
 * CCL's X.509 and Kerberos SNC suites use a private SEQUENCE wrapper,
 * dissected as BER.
 *
 * Some details and example requests can be found in pysap's documentation: https://pysap.readthedocs.io/en/latest/protocols/SAPSNC.html.
 */

#include <config.h>

#include <epan/packet.h>
#include <epan/expert.h>

#include "packet-ber.h"
#include "packet-kerberos.h"

#include "packet-sapsnc.h"

#define SAPSNC_FIXED_HEADER_LEN 24U

/* SAP SNC Frame Type */
static const value_string sapsnc_frame_type_vals[] = {
    { 0x00, "REVERSE_REQ" },
    { 0x01, "INIT_REQ" },
    { 0x02, "INIT" },
    { 0x03, "INIT_ACK" },
    { 0x04, "ACCEPT" },
    { 0x05, "ACCEPT_ACK" },
    { 0x06, "ACCEPT_FAILED" },
    { 0x07, "DATA_OPEN" },
    { 0x08, "DATA_MIC/DATA_SIGNED" },
    { 0x09, "DATA_WRAP/DATA_SEALED" },
    { 0x0a, "SHUTDOWN" },
    { 0x0b, "SHUTDOWN_MSG" },
    { 0x0c, "REJECTED" },
    { 0x0d, "ERROR" },
    { 0x0e, "UNKNOWN" },
    { 0, NULL }
};

/* SNC Mech ID values */
static const value_string sapsnc_mech_id_vals[] = {
    { 0x00, "No security" },
    { 0x01, "Generic GSS-API v2 Mechanism" },
    { 0x02, "Kerberos 5/GSS-API v2" },
    { 0x03, "Secude 5 GSS-API v2" },
    { 0x04, "SAP's GSS-API v2 over NTLM(SSPI)" },
    { 0x05, "SPKM1 GSS-API v2 library" },
    { 0x06, "SPKM2 GSS-API v2 library" },
    { 0x07, "reserved ID" },
    { 0x08, "itsec" },
    { 0x09, "SDTI Connect Agent" },
    { 0x0a, "AccessMaster DCE" },
    { 0, NULL }
};

/* SNC Quality of protection values */
static const value_string sapsnc_qop_vals[] = {
    { 0x00, "INVALID" },
    { 0x01, "OPEN" },
    { 0x02, "INTEGRITY/SIGNED" },
    { 0x03, "PRIVACY/SEALED" },
    { 0x07, "MIN" },
    { 0x08, "DEFAULT" },
    { 0x09, "MAX" },
    { 0, NULL }
};


static int proto_sapsnc;

/* SNC Frame */
static int hf_sapsnc_frame;
static int hf_sapsnc_eye_catcher;
static int hf_sapsnc_frame_type;
static int hf_sapsnc_protocol_version;
static int hf_sapsnc_header_length;
static int hf_sapsnc_token_length;
static int hf_sapsnc_data_length;
static int hf_sapsnc_mech_id;
static int hf_sapsnc_flags;
static int hf_sapsnc_qop_flags;
static int hf_sapsnc_qop_min;
static int hf_sapsnc_qop_max;
static int hf_sapsnc_qop_use;
static int hf_sapsnc_ext_flags;
static int hf_sapsnc_ext_field_length;
static int hf_sapsnc_ext_field;
static int hf_sapsnc_token;
static int hf_sapsnc_data;
static int hf_sapsnc_gss_sequence;
static int hf_sapsnc_gss_oid;
static int hf_sapsnc_gss_messages;
static int hf_sapsnc_gss_message;
static int hf_sapsnc_gss_parameters;
static int hf_sapsnc_gss_cipher_suite;
static int hf_sapsnc_gss_random;
static int hf_sapsnc_gss_record_header;
static int hf_sapsnc_gss_sequence_number;
static int hf_sapsnc_gss_record_flags;
static int hf_sapsnc_gss_record_body;
static int hf_sapsnc_gss_kerberos_ticket;
static int hf_sapsnc_gss_key_transport;
static int hf_sapsnc_gss_exchange_public;
static int hf_sapsnc_gss_legacy_message;
static int hf_sapsnc_gss_legacy_marker;
static int hf_sapsnc_gss_legacy_selection;
static int hf_sapsnc_ext_slot;
static int hf_sapsnc_ext_slot_length;
static int hf_sapsnc_ext_slot_data;
static int hf_sapsnc_ext_mech_id;
static int hf_sapsnc_ext_name_token_id;
static int hf_sapsnc_ext_oid_length;
static int hf_sapsnc_ext_oid;
static int hf_sapsnc_ext_name_length;
static int hf_sapsnc_ext_name;

static int ett_sapsnc;
static int ett_sapsnc_token;
static int ett_sapsnc_gss_sequence;
static int ett_sapsnc_gss_messages;
static int ett_sapsnc_gss_message;
static int ett_sapsnc_ext_field;
static int ett_sapsnc_ext_slot;
static dissector_handle_t sapsnc_gssapi_handle;
static dissector_handle_t sapsnc_gssapi_verf_handle;
static dissector_handle_t sapsnc_ber_handle;

static int * const sapsnc_qop_fields[] = {
	&hf_sapsnc_qop_use,
	&hf_sapsnc_qop_max,
	&hf_sapsnc_qop_min,
	NULL
};

/* Expert info */
static expert_field ei_sapsnc_invalid_header_length;
static expert_field ei_sapsnc_invalid_extension;
static expert_field ei_sapsnc_invalid_gss_token;

static const uint8_t sapsnc_ccl_oid[] = { 0x06, 0x06, 0x2b, 0x24, 0x03, 0x01, 0x25, 0x01 };

static const value_string sapsnc_gss_message_vals[] = {
	{ 0xa1, "Client Hello" },
	{ 0xa2, "Server Hello" },
	{ 0xa3, "Key Exchange / Certificate" },
	{ 0xa4, "Certificate and Algorithm Request" },
	{ 0xa5, "Certificate Response" },
	{ 0xa6, "Key Transport / Exchange" },
	{ 0x87, "Finished" },
	{ 0xaa, "Reject" },
	{ 0, NULL }
};

/* CommonCryptoLib 8.6.4 SNC cipher suite IDs. */
static const value_string sapsnc_cipher_suite_vals[] = {
	{ 0x0001, "SNC_CL_RSA_AES256_SHA256" },
	{ 0x0002, "SNC_CL_RSA_AES128_RIPEMD160" },
	{ 0x0003, "SNC_CL_RSA_AES128_SHA1" },
	{ 0x0004, "SNC_CL_RSA_AES128_SHA256" },
	{ 0x0005, "SNC_CL_RSA_DES3_RIPEMD160" },
	{ 0x0006, "SNC_CL_RSA_DES3_SHA1" },
	{ 0x0007, "SNC_KERBEROS_AES256_SHA256" },
	{ 0x0008, "SNC_KERBEROS_AES128_SHA256" },
	{ 0x0009, "SNC_ECDHE_P256_AES256_SHA256" },
	{ 0x000a, "SNC_ECDHE_P384_AES256_SHA512" },
	{ 0x000b, "SNC_ECDHE_P521_AES256_SHA512" },
	{ 0x000c, "SNC_SR_RSA_AES256_SHA256" },
	{ 0x000d, "SNC_SR_RSA_AES128_SHA256" },
	{ 0, NULL }
};

typedef struct {
	unsigned value;
	unsigned end;
	unsigned start;
	int8_t ber_class;
	int32_t tag;
} sapsnc_tlv_t;

/* Only definite-length TLVs wholly inside the caller's field are interpreted. */
static bool
sapsnc_get_tlv(tvbuff_t *tvb, unsigned offset, unsigned limit, sapsnc_tlv_t *tlv)
{
	unsigned value;
	uint32_t length;
	bool constructed, indefinite;

	if (offset >= limit || !tvb_offset_exists(tvb, offset)) {
		return false;
	}
	tlv->start = offset;
	value = get_ber_identifier(tvb, offset, &tlv->ber_class, &constructed, &tlv->tag);
	value = get_ber_length(tvb, value, &length, &indefinite);
	if (indefinite || value > limit || length > limit - value ||
	    length > tvb_captured_length_remaining(tvb, value)) {
		return false;
	}
	tlv->value = value;
	tlv->end = value + length;
	return true;
}

static void
sapsnc_dissect_ber_content(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
			   unsigned offset, unsigned end)
{
	while (offset < end) {
		tvbuff_t *part;
		sapsnc_tlv_t tlv;

		if (!sapsnc_get_tlv(tvb, offset, end, &tlv)) {
			proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_gss_token,
					      tvb, offset, end - offset);
			return;
		}
		part = tvb_new_subset_length(tvb, offset, tlv.end - offset);
		bool protocol_writable = col_get_writable(pinfo->cinfo, COL_PROTOCOL);
		col_set_writable(pinfo->cinfo, COL_PROTOCOL, false);
		call_dissector(sapsnc_ber_handle, part, pinfo, tree);
		col_set_writable(pinfo->cinfo, COL_PROTOCOL, protocol_writable);
		offset = tlv.end;
	}
}

static void
sapsnc_dissect_ccl_record_content(tvbuff_t *tvb, packet_info *pinfo,
				   proto_tree *tree, const sapsnc_tlv_t *header,
				   unsigned end)
{
	sapsnc_tlv_t body;
	proto_item *item;
	if (header->end - header->value == 10 || header->end - header->value == 16) {
		item = proto_tree_add_item(tree, hf_sapsnc_gss_record_header, tvb,
					   header->value, header->end - header->value, ENC_NA);
		proto_tree *header_tree = proto_item_add_subtree(item, ett_sapsnc_gss_message);
		proto_tree_add_item(header_tree, hf_sapsnc_gss_sequence_number, tvb,
					    header->value, 8, ENC_BIG_ENDIAN);
		proto_tree_add_item(header_tree, hf_sapsnc_gss_record_flags, tvb,
					    header->value + 8, 2, ENC_BIG_ENDIAN);
	} else {
		proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_gss_token,
					      tvb, header->start, header->end - header->start);
		return;
	}
	if (header->end - header->value == 16) {
		if (tvb_get_uint8(tvb, header->value + 10) != 4 ||
		    tvb_get_uint8(tvb, header->value + 11) != 0x84 ||
		    tvb_get_ntohl(tvb, header->value + 12) != end - header->end) {
			proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_gss_token,
						      tvb, header->start, end - header->start);
			return;
		}
		proto_tree_add_item(tree, hf_sapsnc_gss_record_body, tvb,
					    header->end, end - header->end, ENC_NA);
	} else if (sapsnc_get_tlv(tvb, header->end, end, &body) &&
	           body.ber_class == BER_CLASS_UNI && body.tag == BER_UNI_TAG_OCTETSTRING &&
	           body.end == end) {
		proto_tree_add_item(tree, hf_sapsnc_gss_record_body, tvb,
					    body.value, body.end - body.value, ENC_NA);
	} else {
		proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_gss_token,
					      tvb, header->end, end - header->end);
	}
}

static void
sapsnc_dissect_ccl_finished_record(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
	sapsnc_tlv_t outer, oid, header;
	unsigned end = tvb_reported_length(tvb);
	if (!sapsnc_get_tlv(tvb, 0, end, &outer) || outer.tag != BER_UNI_TAG_SEQUENCE ||
	    outer.end != end || !sapsnc_get_tlv(tvb, outer.value, outer.end, &oid) ||
	    oid.end - outer.value != sizeof(sapsnc_ccl_oid) ||
	    tvb_memeql(tvb, outer.value, sapsnc_ccl_oid, sizeof(sapsnc_ccl_oid)) != 0 ||
	    !sapsnc_get_tlv(tvb, oid.end, outer.end, &header) ||
	    header.ber_class != BER_CLASS_UNI || header.tag != BER_UNI_TAG_OCTETSTRING) {
		proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_gss_token, tvb, 0, end);
		return;
	}
	proto_item *item = proto_tree_add_item(tree, hf_sapsnc_gss_sequence, tvb, 0, end, ENC_NA);
	proto_tree *record_tree = proto_item_add_subtree(item, ett_sapsnc_gss_sequence);
	asn1_ctx_t actx;
	asn1_ctx_init(&actx, ASN1_ENC_BER, true, pinfo);
	dissect_ber_object_identifier(false, &actx, record_tree, tvb, outer.value,
				      hf_sapsnc_gss_oid, NULL);
	sapsnc_dissect_ccl_record_content(tvb, pinfo, record_tree, &header, outer.end);
}

static void
sapsnc_dissect_ccl_token(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
	unsigned end = tvb_reported_length(tvb);
	unsigned offset;
	sapsnc_tlv_t outer, oid, field;
	proto_item *item;
	proto_tree *gss_tree;
	asn1_ctx_t actx;

	if (!sapsnc_get_tlv(tvb, 0, end, &outer) || outer.ber_class != BER_CLASS_UNI ||
	    outer.tag != BER_UNI_TAG_SEQUENCE || outer.end != end ||
	    !sapsnc_get_tlv(tvb, outer.value, outer.end, &oid) ||
	    oid.end - outer.value != sizeof(sapsnc_ccl_oid) ||
	    tvb_memeql(tvb, outer.value, sapsnc_ccl_oid, sizeof(sapsnc_ccl_oid)) != 0) {
		call_dissector(sapsnc_ber_handle, tvb, pinfo, tree);
		return;
	}

	item = proto_tree_add_item(tree, hf_sapsnc_gss_sequence, tvb, 0, end, ENC_NA);
	gss_tree = proto_item_add_subtree(item, ett_sapsnc_gss_sequence);
	asn1_ctx_init(&actx, ASN1_ENC_BER, true, pinfo);
	dissect_ber_object_identifier(false, &actx, gss_tree, tvb, outer.value,
				      hf_sapsnc_gss_oid, NULL);
	offset = oid.end;
	if (!sapsnc_get_tlv(tvb, offset, outer.end, &field)) {
		proto_tree_add_expert(gss_tree, pinfo, &ei_sapsnc_invalid_gss_token,
				      tvb, offset, outer.end - offset);
		return;
	}
	if (field.ber_class == BER_CLASS_UNI && field.tag == BER_UNI_TAG_OCTETSTRING) {
		sapsnc_dissect_ccl_record_content(tvb, pinfo, gss_tree, &field, outer.end);
	} else if (field.ber_class == BER_CLASS_CON && field.tag == 0 && field.end == outer.end) {
		proto_tree *messages;
		item = proto_tree_add_item(gss_tree, hf_sapsnc_gss_messages, tvb,
					   offset, field.end - offset, ENC_NA);
		messages = proto_item_add_subtree(item, ett_sapsnc_gss_messages);
		offset = field.value;
		while (offset < field.end) {
			sapsnc_tlv_t message;
			proto_tree *message_tree;
			uint8_t tag;
			if (!sapsnc_get_tlv(tvb, offset, field.end, &message)) {
				proto_tree_add_expert(messages, pinfo, &ei_sapsnc_invalid_gss_token,
						      tvb, offset, field.end - offset);
				break;
			}
			tag = tvb_get_uint8(tvb, offset);
			item = proto_tree_add_uint(messages, hf_sapsnc_gss_message, tvb,
						   offset, message.end - offset, tag);
			message_tree = proto_item_add_subtree(item, ett_sapsnc_gss_message);
			if (message.ber_class == BER_CLASS_CON && (message.tag == 1 || message.tag == 2)) {
				sapsnc_tlv_t params, random;
				if (sapsnc_get_tlv(tvb, message.value, message.end, &params) &&
				    params.ber_class == BER_CLASS_UNI && params.tag == BER_UNI_TAG_OCTETSTRING &&
				    sapsnc_get_tlv(tvb, params.end, message.end, &random) &&
				    random.ber_class == BER_CLASS_UNI && random.tag == BER_UNI_TAG_OCTETSTRING) {
					proto_tree_add_item(message_tree, hf_sapsnc_gss_parameters, tvb,
							    params.value, params.end - params.value, ENC_NA);
					if (message.tag == 2 && params.end - params.value == 8) {
						proto_tree_add_item(message_tree, hf_sapsnc_gss_cipher_suite, tvb,
								    params.value + 2, 2, ENC_BIG_ENDIAN);
					}
					proto_tree_add_item(message_tree, hf_sapsnc_gss_random, tvb,
							    random.value, random.end - random.value, ENC_NA);
					sapsnc_dissect_ber_content(tvb, pinfo, message_tree, random.end, message.end);
				} else {
					sapsnc_dissect_ber_content(tvb, pinfo, message_tree, message.value, message.end);
				}
			} else if (message.ber_class == BER_CLASS_CON && message.tag == 7) {
				tvbuff_t *record = tvb_new_subset_length(tvb, message.value,
									 message.end - message.value);
				sapsnc_dissect_ccl_finished_record(record, pinfo, message_tree);
			} else if (message.ber_class == BER_CLASS_CON && message.tag == 3) {
				sapsnc_tlv_t alternative, ticket;
				if (sapsnc_get_tlv(tvb, message.value, message.end, &alternative) &&
				    alternative.ber_class == BER_CLASS_CON && alternative.tag == 0 &&
				    alternative.end == message.end &&
				    sapsnc_get_tlv(tvb, alternative.value, alternative.end, &ticket) &&
				    ticket.ber_class == BER_CLASS_UNI &&
				    ticket.tag == BER_UNI_TAG_OCTETSTRING &&
				    ticket.end == alternative.end && ticket.end > ticket.value &&
				    tvb_get_uint8(tvb, ticket.value) == 0x61) {
					item = proto_tree_add_item(message_tree, hf_sapsnc_gss_kerberos_ticket,
							   tvb, ticket.value, ticket.end - ticket.value, ENC_NA);
					proto_tree *ticket_tree = proto_item_add_subtree(item, ett_sapsnc_gss_message);
					tvbuff_t *ticket_tvb = tvb_new_subset_length(tvb, ticket.value,
										 ticket.end - ticket.value);
					dissect_kerberos_main(ticket_tvb, pinfo, ticket_tree, false, NULL);
				} else {
					sapsnc_dissect_ber_content(tvb, pinfo, message_tree,
								   message.value, message.end);
				}
			} else if (message.ber_class == BER_CLASS_CON) {
				sapsnc_tlv_t exchange;
				if (message.tag == 6 &&
				    sapsnc_get_tlv(tvb, message.value, message.end, &exchange) &&
				    exchange.end == message.end && exchange.ber_class == BER_CLASS_CON &&
				    (exchange.tag == 2 || exchange.tag == 3)) {
					proto_tree_add_item(message_tree,
						exchange.tag == 2 ? hf_sapsnc_gss_key_transport :
						                    hf_sapsnc_gss_exchange_public,
						tvb, exchange.value, exchange.end - exchange.value, ENC_NA);
				} else {
					sapsnc_dissect_ber_content(tvb, pinfo, message_tree,
							   message.value, message.end);
				}
			}
			offset = message.end;
		}
	} else if (field.ber_class == BER_CLASS_UNI && field.tag == BER_UNI_TAG_SEQUENCE &&
	           field.end == outer.end) {
		bool client_hello = field.end - field.value >= 2 &&
			tvb_get_uint8(tvb, field.value) == 1 && tvb_get_uint8(tvb, field.value + 1) == 1;
		item = proto_tree_add_item(gss_tree, hf_sapsnc_gss_legacy_message, tvb,
					  field.start, field.end - field.start, ENC_NA);
		proto_tree *legacy_tree = proto_item_add_subtree(item, ett_sapsnc_gss_message);
		if (client_hello) {
			sapsnc_tlv_t marker, certificate;
			if (sapsnc_get_tlv(tvb, field.value + 2, field.end, &marker) &&
			    marker.tag == 0x17 &&
			    sapsnc_get_tlv(tvb, marker.end, field.end, &certificate) &&
			    certificate.tag == BER_UNI_TAG_SEQUENCE && certificate.end == field.end) {
				proto_tree_add_item(legacy_tree, hf_sapsnc_gss_legacy_marker, tvb,
						    marker.value, marker.end - marker.value, ENC_ASCII);
				sapsnc_dissect_ber_content(tvb, pinfo, legacy_tree,
							   certificate.start, certificate.end);
			}
		} else {
			sapsnc_dissect_ber_content(tvb, pinfo, legacy_tree,
							   field.value, field.end);
		}
	} else if (field.ber_class == BER_CLASS_UNI && field.tag == BER_UNI_TAG_NULL &&
	           field.end == outer.end && field.end - field.value >= 4 &&
	           tvb_get_uint8(tvb, field.value) == 1 &&
	           tvb_get_uint8(tvb, field.value + 2) == 1) {
		proto_tree_add_item(gss_tree, hf_sapsnc_gss_legacy_selection, tvb,
					    field.value, 4, ENC_NA);
		proto_tree_add_item(gss_tree, hf_sapsnc_gss_record_body, tvb,
					    field.value + 4, field.end - field.value - 4, ENC_NA);
	} else if (field.ber_class == BER_CLASS_UNI && field.tag == BER_UNI_TAG_NULL &&
	           field.end == outer.end) {
		proto_tree_add_item(gss_tree, hf_sapsnc_gss_record_body, tvb,
					    field.value, field.end - field.value, ENC_NA);
	} else {
		sapsnc_dissect_ber_content(tvb, pinfo, gss_tree, offset, outer.end);
	}
}

static void
sapsnc_dissect_extension_name(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
			      unsigned offset, unsigned end)
{
	uint16_t oid_length;
	uint32_t name_length;
	sapsnc_tlv_t oid;
	asn1_ctx_t actx;
	proto_item *item;
	proto_tree *name_tree;

	if (end - offset < 8 || tvb_get_ntohs(tvb, offset) != 0x0401) {
		proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_extension,
				      tvb, offset, end - offset);
		return;
	}
	proto_tree_add_item(tree, hf_sapsnc_ext_name_token_id, tvb, offset, 2, ENC_BIG_ENDIAN);
	offset += 2;
	proto_tree_add_item(tree, hf_sapsnc_ext_oid_length, tvb, offset, 2, ENC_BIG_ENDIAN);
	/* The OID length counts the complete BER TLV, including tag and length. */
	oid_length = tvb_get_ntohs(tvb, offset);
	offset += 2;
	if (oid_length > end - offset || !sapsnc_get_tlv(tvb, offset, offset + oid_length, &oid) ||
	    oid.ber_class != BER_CLASS_UNI || oid.tag != BER_UNI_TAG_OID ||
	    oid.end != offset + oid_length || end - oid.end < 4) {
		proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_extension,
				      tvb, offset, end - offset);
		return;
	}
	asn1_ctx_init(&actx, ASN1_ENC_BER, true, pinfo);
	dissect_ber_object_identifier(false, &actx, tree, tvb, offset, hf_sapsnc_ext_oid, NULL);
	offset = oid.end;
	proto_tree_add_item_ret_uint(tree, hf_sapsnc_ext_name_length, tvb, offset, 4,
				     ENC_BIG_ENDIAN, &name_length);
	offset += 4;
	if (name_length != end - offset) {
		proto_tree_add_expert(tree, pinfo, &ei_sapsnc_invalid_extension,
				      tvb, offset, end - offset);
		return;
	}
	item = proto_tree_add_item(tree, hf_sapsnc_ext_name, tvb, offset, name_length, ENC_NA);
	if (oid_length == sizeof(sapsnc_ccl_oid) &&
	    tvb_memeql(tvb, oid.end - oid_length, sapsnc_ccl_oid,
			  sizeof(sapsnc_ccl_oid)) == 0) {
		name_tree = proto_item_add_subtree(item, ett_sapsnc_gss_message);
		sapsnc_dissect_ber_content(tvb, pinfo, name_tree, offset, end);
	}
}

static void
sapsnc_dissect_extension(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
			 unsigned offset, unsigned length, uint32_t flags)
{
	unsigned end = offset + length;
	proto_item *item = proto_tree_add_item(tree, hf_sapsnc_ext_field, tvb, offset, length, ENC_NA);
	proto_tree *ext_tree = proto_item_add_subtree(item, ett_sapsnc_ext_field);

	for (unsigned slot = 0; slot < 32; slot++) {
		uint16_t slot_length;
		proto_tree *slot_tree;
		if (!(flags & (1U << slot))) {
			continue;
		}
		if (end - offset < 2) {
			proto_tree_add_expert(ext_tree, pinfo, &ei_sapsnc_invalid_extension,
					      tvb, offset, end - offset);
			return;
		}
		slot_length = tvb_get_ntohs(tvb, offset);
		if (slot_length > end - offset - 2) {
			proto_tree_add_expert(ext_tree, pinfo, &ei_sapsnc_invalid_extension,
					      tvb, offset, end - offset);
			return;
		}
		item = proto_tree_add_uint(ext_tree, hf_sapsnc_ext_slot, tvb,
						   offset, slot_length + 2, slot);
		slot_tree = proto_item_add_subtree(item, ett_sapsnc_ext_slot);
		proto_tree_add_item(slot_tree, hf_sapsnc_ext_slot_length, tvb, offset, 2, ENC_BIG_ENDIAN);
		offset += 2;
		if (slot == 0 && slot_length >= 2) {
			proto_tree_add_item(slot_tree, hf_sapsnc_ext_mech_id, tvb, offset, 2, ENC_BIG_ENDIAN);
			sapsnc_dissect_extension_name(tvb, pinfo, slot_tree, offset + 2,
						      offset + slot_length);
		} else if (slot == 0) {
			proto_tree_add_expert(slot_tree, pinfo, &ei_sapsnc_invalid_extension,
					      tvb, offset, slot_length);
		} else {
			proto_tree_add_item(slot_tree, hf_sapsnc_ext_slot_data, tvb,
						    offset, slot_length, ENC_NA);
		}
		offset += slot_length;
	}
	if (offset != end) {
		proto_tree_add_expert(ext_tree, pinfo, &ei_sapsnc_invalid_extension,
				      tvb, offset, end - offset);
	}
}


void proto_reg_handoff_sapsnc(void);
void proto_register_sapsnc(void);


/**
 * Dissect an SNC Frame. If data it's found for wrapped/signed frames, it
 * returns a new TVB buffer with the content. This function can be called
 * from any dissector that wants SNC frames to be decoded.
 */
tvbuff_t*
dissect_sapsnc_frame(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, uint32_t offset)
{
	tvbuff_t *next_tvb = NULL;
	uint8_t frame_type;
	uint32_t header_length, ext_field_length, ext_flags, token_length = 0, data_length = 0;
	int remaining;
	proto_item *sapsnc_frame = NULL, *sapsnc_header_length = NULL;
	proto_tree *sapsnc_frame_tree = NULL;

	/* Add the SNC Frame subtree */
	sapsnc_frame = proto_tree_add_item(tree, hf_sapsnc_frame, tvb, offset, -1, ENC_NA);
	sapsnc_frame_tree = proto_item_add_subtree(sapsnc_frame, ett_sapsnc);

	remaining = tvb_reported_length_remaining(tvb, offset);
	if (remaining < (int)SAPSNC_FIXED_HEADER_LEN) {
		expert_add_info_format(pinfo, sapsnc_frame, &ei_sapsnc_invalid_header_length, "SNC frame is shorter than %u bytes", SAPSNC_FIXED_HEADER_LEN);
		return NULL;
	}

	/* Eye catcher */
	proto_tree_add_item(sapsnc_frame_tree, hf_sapsnc_eye_catcher, tvb, offset, 8, ENC_ASCII);
	offset+=8;

	/* Frame type */
	proto_tree_add_item_ret_uint8(sapsnc_frame_tree, hf_sapsnc_frame_type, tvb, offset, 1, ENC_BIG_ENDIAN, &frame_type);
	offset+=1;

	/* Protocol version */
	proto_tree_add_item(sapsnc_frame_tree, hf_sapsnc_protocol_version, tvb, offset, 1, ENC_BIG_ENDIAN);
	offset+=1;

	/* Header length */
	sapsnc_header_length = proto_tree_add_item_ret_uint(sapsnc_frame_tree, hf_sapsnc_header_length, tvb, offset, 2, ENC_BIG_ENDIAN, &header_length);
	if (header_length < 10) {
		expert_add_info_format(pinfo, sapsnc_header_length, &ei_sapsnc_invalid_header_length, "Invalid header length %u", header_length);
		return NULL;
	}
	/* We subtracts the 10 bytes of the header already processed */
	header_length -= 10;

	/* Check the header length, it should be at least 24 bytes */
	if (header_length < 14){
		expert_add_info_format(pinfo, sapsnc_header_length, &ei_sapsnc_invalid_header_length, "Invalid header length %u", header_length);
		header_length = 14;
	} else {
		remaining = tvb_reported_length_remaining(tvb, offset);
		if (remaining < (int)header_length) {
			expert_add_info_format(pinfo, sapsnc_header_length, &ei_sapsnc_invalid_header_length, "Invalid captured length %d (reported %u)", remaining, header_length);
			header_length = remaining > 0 ? (uint32_t)remaining : 0;
		}
		/* The fixed fields below take 14 bytes; do not let the count wrap */
		if (header_length < 14) {
			header_length = 14;
		}
	}
	offset+=2;
	header_length-=2;

	/* Token length */
	proto_tree_add_item_ret_uint(sapsnc_frame_tree, hf_sapsnc_token_length, tvb, offset, 4, ENC_BIG_ENDIAN, &token_length);
	offset+=4;
	header_length-=4;

	/* Data length */
	proto_tree_add_item_ret_uint(sapsnc_frame_tree, hf_sapsnc_data_length, tvb, offset, 4, ENC_BIG_ENDIAN, &data_length);
	offset+=4;
	header_length-=4;

	/* Mech ID */
	proto_tree_add_item(sapsnc_frame_tree, hf_sapsnc_mech_id, tvb, offset, 2, ENC_BIG_ENDIAN);
	offset+=2;
	header_length-=2;

	proto_tree_add_item(sapsnc_frame_tree, hf_sapsnc_flags, tvb, offset, 2, ENC_BIG_ENDIAN);
	offset+=1;
	header_length-=1; /* Unknown flags (1 byte) */
	proto_tree_add_bitmask(sapsnc_frame_tree, tvb, offset, hf_sapsnc_qop_flags, ett_sapsnc,
			sapsnc_qop_fields, ENC_BIG_ENDIAN);

	offset+=1;
	header_length-=1;

	/* The extension occupies the remaining declared header bytes. */
	if (header_length >= 6 && tvb_reported_length_remaining(tvb, offset) >= header_length) {
		unsigned header_end = offset + header_length;
		/* Get the extra flags */
		proto_tree_add_item_ret_uint(sapsnc_frame_tree, hf_sapsnc_ext_flags, tvb, offset, 4,
					     ENC_BIG_ENDIAN, &ext_flags);
		offset+=4;

		/* Get the extra field length */
		proto_tree_add_item_ret_uint(sapsnc_frame_tree, hf_sapsnc_ext_field_length, tvb, offset, 2, ENC_BIG_ENDIAN, &ext_field_length);
		offset+=2;

		if (ext_field_length <= header_end - offset &&
		    ext_field_length <= tvb_captured_length_remaining(tvb, offset)) {
			sapsnc_dissect_extension(tvb, pinfo, sapsnc_frame_tree, offset,
						 ext_field_length, ext_flags);
		} else {
			proto_tree_add_expert(sapsnc_frame_tree, pinfo, &ei_sapsnc_invalid_extension,
					      tvb, offset, header_end - offset);
		}
		offset = header_end;
	} else if (header_length > 0) {
		expert_add_info_format(pinfo, sapsnc_frame, &ei_sapsnc_invalid_header_length,
				       "Invalid SNC extension header length %u", header_length);
		if (tvb_reported_length_remaining(tvb, offset) < header_length) {
			return NULL;
		}
		offset += header_length;
	}

	/* Token */
	remaining = tvb_reported_length_remaining(tvb, offset);
	if (token_length > 0 && remaining > 0) {
		if ((uint32_t)remaining < token_length) {
			expert_add_info_format(pinfo, sapsnc_frame, &ei_sapsnc_invalid_header_length, "SNC token length is invalid (remaining=%d, token_length=%u)", remaining, token_length);
			token_length = (uint32_t)remaining;
		}
		proto_item *token_item = proto_tree_add_item(sapsnc_frame_tree, hf_sapsnc_token,
							    tvb, offset, token_length, ENC_NA);
		proto_tree *token_tree = proto_item_add_subtree(token_item, ett_sapsnc_token);
		if (token_length <= tvb_captured_length_remaining(tvb, offset)) {
			tvbuff_t *token_tvb = tvb_new_subset_length(tvb, offset, token_length);
			uint8_t tag = tvb_get_uint8(token_tvb, 0);
			if (tag == 0x30 && sapsnc_ber_handle) {
				bool protocol_writable = col_get_writable(pinfo->cinfo, COL_PROTOCOL);
				/* CommonCryptoLib's X.509 mechanism is not an RFC 2743 APP 0 token. */
				col_set_writable(pinfo->cinfo, COL_PROTOCOL, false);
				sapsnc_dissect_ccl_token(token_tvb, pinfo, token_tree);
				col_set_writable(pinfo->cinfo, COL_PROTOCOL, protocol_writable);
			} else if ((frame_type == 0x08 || frame_type == 0x09) && sapsnc_gssapi_verf_handle && tag == 0x04) {
				call_dissector(sapsnc_gssapi_verf_handle, token_tvb, pinfo, token_tree);
			} else if (sapsnc_gssapi_handle && tag == 0x60) {
				call_dissector(sapsnc_gssapi_handle, token_tvb, pinfo, token_tree);
			}
		}
		offset+=token_length;
	}

	/* Data */
	remaining = tvb_reported_length_remaining(tvb, offset);
	if (data_length > 0 && remaining > 0) {
		if ((uint32_t)remaining < data_length) {
			expert_add_info_format(pinfo, sapsnc_frame, &ei_sapsnc_invalid_header_length, "SNC data length is invalid (remaining=%d, data_length=%u)", remaining, data_length);
			data_length = (uint32_t)remaining;
		}
		proto_tree_add_item(sapsnc_frame_tree, hf_sapsnc_data, tvb, offset, data_length, ENC_NA);

		/* If the frame contain data being wrapped or sealed, put it into a new tvb for
			further dissection of the upper layer */
		if ((frame_type == 0x07) || (frame_type == 0x08)) {
			next_tvb = tvb_new_subset_length(tvb, offset, data_length);
		}
	}
	return next_tvb;
}

/**
 * Dissects SNC packets
 */
static int
dissect_sapsnc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
	/* Add the protocol to the column. */
	col_set_str(pinfo->cinfo, COL_PROTOCOL, "SAPSNC");
	/* Clear out stuff in the info column */
	col_clear(pinfo->cinfo,COL_INFO);
	/* Call the SNC frame dissection function */
	dissect_sapsnc_frame(tvb, pinfo, tree, 0);

	return tvb_reported_length(tvb);
}

void
proto_register_sapsnc(void)
{
	static hf_register_info hf[] = {
		/* SNC Frame */
		{ &hf_sapsnc_frame,
			{ "SNC Frame", "sapsnc.frame", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_eye_catcher,
			{ "SNC Eye Catcher", "sapsnc.eyecatcher", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_frame_type,
			{ "SNC Frame Type", "sapsnc.frame.type", FT_UINT8, BASE_HEX, VALS(sapsnc_frame_type_vals), 0x0, NULL, HFILL }},
		{ &hf_sapsnc_protocol_version,
			{ "SNC Protocol Version", "sapsnc.frame.protocolversion", FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_header_length,
			{ "SNC Header length", "sapsnc.frame.header_length", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_token_length,
			{ "SNC Token length", "sapsnc.frame.tokenlength", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_data_length,
			{ "SNC Data length", "sapsnc.frame.datalength", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_mech_id,
			{ "SNC Mech ID", "sapsnc.frame.mech_id", FT_UINT16, BASE_HEX, VALS(sapsnc_mech_id_vals), 0x0, NULL, HFILL }},
		{ &hf_sapsnc_flags,
			{ "SNC Flags", "sapsnc.frame.flags", FT_UINT16, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_qop_flags,
			{ "SNC QOP Flags", "sapsnc.frame.qop_flags", FT_UINT8, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_qop_min,
			{ "SNC QOP Min", "sapsnc.frame.qop_min", FT_UINT8, BASE_HEX, VALS(sapsnc_qop_vals), 0x06, NULL, HFILL }},
		{ &hf_sapsnc_qop_max,
			{ "SNC QOP Max", "sapsnc.frame.qop_max", FT_UINT8, BASE_HEX, VALS(sapsnc_qop_vals), 0x18, NULL, HFILL }},
		{ &hf_sapsnc_qop_use,
			{ "SNC QOP Use", "sapsnc.frame.qop_use", FT_UINT8, BASE_HEX, VALS(sapsnc_qop_vals), 0x60, NULL, HFILL }},
		{ &hf_sapsnc_ext_flags,
			{ "SNC Extensions Flags", "sapsnc.frame.ext_flags", FT_UINT32, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_field_length,
			{ "SNC Extensions Field length", "sapsnc.frame.ext_field_length", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_field,
			{ "SNC Extensions Field", "sapsnc.frame.ext_field", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_token,
			{ "SNC Token", "sapsnc.frame.token", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_data,
			{ "SNC Data", "sapsnc.frame.data", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_sequence,
			{ "X.509 GSS Token", "sapsnc.gss.sequence", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_oid,
			{ "Mechanism OID", "sapsnc.gss.oid", FT_OID, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_messages,
			{ "Handshake Messages", "sapsnc.gss.messages", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_message,
			{ "Handshake Message", "sapsnc.gss.message", FT_UINT8, BASE_HEX, VALS(sapsnc_gss_message_vals), 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_parameters,
			{ "Hello Parameters", "sapsnc.gss.parameters", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_cipher_suite,
			{ "Cipher Suite", "sapsnc.gss.cipher_suite", FT_UINT16, BASE_HEX, VALS(sapsnc_cipher_suite_vals), 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_random,
			{ "Hello Random", "sapsnc.gss.random", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_record_header,
			{ "Protected Record Header", "sapsnc.gss.record_header", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_sequence_number,
			{ "Record Sequence Number", "sapsnc.gss.record_sequence", FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_record_flags,
			{ "Record Flags", "sapsnc.gss.record_flags", FT_UINT16, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_record_body,
			{ "Protected Record Body", "sapsnc.gss.record_body", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_kerberos_ticket,
			{ "Kerberos Service Ticket", "sapsnc.gss.kerberos_ticket", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_key_transport,
			{ "KeyTransport", "sapsnc.gss.key_transport", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_exchange_public,
			{ "Key Exchange Public Value", "sapsnc.gss.exchange_public", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_legacy_message,
			{ "Legacy Handshake", "sapsnc.gss.legacy_message", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_legacy_marker,
			{ "Legacy Client Marker", "sapsnc.gss.legacy_marker", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_gss_legacy_selection,
			{ "Legacy Cipher Selection", "sapsnc.gss.legacy_selection", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_slot,
			{ "Extension Slot", "sapsnc.frame.ext_slot", FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_slot_length,
			{ "Extension Slot Length", "sapsnc.frame.ext_slot_length", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_slot_data,
			{ "Extension Slot Data", "sapsnc.frame.ext_slot_data", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_mech_id,
			{ "Extension Mechanism ID", "sapsnc.frame.ext_mech_id", FT_UINT16, BASE_HEX, VALS(sapsnc_mech_id_vals), 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_name_token_id,
			{ "Exported Name Token ID", "sapsnc.frame.ext_name_token_id", FT_UINT16, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_oid_length,
			{ "Exported Name OID Length", "sapsnc.frame.ext_oid_length", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_oid,
			{ "Exported Name Mechanism OID", "sapsnc.frame.ext_oid", FT_OID, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_name_length,
			{ "Exported Name Length", "sapsnc.frame.ext_name_length", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_sapsnc_ext_name,
			{ "Exported Name", "sapsnc.frame.ext_name", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
	};

	/* Setup protocol subtree array */
	static int *ett[] = {
		&ett_sapsnc,
		&ett_sapsnc_token,
		&ett_sapsnc_gss_sequence,
		&ett_sapsnc_gss_messages,
		&ett_sapsnc_gss_message,
		&ett_sapsnc_ext_field,
		&ett_sapsnc_ext_slot
	};

    /* Register the expert info */
	static ei_register_info ei[] = {
		{ &ei_sapsnc_invalid_header_length, { "sapsnc.frame.header_length_invalid", PI_MALFORMED, PI_WARN, "Invalid header length", EXPFILL }},
		{ &ei_sapsnc_invalid_extension, { "sapsnc.frame.extension_invalid", PI_MALFORMED, PI_WARN, "Invalid SNC extension", EXPFILL }},
		{ &ei_sapsnc_invalid_gss_token, { "sapsnc.gss.token_invalid", PI_MALFORMED, PI_WARN, "Invalid CCL SNC GSS token", EXPFILL }},
	};

	expert_module_t* sapsnc_expert;

	/* Register the protocol */
	proto_sapsnc = proto_register_protocol("SAP SNC Protocol", "SAPSNC", "sapsnc");

	proto_register_field_array(proto_sapsnc, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));

	sapsnc_expert = expert_register_protocol(proto_sapsnc);
	expert_register_field_array(sapsnc_expert, ei, array_length(ei));

	register_dissector("sapsnc", dissect_sapsnc, proto_sapsnc);

}


/**
 * Register Hand off for the SAP SNC Protocol
 */
void
proto_reg_handoff_sapsnc(void)
{
	sapsnc_gssapi_handle = find_dissector_add_dependency("gssapi", proto_sapsnc);
	sapsnc_gssapi_verf_handle = find_dissector_add_dependency("gssapi_verf", proto_sapsnc);
	sapsnc_ber_handle = find_dissector_add_dependency("ber", proto_sapsnc);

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
