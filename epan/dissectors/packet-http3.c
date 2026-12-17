/* packet-http3.c
 * Routines for HTTP/3 dissection
 * Copyright 2019, Peter Wu <peter@lekensteyn.nl>
 * Copyright 2023, Omer Shapira <oesh@github.com>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * https://tools.ietf.org/html/draft-ietf-quic-http-29
 * https://tools.ietf.org/html/draft-ietf-quic-qpack-16
 *
 * Depends on the QUIC dissector for providing a reassembled stream of data, see
 * packet-quic.c for details about supported QUIC draft versions.
 * Depends on nghttp3 for HTTP header dissection.
 * Currently supported HTTP/3 versions: h3-23 up to and including h3-29.
 */

#include "config.h"
#define WS_LOG_DOMAIN "HTTP3"

#include <stdint.h>
#include <string.h>

#include <epan/wmem_scopes.h>
#include <epan/addr_resolv.h>
#include <epan/charsets.h>
#include <epan/conversation_table.h>
#include <epan/decode_as.h>
#include <epan/exceptions.h>
#include <epan/expert.h>
#include <epan/follow.h>
#include <epan/packet.h>
#include <epan/proto_data.h>
#include <epan/reassemble.h>
#include <epan/to_str.h>
#include <epan/uat.h>

#include <epan/dissectors/packet-http3.h>
#include <epan/dissectors/packet-http.h> /* for getting status reason-phrase */
#include <epan/dissectors/packet-http-capsule.h>
#include <epan/dissectors/packet-media-type.h>
#include <epan/dissectors/packet-quic.h>
#include <epan/dissectors/packet-udp.h>

#include <wsutil/pint.h>
#include <wsutil/str_util.h>
#include <wsutil/ws_assert.h>
#include <wsutil/zlib_compat.h>

#ifdef HAVE_NGHTTP3
#include <nghttp3/nghttp3.h>
#include <epan/export_object.h>
#endif

void proto_reg_handoff_http3(void);
void proto_register_http3(void);

static dissector_handle_t http3_handle;
static dissector_handle_t http3_datagram_handle;
static dissector_handle_t http3_capsule_handle;

/*
 * WebTransport application protocols (the negotiated WT-Protocol, e.g.
 * "moqt-17"), for WebTransport streams and for datagrams.
 */
static dissector_table_t http3_wt_protocol_table;
static dissector_table_t http3_wt_protocol_datagram_table;
/* HTTP Datagrams of other extended CONNECT protocols, such as MASQUE. */
static dissector_table_t http3_connect_datagram_table;

static int http3_follow_tap;

#ifdef HAVE_NGHTTP3
static reassembly_table http3_body_reassembly_table;

static dissector_table_t media_type_dissector_table;

static dissector_handle_t media_handle;

static int http_eo_tap;

/*
 * Decompression of content-encoded entities.
 */
#if defined(HAVE_ZLIB) || defined(HAVE_ZLIBNG) || defined(HAVE_BROTLI) || defined(HAVE_ZSTD)
static bool http3_decompress_body = true;
#else
static bool http3_decompress_body;
#endif

#endif /* HAVE_NGHTTP3 */

#define PROTO_DATA_KEY_HEADER 0
#define PROTO_DATA_KEY_QPACK 1
#define PROTO_DATA_KEY_BUDGET 2

static int proto_http3;
static int hf_http3_stream_uni;
static int hf_http3_stream_uni_type;
static int hf_http3_stream_bidi;
static int hf_http3_stream_id;
static int hf_http3_push_id;
static int hf_http3_frame;
static int hf_http3_frame_type;
static int hf_http3_frame_length;
static int hf_http3_frame_payload;

static int hf_http3_time;
static int hf_http3_request_in;
static int hf_http3_response_in;

static int hf_http3_data;
static int hf_http3_encoded_entity;
static int hf_http3_body_fragments;
static int hf_http3_body_fragment;
static int hf_http3_body_fragment_overlap;
static int hf_http3_body_fragment_overlap_conflicts;
static int hf_http3_body_fragment_multiple_tails;
static int hf_http3_body_fragment_too_long_fragment;
static int hf_http3_body_fragment_error;
static int hf_http3_body_fragment_count;
static int hf_http3_body_reassembled_in;
static int hf_http3_body_reassembled_length;
static int hf_http3_body_reassembled_data;

static int hf_http3_headers_count;
static int hf_http3_header;
static int hf_http3_headers_decoded_length;
static int hf_http3_header_name_length;
static int hf_http3_header_name;
static int hf_http3_header_value_length;
static int hf_http3_header_value;
static int hf_http3_header_request_full_uri;

static int hf_http3_header_qpack_blocked;
static int hf_http3_header_qpack_blocked_stream_rcint;
static int hf_http3_header_qpack_blocked_decoder_wicnt;

#ifdef HAVE_NGHTTP3
/* Static HTTP3 headers */
static int hf_http3_headers_status;
static int hf_http3_headers_path;
static int hf_http3_headers_protocol;
static int hf_http3_headers_method;
static int hf_http3_headers_scheme;
static int hf_http3_headers_accept;
static int hf_http3_headers_accept_charset;
static int hf_http3_headers_accept_encoding;
static int hf_http3_headers_accept_language;
static int hf_http3_headers_accept_ranges;
static int hf_http3_headers_access_control_allow_origin;
static int hf_http3_headers_age;
static int hf_http3_headers_allow;
static int hf_http3_headers_authorization;
static int hf_http3_headers_authority;
static int hf_http3_headers_cache_control;
static int hf_http3_headers_content_disposition;
static int hf_http3_headers_content_encoding;
static int hf_http3_headers_content_language;
static int hf_http3_headers_content_length;
static int hf_http3_headers_content_location;
static int hf_http3_headers_content_range;
static int hf_http3_headers_content_type;
static int hf_http3_headers_cookie;
static int hf_http3_headers_date;
static int hf_http3_headers_etag;
static int hf_http3_headers_expect;
static int hf_http3_headers_expires;
static int hf_http3_headers_from;
static int hf_http3_headers_if_match;
static int hf_http3_headers_if_modified_since;
static int hf_http3_headers_if_none_match;
static int hf_http3_headers_if_range;
static int hf_http3_headers_if_unmodified_since;
static int hf_http3_headers_last_modified;
static int hf_http3_headers_link;
static int hf_http3_headers_location;
static int hf_http3_headers_max_forwards;
static int hf_http3_headers_proxy_authenticate;
static int hf_http3_headers_proxy_authorization;
static int hf_http3_headers_range;
static int hf_http3_headers_referer;
static int hf_http3_headers_refresh;
static int hf_http3_headers_retry_after;
static int hf_http3_headers_server;
static int hf_http3_headers_set_cookie;
static int hf_http3_headers_strict_transport_security;
static int hf_http3_headers_user_agent;
static int hf_http3_headers_vary;
static int hf_http3_headers_via;
static int hf_http3_headers_www_authenticate;
#endif

static int hf_http3_qpack_encoder;
static int hf_http3_qpack_encoder_icnt;
static int hf_http3_qpack_encoder_icnt_inc;
static int hf_http3_qpack_encoder_opcode_insert_indexed;
static int hf_http3_qpack_encoder_opcode_insert_indexed_ref;
static int hf_http3_qpack_encoder_opcode_insert_indexed_val;
static int hf_http3_qpack_encoder_opcode_insert_indexed_hval;
static int hf_http3_qpack_encoder_opcode_insert;
static int hf_http3_qpack_encoder_opcode_insert_name;
static int hf_http3_qpack_encoder_opcode_insert_hname;
static int hf_http3_qpack_encoder_opcode_insert_val;
static int hf_http3_qpack_encoder_opcode_insert_hval;
static int hf_http3_qpack_encoder_opcode_duplicate;
static int hf_http3_qpack_encoder_opcode_dtable_cap;
static int hf_http3_qpack_encoder_opcode_dtable_cap_val;

static int hf_http3_qpack_decoder;
static int hf_http3_qpack_decoder_opcode_section_ack;
static int hf_http3_qpack_decoder_opcode_section_ack_stream_id;
static int hf_http3_qpack_decoder_opcode_cancel_stream;
static int hf_http3_qpack_decoder_opcode_cancel_stream_id;
static int hf_http3_qpack_decoder_opcode_icnt_increment;
static int hf_http3_qpack_decoder_opcode_icnt_increment_value;

static int hf_http3_settings;
static int hf_http3_settings_identifier;
static int hf_http3_settings_value;
static int hf_http3_settings_qpack_max_table_capacity;
static int hf_http3_settings_max_field_section_size;
static int hf_http3_settings_qpack_blocked_streams;
static int hf_http3_settings_extended_connect;
static int hf_http3_settings_webtransport;
static int hf_http3_settings_h3_datagram;
static int hf_http3_settings_h3_datagram_draft04;
static int hf_http3_priority_update_element_id;
static int hf_http3_priority_update_field_value;

static int hf_http3_datagram;
static int hf_http3_datagram_quarter_stream_id;
static int hf_http3_datagram_request_stream_id;
static int hf_http3_datagram_payload;
static int hf_http3_wt_signal;
static int hf_http3_wt_session_id;
static int hf_http3_wt_protocol;
static int hf_http3_wt_data;

static expert_field ei_http3_qpack_failed;
static expert_field ei_http3_qpack_capacity_clamped;
static expert_field ei_http3_prefix_int_failed;
static expert_field ei_http3_huffman_failed;
/* HTTP3 dissection EIs */
static expert_field ei_http3_unknown_stream_type;
/* Encoded data EIs */
static expert_field ei_http3_header_encoded_state;
/* HTTP3 header decoding EIs */
static expert_field ei_http3_header_decoding_failed;
static expert_field ei_http3_header_decoding_blocked;
static expert_field ei_http3_header_decoding_no_output;
static expert_field ei_http3_header_size;
static expert_field ei_http3_header_transfer_encoding;
/* HTTP3 body decoding EIs */
static expert_field ei_http3_body_decompression_failed;
/* HTTP3 datagram prefix EIs */
static expert_field ei_http3_datagram_invalid_stream_id;

/* Initialize the subtree pointers */
static int ett_http3;
static int ett_http3_stream_uni;
static int ett_http3_stream_bidi;
static int ett_http3_frame;
static int ett_http3_body_fragment;
static int ett_http3_body_fragments;
static int ett_http3_encoded_entity;
static int ett_http3_settings;
static int ett_http3_headers;
static int ett_http3_headers_qpack_blocked;
static int ett_http3_qpack_update;
static int ett_http3_qpack_opcode;
static int ett_http3_datagram;
static int ett_http3_datagram_stream_id;

#ifdef HAVE_NGHTTP3
static const fragment_items http3_body_fragment_items = {
    /* Fragment subtrees */
    &ett_http3_body_fragment,
    &ett_http3_body_fragments,
    /* Fragment fields */
    &hf_http3_body_fragments,
    &hf_http3_body_fragment,
    &hf_http3_body_fragment_overlap,
    &hf_http3_body_fragment_overlap_conflicts,
    &hf_http3_body_fragment_multiple_tails,
    &hf_http3_body_fragment_too_long_fragment,
    &hf_http3_body_fragment_error,
    &hf_http3_body_fragment_count,
    &hf_http3_body_reassembled_in,
    &hf_http3_body_reassembled_length,
    &hf_http3_body_reassembled_data,
    "Body fragments"
};
#endif

/**
 * HTTP3 header constants.
 * The below constants are used for dissecting the
 * code. This is not an exhaustive list.
 */
#define HTTP3_HEADER_NAME_CONTENT_ENCODING  "content-encoding"
#define HTTP3_HEADER_NAME_CONTENT_TYPE      "content-type"
#define HTTP3_HEADER_NAME_CONTENT_LENGTH    "content-length"
#define HTTP3_HEADER_NAME_TRANSFER_ENCODING "transfer-encoding"
#define HTTP3_HEADER_NAME_AUTHORITY         ":authority"
#define HTTP3_HEADER_NAME_METHOD            ":method"
#define HTTP3_HEADER_NAME_PATH              ":path"
#define HTTP3_HEADER_NAME_PROTOCOL          ":protocol"
#define HTTP3_HEADER_NAME_SCHEME            ":scheme"
#define HTTP3_HEADER_NAME_STATUS            ":status"
#define HTTP3_HEADER_NAME_CAPSULE_PROTOCOL  "capsule-protocol"
/* draft-ietf-masque-connect-udp-listen, Section 2. */
#define HTTP3_HEADER_NAME_CONNECT_UDP_BIND  "connect-udp-bind"
/* draft-ietf-webtrans-http3-16 and later, Section 3.3. */
#define HTTP3_HEADER_NAME_WT_AVAILABLE      "wt-available-protocols"
#define HTTP3_HEADER_NAME_WT_PROTOCOL       "wt-protocol"

#define HTTP3_HEADER_METHOD_CONNECT         "CONNECT"
#define HTTP3_HEADER_STATUS_PARTIAL_CONTENT "206"

#define HTTP3_HEADER_UNKNOWN                "<unknown>"

/**
 * Unidirectional stream types.
 * https://tools.ietf.org/html/draft-ietf-quic-http-29#section-6.2
 * https://tools.ietf.org/html/draft-ietf-quic-qpack-16#section-4.2
 */
enum http3_stream_type {
    HTTP3_STREAM_TYPE_CONTROL,
    HTTP3_STREAM_TYPE_PUSH,
    HTTP3_STREAM_TYPE_QPACK_ENCODER,
    HTTP3_STREAM_TYPE_QPACK_DECODER,
    HTTP3_STREAM_TYPE_WEBTRANSPORT      = 0x54, // draft-ietf-webtrans-http3-03
};

/**
 * Unidirectional stream types (62-bit code space).
 * https://tools.ietf.org/html/draft-ietf-quic-http-29#section-11.2.4
 */
// clang-format off
static const val64_string http3_stream_types[] = {
    /* 0x00 - 0x3f Assigned via Standards Action or IESG Approval. */
    { 0x00, "Control Stream" },
    { 0x01, "Push Stream" },
    { 0x02, "QPACK Encoder Stream" },
    { 0x03, "QPACK Decoder Stream" },
    { 0x54, "WebTransport Stream" },
    /* 0x40 - 0x3FFFFFFFFFFFFFFF Assigned via Specification Required policy */
    { 0, NULL }
};
// clang-format on

/**
 * Frame type codes (62-bit code space).
 * https://tools.ietf.org/html/draft-ietf-quic-http-29#section-11.2.1
 */
#define HTTP3_DATA                              0x0
#define HTTP3_HEADERS                           0x1
#define HTTP3_CANCEL_PUSH                       0x3
#define HTTP3_SETTINGS                          0x4
#define HTTP3_PUSH_PROMISE                      0x5
#define HTTP3_GOAWAY                            0x7
#define HTTP3_MAX_PUSH_ID                       0xD
#define HTTP3_WEBTRANSPORT_BISTREAM             0x41
#define HTTP3_PRIORITY_UPDATE_REQUEST_STREAM    0xF0700
#define HTTP3_PRIORITY_UPDATE_PUSH_STREAM       0xF0701

static const val64_string http3_frame_types[] = {
    /* 0x00 - 0x3f Assigned via Standards Action or IESG Approval. */
    { HTTP3_DATA, "DATA" },
    { HTTP3_HEADERS, "HEADERS" },
    { 0x02, "Reserved" },       // "PRIORITY" in draft-22 and before
    { HTTP3_CANCEL_PUSH, "CANCEL_PUSH" },
    { HTTP3_SETTINGS, "SETTINGS" },
    { HTTP3_PUSH_PROMISE, "PUSH_PROMISE" },
    { 0x06, "Reserved" },
    { HTTP3_GOAWAY, "GOAWAY" },
    { 0x08, "Reserved" },
    { 0x09, "Reserved" },
    { HTTP3_MAX_PUSH_ID, "MAX_PUSH_ID" },
    { 0x0e, "Reserved" }, // "DUPLICATE_PUSH" in draft-26 and before
    /* 0x40 - 0x3FFFFFFFFFFFFFFF Assigned via Specification Required policy */
    { HTTP3_WEBTRANSPORT_BISTREAM, "WEBTRANSPORT_STREAM" }, // draft-ietf-webtrans-http3
    { HTTP3_PRIORITY_UPDATE_REQUEST_STREAM, "PRIORITY_UPDATE" }, // RFC 9218
    { HTTP3_PRIORITY_UPDATE_PUSH_STREAM, "PRIORITY_UPDATE" }, // RFC 9218
    { 0, NULL }
};

/**
 * Settings parameter type codes (62-bit code space).
 * https://tools.ietf.org/html/draft-ietf-quic-http-29#name-http-2-settings-parameters
 */
#define HTTP3_QPACK_MAX_TABLE_CAPACITY          0x01
#define HTTP3_SETTINGS_MAX_FIELD_SECTION_SIZE   0x06
#define HTTP3_QPACK_BLOCKED_STREAMS             0x07
#define HTTP3_EXTENDED_CONNECT                  0x08        /* https://datatracker.ietf.org/doc/draft-ietf-httpbis-h3-websockets */
#define HTTP3_H3_DATAGRAM                       0x33        /* rfc9297 */
#define HTTP3_H3_DATAGRAM_DRAFT04               0xffd277    /* draft-ietf-masque-h3-datagram-04 */
#define HTTP3_WEBTRANSPORT                      0x2b603742  /* draft-ietf-webtrans-http3-03 */
/* draft-ietf-webtrans-http3, Section 9.2. */
#define HTTP3_WT_INITIAL_MAX_DATA               0x2b61
#define HTTP3_WT_INITIAL_MAX_STREAMS_UNI        0x2b64
#define HTTP3_WT_INITIAL_MAX_STREAMS_BIDI       0x2b65
#define HTTP3_WT_MAX_SESSIONS                   0x14e9cd29  /* drafts 13 and 14 */
#define HTTP3_WEBTRANSPORT_MAX_SESSIONS         0xc671706a  /* draft 12 and earlier */
#define HTTP3_WT_ENABLED_DRAFT16                0x2c7cf000  /* drafts 15 and 16 */
#define HTTP3_WT_ENABLED                        0x20b8933b  /* draft 17 */

static const val64_string http3_settings_vals[] = {
    { HTTP3_QPACK_MAX_TABLE_CAPACITY, "Max Table Capacity" },
    { HTTP3_SETTINGS_MAX_FIELD_SECTION_SIZE, "Max Field Section Size" },
    { HTTP3_QPACK_BLOCKED_STREAMS, "Blocked Streams" },
    { HTTP3_EXTENDED_CONNECT, "Extended CONNECT" },
    { HTTP3_WEBTRANSPORT, "Enable WebTransport" },
    { HTTP3_WT_INITIAL_MAX_DATA, "WT Initial Max Data" },
    { HTTP3_WT_INITIAL_MAX_STREAMS_UNI, "WT Initial Max Streams Uni" },
    { HTTP3_WT_INITIAL_MAX_STREAMS_BIDI, "WT Initial Max Streams Bidi" },
    { HTTP3_WT_MAX_SESSIONS, "WT Max Sessions" },
    { HTTP3_WEBTRANSPORT_MAX_SESSIONS, "WebTransport Max Sessions" },
    { HTTP3_WT_ENABLED_DRAFT16, "WT Enabled (draft 15/16)" },
    { HTTP3_WT_ENABLED, "WT Enabled" },
    { HTTP3_H3_DATAGRAM, "Enable Datagram" },
    { HTTP3_H3_DATAGRAM_DRAFT04, "Enable Datagram Draft04" },
    { 0, NULL }
};

/**
 * QPACK encoder stream opcodes.
 */
#define QPACK_OPCODE_MASK                       0xE0
#define QPACK_OPCODE_INSERT_INDEXED             0x80
#define QPACK_OPCODE_INSERT                     0x40
#define QPACK_OPCODE_SET_DTABLE_CAP             0x20
#define QPACK_OPCODE_DUPLICATE                  0x00

/**
 * QPACK decoder stream opcodes.
 */
#define QPACK_OPCODE_SECTION_ACK                0x80
#define QPACK_OPCODE_STREAM_CANCEL              0x40
#define QPACK_OPCODE_ICNT_INCREMENT             0x00

#define QPACK_HUFFMAN_5_STRING                  0x20
#define QPACK_HUFFMAN_6_STRING                  0x40
#define QPACK_HUFFMAN_7_STRING                  q0x80

typedef enum _http3_stream_dir {
    FROM_CLIENT_TO_SERVER = 0,
    FROM_SERVER_TO_CLIENT = 1,
} http3_stream_dir;

/**
 * Essential data structures.
 */

/**
 * HTTP3 stream info - contains information about HTTP3 stream.
 * HTTP3 streams roughly correspond to QUIC streams, with the
 * HTTP3 Server Push being an exception to the rule.
 */

/* HTTP/3 pseudo-header fields.
 *
 * This is a convenience structure that is used
 * to collect the values of the HTTP/3 pseudo-headers
 * while constructing the protocol tree,
 * and to construct the column info afterwards.
 * Pseudo-header fields defined for requests MUST NOT appear in responses;
 * pseudo-header fields defined for responses MUST NOT appear in requests.
 * Pseudo-header fields MUST NOT appear in trailer sections.
 * https://www.rfc-editor.org/rfc/rfc9114.html#name-http-control-data
 *
 * Therefore, we can store these at the bidirectional stream level.
 */
typedef struct _http3_pseudo_header_fields {
    const char      *authority;
    const char      *method;
    const char      *path;
    const char      *protocol;
    const char      *reason_phrase;    /**< "pseudo" pseudo-header. */
    const char      *scheme;
    const char      *status;
} http3_pseudo_header_fields_t;

#define HTTP3_PSEUDO_HEADERS_INITIALIZER (http3_pseudo_header_fields_t){    \
    .authority      = NULL,                                                 \
    .method         = NULL,                                                 \
    .path           = NULL,                                                 \
    .protocol       = NULL,                                                 \
    .reason_phrase  = NULL,                                                 \
    .scheme         = NULL,                                                 \
    .status         = NULL,                                                 \
}
typedef struct _http3_stream_info {
    uint64_t             id;                   /**< HTTP3 stream id */
    uint64_t             uni_stream_type;      /**< Unidirectional stream type */
    uint64_t             broken_from_offset;   /**< Unrecognized stream starting at offset (if non-zero). */
    http3_stream_dir     direction;
    wmem_list_t         *request_header_data;  /**< List of request header data */
    wmem_list_t         *response_header_data; /**< List of response header data */
    const char          *protocol;             /**< Protocol from extended CONNECT */
    dissector_handle_t   next_handle;	       /**< Dissector for extended CONNECT protocol */
    http_upgrade_info_t *upgrade_info;         /**< Data for new protocol */
    nstime_t             request_ts;           /**< Timestamp of request first HEADERS frame */
    uint32_t             request_frame_num;    /**< Frame number of request first HEADERS frame */
    uint32_t             response_frame_num;   /**< Frame number of response first HEADERS frame */
    bool                 is_connect;           /**< Method is CONNECT (plain or extended) */
    http3_pseudo_header_fields_t pseudo_headers;
    /* Extended CONNECT streams. */
    bool                 capsule_protocol;     /**< Message content is a sequence of capsules */
    bool                 connect_udp_bind;     /**< Connect-UDP-Bind: ?1 */
    void                *connect_state;        /**< State of the extended CONNECT protocol */
    const char          *wt_protocol;          /**< Negotiated WT-Protocol */
    const char          *wt_offered;           /**< First WT-Available-Protocols entry */
    unsigned             wt_offered_count;
    /* WebTransport streams (unidirectional type 0x54, or signal 0x41). */
    bool                 is_wt_stream;
    bool                 wt_opener_is_server;
    uint64_t             wt_session_id;        /**< Stream ID of the CONNECT request */
    uint64_t             wt_data_start;        /**< Stream offset of the opener's application data */
    void                *wt_slots[2];          /**< Application protocol stream state, by direction */
} http3_stream_info_t;

/**
 * HTTP3 session info - contains information about the HTTP3 session.
 * HTTP3 sessions roughly correspond to QUIC connections, at least
 * until the dissector will support connection migration and/or
 * Multipath QUIC. When that happens, a single HTTP3 session would
 * be mapped to multiple QUIC connections, or to multiple QUIC
 * paths (in the MP-QUIC terminology).
 */

typedef void *qpack_decoder_t;
typedef void *qpack_decoder_ctx_t;
typedef struct _http3_session_info {
    unsigned             id;
    qpack_decoder_t      qpack_decoder[2]; /**< Decoders for outgoing/incoming QPACK streams. */
    bool                 qpack_capacity_announced[2]; /**< SETTINGS_QPACK_MAX_TABLE_CAPACITY applied to qpack_decoder[dir]. */
    http3_stream_info_t *current_stream; /**< Currently processed stream */
} http3_session_info_t;

/**
 * Lookup or create new HTTP3 session object for the pinfo.
 */
static http3_session_info_t *http3_session_lookup_or_create(packet_info *pinfo);

/**
 * HTTP3 Header dissection support.
 */
#define QPACK_MAX_DTABLE_SIZE   65536   /**< Max size of the QPACK dynamic table. */
#define QPACK_MAX_BLOCKED       512     /**< Upper limit on number of streams blocked on QPACK updates. */

/**
 * Limit the maximum header size to handle legitimate use cases while
 * protecting against hostile traffic (in practice, decompression bombs,
 * as libnghttp3 puts a limit on the compressed size of a single header.)
 *
 * Note that server limits tend to be lower than those supported by clients;
 * some clients have supported hundreds of MiB of headers (?!) at least in
 * the past. Chrome has had a consistent limit of 256 KiB. This is more than
 * enough, but still reasonably fast. We shouldn't need to limit the number
 * of headers after speeding up tvb_composite.
 *
 * https://stackoverflow.com/questions/686217/maximum-on-http-header-values
 * https://stackoverflow.com/questions/1097651/is-there-a-practical-http-header-length-limit/
 * https://stackoverflow.com/questions/3326210/can-http-headers-be-too-big-for-browsers
 */
#define QPACK_MAX_HEADER_SIZE   1048576 /**< Max size of decompressed headers (1 MiB) */
#define QPACK_MAX_PACKET_SIZE   1048576 /**< Max size of decompressed headers per packet, all header blocks together (1 MiB) */

/**
 * Header caching scheme
 *
 * The HTTP/3 headers are sent on the wire in QPACK-encoded form.
 * To dissect the headers, Wireshark needs to keep the decoded
 * header names and values in memory.
 *
 * To optimize dissection time, and to conserve memory
 * the HTTP/3 dissector keeps all *unique* combinations
 * of header-name, header-value in a cache.
 *
 * The cached values are stored in the "pstr" format:
 *      name length (uint32_t)
 *      name
 *      value length (uint32_t)
 *      value
 */

/**
 * HTTP3 header field.
 *
 * The header field contains two sections:
 * - encoded points to the location of the encoded field in the *original* packet TVB.
 * - decoded points to the formatted header string, which is allocated in a cache map,
 *   to conserve memory.
 * The decoded fields are used to create an auxiliary TVB which will
 * be used for dissection of decoded header values.
 */
typedef struct _http3_header_field {
    struct {
        unsigned    len;        /**< Length of the encoded header field. */
        unsigned    offset;     /**< Offset of the encoded header field in the decrypted TVB. */
    } encoded;
    struct {
        const char  *bytes;     /**< Decoded header field bytes. */
        unsigned    len;        /**< Length of the decoded header field. */
    } decoded;
} http3_header_field_t;

/**
 * HTTP3 encoded header data block.
 *
 * This helper structure is used to support header dissection.
 */
typedef struct _header_block_encoded_iter {
    uint8_t *bytes;
    uint32_t len;
    uint32_t pos;
} header_block_encoded_iter_t;

#define HEADER_BLOCK_ENC_ITER_PTR(hdata)                                                                               \
    ((hdata)->encoded.bytes == NULL                                                                                    \
         ? NULL                                                                                                        \
         : ((hdata)->encoded.pos == (hdata)->encoded.len) ? NULL : (hdata)->encoded.bytes + (hdata)->encoded.pos)

#define HEADER_BLOCK_ENC_ITER_REMAINING(hdata)                                                                         \
    ((hdata)->encoded.bytes == NULL ? 0 : ((hdata)->encoded.len - (hdata)->encoded.pos))

#define HEADER_BLOCK_ENC_ITER_INC(hdata, nread)                                                                        \
    do {                                                                                                               \
        if ((hdata)) {                                                                                                 \
            (hdata)->encoded.pos += (nread);                                                                           \
            DISSECTOR_ASSERT((hdata)->encoded.pos <= (hdata)->encoded.len);                                            \
        }                                                                                                              \
    } while (0)

#define HTTP3_HD_DECODER_BLOCKED    0x1
#define HTTP3_HD_DECODER_ERROR      0x2
/**
 * HTTP3 header data block.
 *
 * The data block corresponds to contents of a single HTTP3 HEADERS frame.
 * If a packet contains multiple HTTP3 HEADERS frames,
 * the corresponding blocks will be chained using the `next'
 * pointer. In this case, individual headers blocks
 * will be identified by the `offset' field.
 */
typedef struct _http3_header_data {
#if 0
    /* XXX - This doesn't seem to be used. Would this be any different
     * than encoded.len ? */
    uint32_t                    len;           /**< Length of the encoded headers block. */
#endif
    uint32_t                    offset;        /**< Offset of the headers block in the pinfo TVB. */
    int32_t                     ds_idx;        /**< Index of the data source tvb in the pinfo. */
    uint16_t                    state;         /**< See HTTP3_HD_DECODER_XXX above */
    int16_t                     error;         /**< Decoding error code if any. */
    wmem_array_t *              header_fields; /**< List of header fields contained in the header block. */
    header_block_encoded_iter_t encoded;       /**< Used for dissection, not allocated. */
    struct _http3_header_data * next;          /**< Next pointer in the chain. */
    bool                        header_size_exceeded; /**< True if decoding halted due to excessive size. */
} http3_header_data_t;


#ifdef HAVE_NGHTTP3
#endif /* HAVE_NGHTTP3 */

/* HTTP3 QPACK encoder state
 *
 * Store information about how many entries a QPACK encoder stream
 * has inserted into the decoder at a particular point in the capture
 * file (both the number newly inserted in the portion of the stream
 * contained in the current QUIC packet and the total up to that point.)
 * If a capture frame contains multiple encoder stream segments, the
 * corresponding blocks will be chained using the 'next' pointer. In this
 * case, individual blocks will be identified by the data source index
 * of the tvb within the capture frame and the offset in the ds_tvb.
 * (Both are necessary for multiple QUIC packets coalesced in a single
 * UDP datagram with multiple stream segments within a QUIC packet.)
 */
typedef struct _http3_qpack_encoder_state {
    unsigned                    offset;        /**< Offset of the headers block in the pinfo TVB. */
    int32_t                     ds_idx;        /**< Index of the data source tvb in the pinfo. */
    uint32_t                    icnt_inc;      /**< Number of insertions in this header segment. */
    uint64_t                    icnt;          /**< Total number of insertions up to this point. */
    ptrdiff_t                   nread;         /**< Number of bytes read; if negative, an error code. */
    struct _http3_qpack_encoder_state * next;  /**< Next pointer in the chain. */
} http3_qpack_encoder_state_t;

/**
 * File-scoped context.
 * This data structure is used to maintain file-scoped
 * lookup tables. It is reset when the file-scoped
 * allocator is exited.
 */
typedef struct _http3_file_local_ctx {
    wmem_map_t *conn_info_map;
#ifdef HAVE_NGHTTP3
    wmem_map_t *hdr_cache_map;
#endif
} http3_file_local_ctx;

/**
 * @function http3_get_file_local_ctx
 * @abstract  Will create a new instance for the first time
 *            the file is visited.
 *            This function is not intended to be invoked directly,
 *            but should be used via the `HTTP3_CONN_INFO_MAP` et. al. below.
 * @returns file-local context.
 */
static http3_file_local_ctx *http3_get_file_local_ctx(void);

#define HTTP3_CONN_INFO_MAP http3_get_file_local_ctx()->conn_info_map

#ifdef HAVE_NGHTTP3
#define HTTP3_HEADER_CACHE http3_get_file_local_ctx()->hdr_cache_map
#endif

/**
 * Check whether the argument represents a reserved code point,
 * for Stream Type, Frame Type, Error Code, etc.
 */
static inline bool
http3_is_reserved_code(uint64_t stream_type)
{
    return (stream_type - 0x21) % 0x1f == 0;
}

/**
 * Attempt to parse QUIC-encoded variable integer.
 */
static bool
try_get_quic_varint(tvbuff_t *tvb, int offset, uint64_t *value, int *lenvar)
{
    if (tvb_reported_length_remaining(tvb, offset) == 0) {
        return false;
    }
    unsigned len = 1 << (tvb_get_uint8(tvb, offset) >> 6);
    if (tvb_reported_length_remaining(tvb, offset) < len) {
        return false;
    }
    *lenvar = len;
    if (value) {
        unsigned n = tvb_get_varint(tvb, offset, -1, value, ENC_VARINT_QUIC);
        DISSECTOR_ASSERT_CMPINT(n, ==, len);
    }
    return true;
}

/**
 * Return the size of entire HTTP/3 frame.
 */
static int
get_http3_frame_size(tvbuff_t *tvb, int offset)
{
    int     type_size, length_size;
    uint64_t frame_length;

    if (!try_get_quic_varint(tvb, offset, NULL, &type_size)) {
        return 0;
    }
    offset += type_size;

    if (!try_get_quic_varint(tvb, offset, &frame_length, &length_size)) {
        return 0;
    }

    uint64_t frame_size = type_size + length_size + frame_length;
    if (frame_size > INT32_MAX) {
        // We do not support such large frames.
        return 0;
    }
    return (int)frame_size;
}

/**
 * Check whether the pinfo contains at least one whole HTTP3 frame,
 * and adjust the pinfo desegmentation settings for the lower
 * layer (QUIC, generally) to continue the desegmentation process.
 */
static bool
http3_check_frame_size(tvbuff_t *tvb, packet_info *pinfo, int offset)
{
    int frame_size = get_http3_frame_size(tvb, offset);
    int remaining  = tvb_reported_length_remaining(tvb, offset);
    if (frame_size && frame_size <= remaining) {
        return true;
    }

    pinfo->desegment_offset = offset;
    pinfo->desegment_len    = frame_size ? (frame_size - remaining) : DESEGMENT_ONE_MORE_SEGMENT;
    return false;
}

static inline http3_stream_dir
http3_packet_get_direction(quic_stream_info *stream_info)
{
    return stream_info->from_server
        ? FROM_SERVER_TO_CLIENT
        : FROM_CLIENT_TO_SERVER;
}

uint64_t*
http3_get_stream_id(packet_info *pinfo)
{
    return p_get_proto_data(pinfo->pool, pinfo, hf_http3_stream_id, 0);
}

static const char*
http3_get_request_full_uri(packet_info *pinfo, http3_stream_info_t *http3_stream)
{
    const char* uri = NULL;
    if (http3_stream->pseudo_headers.authority) {
        /* "All HTTP/3 requests MUST include exactly one value for the :method,
         * :scheme, and :path pseudo-header fields, unless the request is a
         * CONNECT request[.]"
         * https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1-3
         */
        if (http3_stream->is_connect && !http3_stream->protocol) {
            /* Both plain CONNECT and CONNECT-UDP use only the `:authority' header.
             * https://www.rfc-editor.org/rfc/rfc9114.html#connect */
            uri = wmem_strdup(pinfo->pool, http3_stream->pseudo_headers.authority);
        } else {
            /* The Extended CONNECT uses the standard URL construction
             * https://www.rfc-editor.org/rfc/rfc8441.html#section-4 */
            uri = wmem_strdup_printf(pinfo->pool, "%s://%s%s",
                http3_stream->pseudo_headers.scheme ? http3_stream->pseudo_headers.scheme : "",
                http3_stream->pseudo_headers.authority,
                http3_stream->pseudo_headers.path ? http3_stream->pseudo_headers.path : "");
        }
    }
    return uri;
}

/**
 * Functions to support decompression of HTTP3 headers.
 */
#ifdef HAVE_NGHTTP3
/**
 * File-scoped callback to release resources allocated for the QPACK
 * decoder.
 */
static bool
qpack_decoder_del_cb(wmem_allocator_t *allocator _U_, wmem_cb_event_t event _U_, void *user_data)
{
    nghttp3_qpack_decoder_del((nghttp3_qpack_decoder *)user_data);
    return false;
}

/**
 * Memory allocation callbacks for nghttp3_qpack functionality.
 */
static void *
http3_nghttp3_malloc(size_t size, void *user_data _U_)
{
    return wmem_alloc0(wmem_file_scope(), size);
}

static void
http3_nghttp3_free(void *ptr, void *user_data _U_)
{
    wmem_free(wmem_file_scope(), ptr);
}

static void *
http3_nghttp3_calloc(size_t nmemb, size_t size, void *user_data _U_)
{
    return wmem_alloc0(wmem_file_scope(), nmemb * size);
}

static void *
http3_nghttp3_realloc(void *ptr, size_t size, void *user_data _U_)
{
    return wmem_realloc(wmem_file_scope(), ptr, size);
}

static nghttp3_mem g_qpack_mem_allocator = {
    .malloc    = http3_nghttp3_malloc,
    .free      = http3_nghttp3_free,
    .calloc    = http3_nghttp3_calloc,
    .realloc   = http3_nghttp3_realloc,
};

static nghttp3_mem *
qpack_mem_allocator(wmem_allocator_t *allocator _U_, int debug _U_)
{
    nghttp3_mem *mem;
    mem = &g_qpack_mem_allocator;
    return mem;
}

/*
 * Creates the QPACK decoder for the data sent in direction `dir` (its encoder
 * stream and its field sections). `capacity` is the decoding endpoint's
 * SETTINGS_QPACK_MAX_TABLE_CAPACITY: nghttp3 derives MaxEntries from it,
 * which RFC 9204, Section 4.5.1.1 uses to reconstruct every Required Insert
 * Count, so it must be the value that endpoint advertised.
 */
static void
http3_create_qpack_decoder(http3_session_info_t *http3_session, int dir, size_t capacity)
{
    nghttp3_qpack_decoder **pdecoder = (nghttp3_qpack_decoder **)&(http3_session->qpack_decoder[dir]);
    nghttp3_qpack_decoder_new(pdecoder, capacity, QPACK_MAX_BLOCKED,
                              qpack_mem_allocator(wmem_file_scope(), 1));
    nghttp3_qpack_decoder_set_max_dtable_capacity(*pdecoder, capacity);
    wmem_register_callback(wmem_file_scope(), qpack_decoder_del_cb, *pdecoder);
}

/**
 * Initialization routine for the http3_session object.
 * Invoked during the creation of the new http3_session.
 * Until a SETTINGS frame announces the real capacity (for example, when the
 * capture starts after it), assume the largest one Wireshark supports.
 */
static void
http3_initialize_qpack_decoders(http3_session_info_t *http3_session)
{
    for (int dir = 0; dir < 2; dir++) {
        http3_create_qpack_decoder(http3_session, dir, QPACK_MAX_DTABLE_SIZE);
    }
}

static GHashTable *header_fields_hash;

static const char *
cid_to_string(const quic_cid_t *cid, wmem_allocator_t *scope)
{
    if (cid->len == 0) {
        return "(none)";
    }
    char *str = (char *)wmem_alloc0(scope, 2 * cid->len + 1);
    bytes_to_hexstr(str, cid->cid, cid->len);
    return str;
}

static http3_header_data_t *
http3_get_header_data(packet_info *pinfo, tvbuff_t *tvb, unsigned offset)
{
    http3_header_data_t *data, *prev = NULL;

    unsigned raw_offset = tvb_raw_offset(tvb) + offset;
    /* The raw offset is relative to the original data source, which is
     * the decrypted QUIC packet. There can be multiple decrypted QUIC
     * packets in a single QUIC layer, so this guarantees the same raw
     * offset from different decrypted data gives different keys.
     */
    int32_t ds_idx = get_data_source_index_by_tvb(pinfo, tvb_get_ds_tvb(tvb));
    DISSECTOR_ASSERT(ds_idx >= 0);

    data = (http3_header_data_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_http3, PROTO_DATA_KEY_HEADER);

    /*
     * Attempt to find existing header data block.
     * In most cases, data will be `NULL'
     * and this loop won't be visited.
     */
    while (data != NULL) {
        if (data->offset == raw_offset && data->ds_idx == ds_idx) {
            /*
             * We found the matching data. Return it.
             */
            return data;
        }
        prev = data;
        data = data->next;
    }

    /*
     * We did not find header data matching the offset.
     * Allocate a new header data block, and initialize
     * the offset marker.
     */
    data         = wmem_new0(wmem_file_scope(), http3_header_data_t);
    data->offset = raw_offset;
    data->ds_idx = ds_idx;

    /*
     * Check whether the newly allocated data should be linked
     * to the tail of existing header block chain, or whether
     * it is the head of a new header block chain.
     */
    if (prev != NULL) {
        prev->next = data;
    } else {
        p_add_proto_data(wmem_file_scope(), pinfo, proto_http3, PROTO_DATA_KEY_HEADER, data);
    }

    return data;
}

static http3_qpack_encoder_state_t *
http3_get_qpack_encoder_state(packet_info *pinfo, tvbuff_t *tvb, unsigned offset)
{
    http3_qpack_encoder_state_t *data, *prev = NULL;

    unsigned raw_offset = tvb_raw_offset(tvb) + offset;
    /* The raw offset is relative to the original data source, which is
     * the decrypted QUIC packet. There can be multiple decrypted QUIC
     * packets in a single QUIC layer, so this guarantees the same raw
     * offset from different decrypted data gives different keys.
     */
    int32_t ds_idx = get_data_source_index_by_tvb(pinfo, tvb_get_ds_tvb(tvb));
    DISSECTOR_ASSERT(ds_idx >= 0);

    data = (http3_qpack_encoder_state_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_http3, PROTO_DATA_KEY_QPACK);

    /*
     * Attempt to find existing header data block.
     * In most cases, data will be `NULL'
     * and this loop won't be visited.
     */
    while (data != NULL) {
        if (data->offset == raw_offset && data->ds_idx == ds_idx) {
            /*
             * We found the matching data. Return it.
             */
            return data;
        }
        prev = data;
        data = data->next;
    }

    /*
     * We did not find header data matching the offset.
     * Allocate a new header data block, and initialize
     * the offset marker.
     */
    data         = wmem_new0(wmem_file_scope(), http3_qpack_encoder_state_t);
    data->offset = raw_offset;
    data->ds_idx = ds_idx;

    /*
     * Check whether the newly allocated data should be linked
     * to the tail of existing header block chain, or whether
     * it is the head of a new header block chain.
     */
    if (prev != NULL) {
        prev->next = data;
    } else {
        p_add_proto_data(wmem_file_scope(), pinfo, proto_http3, PROTO_DATA_KEY_QPACK, data);
    }

    return data;
}

static proto_item *
try_add_named_header_field(proto_tree *tree, packet_info *pinfo, tvbuff_t *tvb, int offset, uint32_t length,
                           const char *header_name, const char *header_value)
{
    int                hf_id;
    header_field_info *hfi;
    proto_item        *ti = NULL;

    const int *entry = (const int *)g_hash_table_lookup(header_fields_hash, header_name);
    if (entry == NULL) {
        return NULL;
    }

    hf_id = *entry;

    hfi = proto_registrar_get_nth(hf_id);
    DISSECTOR_ASSERT(hfi != NULL);

    if (FT_IS_UINT32(hfi->type)) {
        uint32_t value;
        if (ws_strtou32(header_value, NULL, &value)) {
            ti = proto_tree_add_uint(tree, hf_id, tvb, offset, length, value);
        }
    } else if (FT_IS_UINT(hfi->type)) {
        uint64_t value;
        if (ws_strtou64(header_value, NULL, &value)) {
            ti = proto_tree_add_uint64(tree, hf_id, tvb, offset, length, value);
        }
    } else {
        ti = proto_tree_add_item(tree, hf_id, tvb, offset, length, ENC_BIG_ENDIAN);
    }
    if (hf_id == hf_http3_headers_path) {
        http_add_path_components_to_tree(tvb, pinfo, ti, offset, length);
    }
    return ti;
}

static void
get_header_field_pstr(wmem_allocator_t *scratch, nghttp3_qpack_nv *header_nv, const char **outp, uint32_t *outlen)
{
    char             *pstr;      /* The returned pstr, always from the cache. */
    uint32_t         pstr_len;   /* The length of `pstr'. */
    nghttp3_vec      namev;      /* Vector holding the bytes of the field's name. */
    char             *name;      /* Typed pointer to field's name. */
    uint32_t         name_len;   /* Field's name length. */
    nghttp3_vec      valuev;     /* Vector holding the bytes of the field's value. */
    char             *value;     /* Typed pointer to field's value. */
    uint32_t         value_len;  /* Field's value length. */

    uint8_t          *scratch_buffer;

    /* Extract the vectors from `header_nv'. */
    namev       = nghttp3_rcbuf_get_buf(header_nv->name);
    name        = (char *)namev.base;
    name_len    = (uint32_t)namev.len;
    valuev      = nghttp3_rcbuf_get_buf(header_nv->value);
    value       = (char *)valuev.base;
    value_len   = (uint32_t)valuev.len;

    ws_debug("HTTP header: %.*s: %.*s", name_len, name, value_len, value);

    /* Construct the pstr in the scratch buffer.
     * The pstr format is described in the "Header caching scheme"
     * comment above.
     */
    pstr_len = (4 + name_len) + (4 + value_len);
    scratch_buffer = (uint8_t *)wmem_alloc(scratch, pstr_len);
    phtonu32(&scratch_buffer[0], name_len);
    memcpy(&scratch_buffer[4], name, name_len);
    phtonu32(&scratch_buffer[4 + name_len], value_len);
    memcpy(&scratch_buffer[4 + name_len + 4], value, value_len);

    /* Check whether the pstr is already in the cache,
     * or allocate a new entry. */
    pstr = (char *)wmem_map_lookup(HTTP3_HEADER_CACHE, scratch_buffer);
    if (pstr == NULL) {
        pstr = (char *)wmem_memdup(wmem_file_scope(), scratch_buffer, pstr_len);
        wmem_map_insert(HTTP3_HEADER_CACHE, pstr, pstr);
    }

    /* Decrement `nv' reference counts to avoid memory leaks. */
    nghttp3_rcbuf_decref(header_nv->name);
    nghttp3_rcbuf_decref(header_nv->value);

    *outp   = pstr;
    *outlen = pstr_len;
}

static const char*
http3_get_header_value(packet_info *pinfo, const char* name, bool the_other_direction) {
    wmem_list_t          *header_data_list;
    wmem_list_frame_t    *frame;
    http3_header_data_t  *header_data;
    http3_session_info_t *http3_session = http3_session_lookup_or_create(pinfo);
    http3_stream_info_t  *http3_stream  = http3_session->current_stream;

    if (!http3_stream) {
        return NULL;
    }

    if ((http3_stream->direction && the_other_direction) || (!http3_stream->direction && !the_other_direction)) {
        header_data_list = http3_stream->request_header_data;
    } else {
        header_data_list = http3_stream->response_header_data;
    }

    if (!header_data_list) {
        return NULL;
    }

    for (frame = wmem_list_head(header_data_list);
        frame;
        frame = wmem_list_frame_next(frame))
    {
        header_data = (http3_header_data_t*)wmem_list_frame_data(frame);
        if (!header_data) {
            continue;
        }
        for (unsigned i = 0; i < wmem_array_get_count(header_data->header_fields); ++i) {
            http3_header_field_t *in;
            uint32_t             name_len;
            in = (http3_header_field_t *)wmem_array_index(header_data->header_fields, i);
            name_len = pntohu32(in->decoded.bytes);
            if (strlen(name) == name_len && strncmp(in->decoded.bytes + 4, name, name_len) == 0) {
                return (const char*)get_ascii_string(pinfo->pool,
                    (uint8_t*)in->decoded.bytes + 4 + name_len + 4,
                    pntohu32(in->decoded.bytes + 4 + name_len));
            }
        }
    }
    return NULL;
}

/*
 * Parse a Structured Fields String Item or List of Strings (RFC 9651), as
 * used by WT-Protocol and WT-Available-Protocols. Returns the first string
 * (file scope) and the number of list members, ignoring any parameters.
 */
static const char *
http3_parse_sf_strings(const char *value, unsigned *count)
{
    const char *first = NULL;
    const char *p = value;

    *count = 0;
    while (*p) {
        const char *start, *end;

        while (*p == ' ' || *p == '\t' || *p == ',') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (*p == '"') {
            start = ++p;
            while (*p && *p != '"') {
                p += (*p == '\\' && p[1]) ? 2 : 1;
            }
            end = p;
            if (*p == '"') {
                p++;
            }
        } else {
            /* Not a String; tolerate a bare token. */
            start = p;
            while (*p && *p != ',' && *p != ';' && *p != ' ') {
                p++;
            }
            end = p;
        }
        if (first == NULL) {
            first = wmem_strndup(wmem_file_scope(), start, end - start);
        }
        (*count)++;
        /* Skip parameters. */
        while (*p && *p != ',') {
            p++;
        }
    }
    return first;
}

static void
populate_http3_header_tracking(packet_info *pinfo _U_, http3_stream_info_t *http3_stream,
    const char *header_name, const char *header_value)
{
    /* HTTP/3 header tracking is simpler than HTTP/2 in that the header
     * section is sent as a single HEADERS frame, and the trailer section
     * as a single HEADERS frame.
     * https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1-4
     * CONTINUATION frames do not exist:
     * https://www.rfc-editor.org/rfc/rfc9114.html#appendix-A.2.5-1.20.1
     * Headers may also be carried on PUSH PROMISE frames, which reference
     * a push ID instead of a server-initiated stream ID. If PUSH_PROMISE
     * is used, if the same push ID occurs in multiple frames, the "header
     * sets MUST contain the same fields in the same order, and both the
     * name and the value in each field MUST be exact matches." Server push
     * is not handled yet.
     *
     * Thus, we could do some more error checking regarding those conditions.
     */

    /* There are pseudo-header and header values we wish to save to the
     * bidirectional stream for access across frames, and values we wish
     * to save on a per-direction basis. Right now we don't do the latter,
     * only retrieving them from the full header list, but it might be
     * worth the optimization to pre-process here.
     */
    if (strcmp(header_name, HTTP3_HEADER_NAME_METHOD) == 0) {
        http3_stream->pseudo_headers.method = wmem_strdup(wmem_file_scope(), header_value);
        if (strcmp(header_value, "CONNECT") == 0) {
            /* This is a variant of CONNECT method.
             * Supported variants:
             * 1. "Plain CONNECT"
             *    https://www.rfc-editor.org/rfc/rfc7231#section-4.3.6
             * 2. "Extended CONNECT"
             *     https://www.rfc-editor.org/rfc/rfc9298.html#section-2
             *     https://www.rfc-editor.org/rfc/rfc9298.html#section-3.4
             *     https://www.rfc-editor.org/rfc/rfc8441.html#section-4
             *
             * "Plain CONNECT" utilizes the `:authority' pseudo-header as
             * the connection target.
             * The "Extended CONNECT" uses the pseudo-headers
             * in the same way as other HTTP methods. */
            http3_stream->is_connect = true;
        }
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_PROTOCOL) == 0) {
        http3_stream->pseudo_headers.protocol = wmem_strdup(wmem_file_scope(), header_value);
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_PATH) == 0) {
        http3_stream->pseudo_headers.path = wmem_strdup(wmem_file_scope(), header_value);
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_AUTHORITY) == 0) {
        http3_stream->pseudo_headers.authority = wmem_strdup(wmem_file_scope(), header_value);
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_SCHEME) == 0) {
        http3_stream->pseudo_headers.scheme = wmem_strdup(wmem_file_scope(), header_value);
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_CAPSULE_PROTOCOL) == 0) {
        /* RFC 9297, Section 3.4: a Structured Fields Boolean. */
        http3_stream->capsule_protocol = strcmp(header_value, "?1") == 0;
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_CONNECT_UDP_BIND) == 0) {
        http3_stream->connect_udp_bind = strcmp(header_value, "?1") == 0;
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_WT_PROTOCOL) == 0) {
        unsigned count;

        http3_stream->wt_protocol = http3_parse_sf_strings(header_value, &count);
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_WT_AVAILABLE) == 0) {
        http3_stream->wt_offered = http3_parse_sf_strings(header_value,
                                                         &http3_stream->wt_offered_count);
    } else if (strcmp(header_name, HTTP3_HEADER_NAME_STATUS) == 0) {
        unsigned status_code;

        status_code             = (unsigned)strtoul(header_value, NULL, 10);
        http3_stream->pseudo_headers.status   = wmem_strdup(wmem_file_scope(), header_value);
        http3_stream->pseudo_headers.reason_phrase = val_to_str_const(status_code, vals_http_status_code, "Unknown");
    }
}

static int
decode_http3_headers(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned tvb_offset, unsigned offset,
                     quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    http3_header_data_t           *header_data;         /* The decoded header data block; populated on the first pass. */
    http3_session_info_t          *http3_session;       /* The corresponding HTTP/3 session. */
    tvbuff_t                      *header_tvb;          /* Composite TVB containing the decoded header fields. */
    unsigned                      header_len;           /* Total length of the decoded header fields. */
    int                           hoffset;              /* Offset of a decoded header in the decoded TVB */
    proto_item                    *ti;                  /* Temporary tree item; used in multiple ways when constructing proto trees. */
    http3_pseudo_header_fields_t  pseudo_headers;       /* Pseudo-header values; populated when building proto trees; used when creating column info. */

    http3_session = http3_session_lookup_or_create(pinfo);
    header_data   = http3_get_header_data(pinfo, tvb, offset);

    ws_noisy("pdinfo visited=%d", PINFO_FD_VISITED(pinfo));

    if (!PINFO_FD_VISITED(pinfo)) {
        nghttp3_qpack_decoder         *decoder;
        int                           length = 0;
        http3_stream_dir              packet_direction;

        /*
         * This packet has not been processed yet, which means this is
         *  the first linear scan.  We do header decompression only
         *  once in linear scan and cache the result.  If we don't
         *  cache, already processed data will be fed into decompressor
         *  again and again since dissector will be called randomly.
         *  This makes context out-of-sync.
         */

        length           = tvb_reported_length_remaining(tvb, tvb_offset);
        packet_direction = http3_packet_get_direction(stream_info);
        decoder          = http3_session->qpack_decoder[packet_direction];

        DISSECTOR_ASSERT(decoder);
        DISSECTOR_ASSERT(header_data);
        if (header_data->encoded.bytes != NULL || header_data->encoded.len != 0 ||
            header_data->header_fields != NULL) {
            /* The header data block was already used by another frame. */
            proto_tree_add_expert_format(tree, pinfo, &ei_http3_header_decoding_failed, tvb, tvb_offset, 0,
                "HTTP3 header data block already in use");
            return tvb_offset;
        }
        unsigned *packet_used = (unsigned *)p_get_proto_data(pinfo->pool, pinfo, proto_http3, PROTO_DATA_KEY_BUDGET);
        if (packet_used == NULL) {
            packet_used = wmem_new0(pinfo->pool, unsigned);
            p_add_proto_data(pinfo->pool, pinfo, proto_http3, PROTO_DATA_KEY_BUDGET, packet_used);
        }

        header_data->encoded.bytes = tvb_memdup(wmem_file_scope(), tvb, tvb_offset, length);
        header_data->encoded.pos   = 0;
        header_data->encoded.len   = length;

        nghttp3_qpack_stream_context *sctx = NULL;
        nghttp3_qpack_stream_context_new(&sctx, http3_stream->id, nghttp3_mem_default());

        ws_debug("Header data: %p %d %d", header_data->encoded.bytes, header_data->encoded.pos,
                                header_data->encoded.len);

        header_len = 0;

        /*
         * Attempt to decode headers.
         *
         * TODO: This may incorrectly put headers that were blocked
         * for packet k in the past to this packet n. We will deal with this later
         */
        while (HEADER_BLOCK_ENC_ITER_REMAINING(header_data)) {
            nghttp3_qpack_nv nv;
            uint8_t          flags;

            if (header_len >= QPACK_MAX_HEADER_SIZE || *packet_used + header_len >= QPACK_MAX_PACKET_SIZE) {
                header_data->header_size_exceeded = true;
                break;
            }

            ws_noisy("%p %p:%d decode decoder=%p sctx=%p", header_data->encoded.bytes,
                                    HEADER_BLOCK_ENC_ITER_PTR(header_data),
                                    HEADER_BLOCK_ENC_ITER_REMAINING(header_data), decoder, sctx);

            int32_t nread = (int32_t)nghttp3_qpack_decoder_read_request(decoder, sctx, &nv, &flags,
                                                                      HEADER_BLOCK_ENC_ITER_PTR(header_data),
                                                                      HEADER_BLOCK_ENC_ITER_REMAINING(header_data), 1);
            /*
             * Check for decoding errors.
             */
            if (nread < 0) {
                header_data->state = HTTP3_HD_DECODER_ERROR;
                header_data->error = nread;
                ws_debug("Early return nread=%d err=%s", nread, nghttp3_strerror(nread));
                break;
            }

            /*
             * Check whether the QPACK decoder is blocked on QPACK encoder stream.
             */
            if (flags & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED) {
                header_data->state  = HTTP3_HD_DECODER_BLOCKED;
                ws_debug("Early return nread=%d blocked=%" PRIu8 " ricnt=%" PRIu64 " wicnt=%" PRIu64,
                    nread, flags, nghttp3_qpack_stream_context_get_ricnt(sctx),
                    nghttp3_qpack_decoder_get_icnt(decoder));
                break;
            }

            /*
             * Check whether the decoder has emitted header data.
             */
            if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
                http3_header_field_t  *out;

                ws_noisy("Emit nread=%d flags=%" PRIu8 "", nread, flags);

                /* Create an output field and add it to the headers array */
                out = wmem_new0(wmem_file_scope(), http3_header_field_t);

                /* Populate the `encoded' portion. */
                out->encoded.len    = nread;
                out->encoded.offset = header_data->encoded.pos;

                /* Populate the `decoded' portion. */
                get_header_field_pstr(pinfo->pool, &nv, &out->decoded.bytes, &out->decoded.len);

                /* Add the decoded header field to the header data. */
                if (header_data->header_fields == NULL) {
                    header_data->header_fields = wmem_array_new(wmem_file_scope(), sizeof(http3_header_field_t));
                }
                wmem_array_append(header_data->header_fields, out, 1);

                header_len += out->decoded.len;

            } else {
                proto_tree_add_expert_format(tree, pinfo, &ei_http3_header_decoding_no_output, tvb, tvb_offset, 0,
                                             "QPACK - nothing emitted decoder %p ctx %p flags %" PRIu8 " error %d (%s)",
                                             decoder, sctx, flags, nread, nghttp3_strerror((int)nread));
            }

            /*
             * Check whether the QPACK decoder has finished.
             */
            if (nread == 0 || (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL)) {
                break;
            }

            HEADER_BLOCK_ENC_ITER_INC(header_data, nread);
        }
        nghttp3_qpack_stream_context_del(sctx);
        *packet_used += header_len;

        if (stream_info->from_server) {
            if (!http3_stream->response_header_data) {
                http3_stream->response_header_data = wmem_list_new(wmem_file_scope());
            }
            wmem_list_append(http3_stream->response_header_data, header_data);
        } else {
            if (!http3_stream->request_header_data) {
                http3_stream->request_header_data = wmem_list_new(wmem_file_scope());
            }
            wmem_list_append(http3_stream->request_header_data, header_data);
        }
    }

    /* Check if any expert information fields have to be added.
     */
    if (header_data->state == HTTP3_HD_DECODER_ERROR) {
        proto_tree_add_expert_format(tree, pinfo, &ei_http3_header_decoding_failed, tvb, tvb_offset, 0,
            "QPACK decoding error %d (%s)",
            header_data->error, nghttp3_strerror(header_data->error));
    } else if (header_data->state == HTTP3_HD_DECODER_BLOCKED) {
        ti  = proto_tree_add_boolean(tree, hf_http3_header_qpack_blocked, tvb, tvb_offset, 0, true);
        proto_item_set_generated(ti);
        proto_tree_add_expert_format(tree, pinfo, &ei_http3_header_decoding_blocked, tvb, tvb_offset, 0,
            "QPACK decoding blocked");
    }

    if (header_data->encoded.pos < tvb_offset && header_data->encoded.len != 0) {
        proto_tree_add_expert_format(tree, pinfo, &ei_http3_header_encoded_state, tvb, tvb_offset, 0,
            "HTTP3 encoded headers - bytes %p pos %d len %d", header_data->encoded.bytes,
            header_data->encoded.pos, header_data->encoded.len);
    }

    if ((header_data->header_fields == NULL) || (wmem_array_get_count(header_data->header_fields) == 0)) {
        if (header_data->header_size_exceeded) {
            proto_tree_add_expert(tree, pinfo, &ei_http3_header_size, tvb, tvb_offset, 0);
        }
        return tvb_offset;
    }

    /* Header data contains decoded header values; start building the protocol trees. */
    header_tvb      = tvb_new_composite();
    header_len      = 0;
    hoffset         = 0;
    pseudo_headers  = HTTP3_PSEUDO_HEADERS_INITIALIZER;

    for (unsigned i = 0; i < wmem_array_get_count(header_data->header_fields); ++i) {
        http3_header_field_t    *in;
        tvbuff_t                *next_tvb;

        in = (http3_header_field_t *)wmem_array_index(header_data->header_fields, i);
        header_len += in->decoded.len;

        /* Now setup the tvb buffer to have the new data */
        next_tvb = tvb_new_child_real_data(tvb, (uint8_t*)in->decoded.bytes, in->decoded.len, in->decoded.len);
        tvb_composite_append(header_tvb, next_tvb);
    }

    tvb_composite_finalize(header_tvb);
    add_new_data_source(pinfo, header_tvb, "Decompressed Header");

    ti = proto_tree_add_uint(tree, hf_http3_headers_decoded_length, header_tvb, hoffset, 1, header_len);
    proto_item_set_generated(ti);
    if (header_data->header_size_exceeded) {
        expert_add_info(pinfo, ti, &ei_http3_header_size);
    }

    ti = proto_tree_add_uint(tree, hf_http3_headers_count, header_tvb, hoffset, 1,
                             wmem_array_get_count(header_data->header_fields));
    proto_item_set_generated(ti);

    wmem_strbuf_t *headers_buf = wmem_strbuf_create(pinfo->pool);
    wmem_strbuf_t *header_buf;

    for (unsigned i = 0; i < wmem_array_get_count(header_data->header_fields); ++i) {
        http3_header_field_t    *in;
        proto_item              *header;
        proto_tree              *header_tree;
        uint32_t                header_name_length;
        const char             *header_name;
        uint32_t                header_value_length;
        const char             *header_value;

        in = (http3_header_field_t *)wmem_array_index(header_data->header_fields, i);

        /* Populate tree with header name/value details. */
        /* Add 'Header' subtree with description. */
        header = proto_tree_add_item(tree, hf_http3_header, tvb, tvb_offset, in->encoded.len, ENC_NA);

        header_tree = proto_item_add_subtree(header, ett_http3_headers);

        /* header value length */
        proto_tree_add_item_ret_uint(header_tree, hf_http3_header_name_length, header_tvb, hoffset, 4,
                                     ENC_BIG_ENDIAN, &header_name_length);
        hoffset += 4;

        /* Add header name. */
        proto_tree_add_item_ret_string(header_tree, hf_http3_header_name, header_tvb, hoffset, header_name_length,
                                       ENC_ASCII | ENC_NA, pinfo->pool, (const uint8_t**)&header_name);
        hoffset += header_name_length;

        /* header value length */
        proto_tree_add_item_ret_uint(header_tree, hf_http3_header_value_length, header_tvb, hoffset, 4,
                                     ENC_BIG_ENDIAN, &header_value_length);
        hoffset += 4;

        /* Add header value. */
        proto_tree_add_item_ret_string(header_tree, hf_http3_header_value, header_tvb, hoffset, header_value_length,
                                       ENC_ASCII | ENC_NA, pinfo->pool, (const uint8_t**)&header_value);

        try_add_named_header_field(header_tree, pinfo, header_tvb, hoffset, header_value_length,
                                   header_name, header_value);

        hoffset += header_value_length;

        /* Create a buffer of one header name and value per line to resemble
         * text-based HTTP for adding to Follow Stream. The header_tvb already
         * created has the string lengths and lacks newlines. */
        header_buf = wmem_strbuf_new(pinfo->pool, header_name);
        wmem_strbuf_append_printf(header_buf, ": %s", header_value);
        proto_item_append_text(header, ": %s", wmem_strbuf_get_str(header_buf));
        wmem_strbuf_append_printf(headers_buf, "%s\n", wmem_strbuf_finalize(header_buf));

        /* Track pseudo-header and header values stored persistently. */
        if (!PINFO_FD_VISITED(pinfo)) {
            populate_http3_header_tracking(pinfo, http3_stream,
                header_name, header_value);
        }

        /* Add special values to the tree for certain pseudo-headers
         * and headers, and collect the values for later processing,
         * as some depend on each other. */
        if (strcmp(header_name, HTTP3_HEADER_NAME_METHOD) == 0) {
            pseudo_headers.method = header_value;
        } else if (strcmp(header_name, HTTP3_HEADER_NAME_PROTOCOL) == 0) {
            pseudo_headers.protocol = header_value;
        } else if (strcmp(header_name, HTTP3_HEADER_NAME_PATH) == 0) {
            pseudo_headers.path = header_value;
        } else if (strcmp(header_name, HTTP3_HEADER_NAME_AUTHORITY) == 0) {
            pseudo_headers.authority = header_value;
        } else if (strcmp(header_name, HTTP3_HEADER_NAME_SCHEME) == 0) {
            pseudo_headers.scheme = header_value;
        } else if (strcmp(header_name, HTTP3_HEADER_NAME_STATUS) == 0) {
            unsigned status_code;

            status_code             = (unsigned)strtoul(header_value, NULL, 10);
            pseudo_headers.status   = header_value;
            pseudo_headers.reason_phrase = val_to_str_const(status_code, vals_http_status_code, "Unknown");
            proto_item_append_text(header, " %s", pseudo_headers.reason_phrase);
            proto_item_append_text(proto_item_get_parent(header), ", %s %s", pseudo_headers.status, pseudo_headers.reason_phrase);
        } else if (strcmp(header_name, HTTP3_HEADER_NAME_TRANSFER_ENCODING) == 0) {
            /* The Transfer-Encoding header field MUST NOT be used.
             * https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1-11 */
            expert_add_info(pinfo, header, &ei_http3_header_transfer_encoding);
        }

        tvb_offset += in->encoded.len;
    }

    if (have_tap_listener(http3_follow_tap)) {
        quic_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, quic_follow_tap_data_t);

        wmem_strbuf_append(headers_buf, "\n");
        follow_data->tvb = tvb_new_child_real_data(header_tvb,
            (const uint8_t*)wmem_strbuf_get_str(headers_buf),
            (unsigned)wmem_strbuf_get_len(headers_buf),
            (unsigned)wmem_strbuf_get_len(headers_buf));
        follow_data->stream_id = http3_stream->id;
        follow_data->from_server = stream_info->from_server;

        tap_queue_packet(http3_follow_tap, pinfo, follow_data);
    }

    /* We have finished constructing the tree for the header fields.
     * Proceed to determine whether this is a variant of the CONNECT
     * method and to update the info column display accordingly.
     *
     * We do this here, because while pseudo-headers must appear before
     * regular headers, there is no guarantee of their internal ordering
     * (although some implementations may assume that), and we want to
     * add to COL_INFO in a particular order, and only can determine
     * the CONNECT variant with both ":protocol" and ":method", etc.
     */
    if (pseudo_headers.method != NULL) {
        const char   *uri;

        if (!PINFO_FD_VISITED(pinfo)) {
            if (http3_stream->is_connect && pseudo_headers.protocol) {
                http3_stream->protocol = wmem_strdup(wmem_file_scope(), pseudo_headers.protocol);
                http3_stream->next_handle = http_upgrade_dissector(http3_stream->protocol);
                http3_stream->upgrade_info = wmem_new0(wmem_file_scope(), http_upgrade_info_t);
                http3_stream->upgrade_info->server_port = pinfo->destport;
                http3_stream->upgrade_info->http_version = 3;
                http3_stream->upgrade_info->get_header_value = http3_get_header_value;
                /*
                 * WebTransport (draft-ietf-webtrans-http3) and MASQUE
                 * (RFC 9298, RFC 9484, connect-ethernet) use the Capsule
                 * Protocol whether or not Capsule-Protocol is sent.
                 */
                if (strcmp(http3_stream->protocol, "webtransport") == 0 ||
                    strcmp(http3_stream->protocol, "webtransport-h3") == 0 ||
                    strcmp(http3_stream->protocol, "connect-udp") == 0 ||
                    strcmp(http3_stream->protocol, "connect-ip") == 0 ||
                    strcmp(http3_stream->protocol, "connect-ethernet") == 0) {
                    http3_stream->capsule_protocol = true;
                }
            }
        }

        /* HTTP/1.1 and HTTP/2 only add the method and path here */
        uri = http3_get_request_full_uri(pinfo, http3_stream);
        col_append_sep_fstr(pinfo->cinfo, COL_INFO, ": ", "%s %s",
            pseudo_headers.method, uri ? uri : (pseudo_headers.path ? pseudo_headers.path : ""));
    } else if (pseudo_headers.status != NULL) {
        DISSECTOR_ASSERT(pseudo_headers.reason_phrase); /* Must be filled together with `:status' */
        /* append the status code and the reason phrase (for example, HEADERS: 200 OK) */
        col_append_sep_fstr(pinfo->cinfo, COL_INFO, ": ", "%s %s",
            pseudo_headers.status, pseudo_headers.reason_phrase);
    }

    return tvb_offset;
}

#else /* HAVE_NGHTTP3 */
const char *
http3_get_header_value(packet_info *pinfo _U_, const char* name _U_, bool the_other_direction _U_) {
    return NULL;
}

#endif /* HAVE_NGHTTP3 */

static http3_session_info_t *
http3_session_new(void)
{
    http3_session_info_t *http3_session;

    http3_session = wmem_new0(wmem_file_scope(), http3_session_info_t);

#ifdef HAVE_NGHTTP3
    http3_initialize_qpack_decoders(http3_session);
#endif

    return http3_session;
}

static http3_session_info_t *
http3_session_lookup_or_create(packet_info *pinfo)
{
    http3_session_info_t *http3_session;

    /* First, try to look up the session by initial QUIC DCID */
    quic_cid_t initial_dcid = {0};
    if (quic_conn_data_get_conn_client_dcid_initial(pinfo, &initial_dcid)) {
        /* Look up the session data in the conn map */
        http3_session = (http3_session_info_t *)wmem_map_lookup(HTTP3_CONN_INFO_MAP, &initial_dcid);
        if (http3_session == NULL) {
            quic_cid_t *dcid_p = wmem_memdup(wmem_file_scope(), &initial_dcid, sizeof(initial_dcid));
            http3_session = http3_session_new();
            wmem_map_insert(HTTP3_CONN_INFO_MAP, dcid_p, http3_session);
        }
    } else {
        /* Initial DCID can not be found, use the 5-tuple for lookup */
        conversation_t *conversation = find_or_create_conversation(pinfo);
        http3_session                = (http3_session_info_t *)conversation_get_proto_data(conversation, proto_http3);

        if (http3_session == NULL) {
            http3_session = http3_session_new();
            conversation_add_proto_data(conversation, proto_http3, http3_session);
        }
    }

    return http3_session;
}

#ifdef HAVE_NGHTTP3

static conversation_t *
http3_find_inner_conversation(packet_info *pinfo, quic_stream_info *stream_info, http3_stream_info_t *http3_stream, void **ctx)
{
    conversation_t *inner_conv = NULL;

    if (stream_info != NULL) {
        if (ctx) {
            *ctx = pinfo->conv_elements;
        }

        wmem_array_t *conversation_elements = wmem_array_new(pinfo->pool, sizeof(conversation_element_t));

        conversation_element_t h3_stream_addr = {
            .type     = CE_ADDRESS,
            .addr_val = (pinfo->srcport < pinfo->destport) ? pinfo->src : pinfo->dst,
        };
        wmem_array_append_one(conversation_elements, h3_stream_addr);

        conversation_element_t h3_stream_port = {
            .type     = CE_PORT,
            .port_val = (pinfo->srcport < pinfo->destport) ? pinfo->srcport : pinfo->destport,
        };
        wmem_array_append_one(conversation_elements, h3_stream_port);

        conversation_element_t h3_stream_quic_stream = {
            .type       = CE_UINT64,
            .uint64_val = http3_stream->id,
        };
        wmem_array_append_one(conversation_elements, h3_stream_quic_stream);

        conversation_element_t h3_stream_last = {
            .type                  = CE_CONVERSATION_TYPE,
            .conversation_type_val = CONVERSATION_LOG,
        };
        wmem_array_append_one(conversation_elements, h3_stream_last);

        pinfo->conv_elements = (conversation_element_t *)wmem_array_get_raw(conversation_elements);
        inner_conv           = find_conversation_pinfo(pinfo, 0);
        if (!inner_conv) {
            inner_conv = conversation_new_full(pinfo->fd->num, pinfo->conv_elements);
        }
    }

    return inner_conv;
}

static void
http3_reset_inner_conversation(packet_info *pinfo, void *ctx)
{
    if (ctx) {
        struct conversation_element *conv_elements = (struct conversation_element *)ctx;
        pinfo->conv_elements                       = conv_elements;
    }
}

enum body_decompression {
    BODY_DECOMPRESSION_NONE,
    BODY_DECOMPRESSION_ZLIB,
    BODY_DECOMPRESSION_BROTLI,
    BODY_DECOMPRESSION_ZSTD,
    BODY_DECOMPRESSION_FAIL
};

static enum body_decompression
get_body_decompression_info(packet_info *pinfo)
{
    const char *content_encoding = http3_get_header_value(pinfo, HTTP3_HEADER_NAME_CONTENT_ENCODING, false);
    const char *status = http3_get_header_value(pinfo, HTTP3_HEADER_NAME_STATUS, false);
    if (content_encoding == NULL) {
        return BODY_DECOMPRESSION_NONE;
    }
    if (!http3_decompress_body || g_strcmp0(status, HTTP3_HEADER_STATUS_PARTIAL_CONTENT) == 0) {
        return BODY_DECOMPRESSION_FAIL;
    }
#ifdef USE_ZLIB_OR_ZLIBNG
    if (strncmp(content_encoding, "gzip", 4) == 0 || strncmp(content_encoding, "deflate", 7) == 0) {
        return BODY_DECOMPRESSION_ZLIB;
    }
#endif
#ifdef HAVE_BROTLI
    if (strncmp(content_encoding, "br", 2) == 0) {
        return BODY_DECOMPRESSION_BROTLI;
    }
#endif
#ifdef HAVE_ZSTD
    if (strncmp(content_encoding, "zstd", 4) == 0) {
        return BODY_DECOMPRESSION_ZSTD;
    }
#endif

    return BODY_DECOMPRESSION_FAIL;
}

static void
dissect_http3_body_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *body_tree, http3_stream_info_t *http3_stream, bool decompression_success)
{
    unsigned length = tvb_reported_length(tvb);
    http_eo_t *eo_info;
    const char *content_type = http3_get_header_value(pinfo, HTTP3_HEADER_NAME_CONTENT_TYPE, false);

    proto_tree_add_item(body_tree, hf_http3_data, tvb, 0, length, ENC_NA);

    if (have_tap_listener(http3_follow_tap)) {
        quic_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, quic_follow_tap_data_t);

        follow_data->tvb = tvb;
        follow_data->stream_id = http3_stream->id;
        follow_data->from_server = http3_stream->direction;

        tap_queue_packet(http3_follow_tap, pinfo, follow_data);
    }

    if (have_tap_listener(http_eo_tap)) {
        eo_info = wmem_new0(pinfo->pool, http_eo_t);

        eo_info->filename = http3_stream->pseudo_headers.path;
        eo_info->hostname = http3_stream->pseudo_headers.authority;
        eo_info->content_type = content_type;
        eo_info->payload = tvb;

        tap_queue_packet(http_eo_tap, pinfo, eo_info);
    }

    /* If we couldn't, or wouldn't, decompress the data, stop here. */
    if (!decompression_success)
        return;

    if (content_type != NULL) {
        const char *semicolon = ws_strchrnul(content_type, ';');
        char *media_type = wmem_ascii_strdown(pinfo->pool, content_type, semicolon - content_type);
        char *media_type_parameters = NULL;
        while (*semicolon && *semicolon == ';' && g_ascii_isspace(*semicolon)) {
            ++semicolon;
        }
        if (*semicolon) {
            media_type_parameters = wmem_strdup(pinfo->pool, semicolon);
        }
        media_content_info_t media_type_metadata = { MEDIA_CONTAINER_HTTP_OTHERS, media_type_parameters, NULL, NULL};
        if (!dissector_try_string_with_data(media_type_dissector_table, media_type,
            tvb, pinfo, proto_tree_get_root(body_tree), true, &media_type_metadata)) {

            const char *saved_match_string = pinfo->match_string;
            pinfo->match_string = media_type;
            call_dissector_with_data(media_handle, tvb, pinfo, proto_tree_get_root(body_tree), &media_type_metadata);
            pinfo->match_string = saved_match_string;
        }
    }
}

static void
dissect_http3_data_full_body(tvbuff_t *tvb, packet_info *pinfo, proto_tree *http3_tree, http3_stream_info_t *http3_stream)
{
    unsigned datalen = tvb_reported_length(tvb);
    proto_tree *body_tree = http3_tree;
    tvbuff_t *next_tvb = tvb;

    const char *content_encoding = http3_get_header_value(pinfo, HTTP3_HEADER_NAME_CONTENT_ENCODING, false);
    enum body_decompression decompression = get_body_decompression_info(pinfo);
    bool decompression_success = true;

    if (decompression != BODY_DECOMPRESSION_NONE) {
        proto_item *compressed_ti = NULL;

        tvbuff_t *decompressed_tvb = NULL;
        switch (decompression) {
        case BODY_DECOMPRESSION_ZLIB:
            decompressed_tvb = tvb_child_uncompress_zlib(tvb, tvb, 0, datalen);
            break;
        case BODY_DECOMPRESSION_BROTLI:
            decompressed_tvb = tvb_child_uncompress_brotli(tvb, tvb, 0, datalen);
            break;
        case BODY_DECOMPRESSION_ZSTD:
            decompressed_tvb = tvb_child_uncompress_zstd(tvb, tvb, 0, datalen);
            break;
        default:
            break;
        }

        compressed_ti = proto_tree_add_none_format(http3_tree,
            hf_http3_encoded_entity, tvb, 0, datalen,
            "Content-encoded entity body (%s): %u bytes",
            content_encoding == NULL ? "unknown" : content_encoding, datalen);

        if (decompressed_tvb) {
            unsigned decompressed_length = tvb_reported_length(decompressed_tvb);
            add_new_data_source(pinfo, decompressed_tvb, "Decompressed entity body");

            proto_item_append_text(compressed_ti, " -> %u bytes", decompressed_length);
            body_tree = proto_item_add_subtree(compressed_ti, ett_http3_encoded_entity);
            next_tvb = decompressed_tvb;
        } else {
            expert_add_info(pinfo, compressed_ti, &ei_http3_body_decompression_failed);
            decompression_success = false;
        }
    }

    dissect_http3_body_data(next_tvb, pinfo, body_tree, http3_stream, decompression_success);
}

static void
dissect_http3_data_partial_body(tvbuff_t *tvb, packet_info *pinfo, proto_tree *http3_tree, quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    unsigned length;
    void    *saved_ctx = NULL;

    if (http3_stream->is_connect) {
        /* Part of a tunneled CONNECT method. */
        proto_item_append_text(http3_tree, " (tunneled data)");
    } else {
        /* Not part of CONNECT, frame that should be reassembled later. */
        proto_item_append_text(http3_tree, " (partial entity body)");
    }

    length = tvb_reported_length(tvb);
    /* Adding this seems redundant with http3.frame_payload. */
    proto_tree_add_item(http3_tree, hf_http3_data, tvb, 0, length, ENC_NA);

    if (http3_stream->next_handle) {
        /* Extended CONNECT */
        /* inner_conv = */ http3_find_inner_conversation(pinfo, stream_info, http3_stream, &saved_ctx);
        http3_stream->upgrade_info->from_server = http3_stream->direction;
        call_dissector_only(http3_stream->next_handle, tvb, pinfo, proto_tree_get_root(http3_tree), http3_stream->upgrade_info);
        http3_reset_inner_conversation(pinfo, saved_ctx);
    }
}

static bool
should_attempt_to_reassemble_data_content(http3_stream_info_t *http3_stream)
{
    /* If this data frame is part of a CONNECT tunnel, don't try to reassemble.
     * XXX - This is what HTTP/2 does, but perhaps CONNECT data should also
     * use the streaming reassembly mode, once that is implemented.
     */
    if (http3_stream->is_connect) {
        return false;
    }

    return true;
}

static tvbuff_t*
reassemble_http3_data_into_full_content(tvbuff_t *tvb, packet_info *pinfo, proto_tree *http3_tree, unsigned offset, quic_stream_info *stream_info, http3_stream_info_t *http3_stream, bool fin)
{
    if (!should_attempt_to_reassemble_data_content(http3_stream)) {
        return NULL;
    }

    fragment_head *head = NULL;
    unsigned remaining = tvb_captured_length_remaining(tvb, offset);
    unsigned content_length;
    bool content_length_set = false;

    /* We can re-use the QUIC reassembly functions; we only have one body
     * reassembly per request/response (since we only reassemble at FIN
     * or when reaching the content-length), so the QUIC stream_info
     * has all the necessary information to make the reassembly unique. */

    /* Are we starting the body defragmentation? */
    if (!PINFO_FD_VISITED(pinfo) && !fragment_get(&http3_body_reassembly_table, pinfo, 0, stream_info)) {
        /* If so, do we know the content length */
        const char *content_length_str = http3_get_header_value(pinfo, HTTP3_HEADER_NAME_CONTENT_LENGTH, false);
        if (content_length_str && ws_strtou(content_length_str, NULL, &content_length)) {
            content_length_set = true;
            /* Is this DATA frame the entire content-length? */
            if (remaining == content_length) {
                /* Yes; there are no more DATA frames. If FIN isn't set, that
                 * is because a later QUIC frame with no DATA will have FIN.
                 * Let's go ahead and desegment now. The reassembly head isn't
                 * created, so we can't use fragment_set_tot_len, which will
                 * handle this in the other cases.
                 *
                 * XXX - Would it be simpler to have something like
                 * fragment_start_seq_check?
                 */
                fin = true;
            }
        }
    }

    /* We might want a fragment_add_next instead of fragment_add_check_next so
     * that we can get reassembly errors when the segment is too long instead
     * of creating a new reassembly. */
    head = fragment_add_check_next(&http3_body_reassembly_table, tvb, offset, pinfo, 0, stream_info, remaining, !fin);
    if (content_length_set) {
        fragment_set_tot_len(&http3_body_reassembly_table, pinfo, 0, stream_info, content_length);
    }

    if (head) {
        if (!PINFO_FD_VISITED(pinfo)) {
            /* XXX - Remember that we dissected via DATA frames so we don't need
             * to dissect at FIN in a non-DATA frame, e.g. HEADERS or GREASE. */
        }
        /* The Info column information is less useful when dissected in the
         * same capture file frame, even in a different HTTP/3 DATA frame. */
        if (pinfo->num != head->reassembled_in) {
            col_append_frame_number(pinfo, COL_INFO, " [HTTP/3 reassembled in #%u]",
                head->reassembled_in);
        }
        /* This should work now (layer numbers are more stable), but check
         * to see if we need to do what HTTP/2 does. */
        return process_reassembled_data(tvb, offset, pinfo, "Reassembled body",
            head, &http3_body_fragment_items, NULL, http3_tree);

#if 0
        proto_tree_add_uint(http3_tree, hf_http3_body_reassembled_in, tvb, 0,
            0, head->reassembled_in);
#endif
    }

    return NULL;
}

static int
dissect_http3_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *http3_tree, unsigned offset _U_,
                   quic_stream_info *stream_info, http3_stream_info_t *http3_stream, bool fin)
{
    /* Padding is not defined in HTTP/3 DATA Frames
     * https://www.rfc-editor.org/rfc/rfc9114.html#name-comparison-of-http-2-and-ht
     */

    /* XXX - HTTP/2 supports fake headers for a stream here */

    /* "Because some messages are large or unbounded, endpoints SHOULD begin
     * processing partial HTTP messages once enough of the message has been
     * received to make progress."
     * https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1-14
     * Not all possible media type subdissectors support defragmentation via
     * setting desegment_offset and desegment_len in pinfo, and the necessary
     * hooks are not in this dissector. For now, just reassemble everything
     * into the full content.
     *
     * XXX - Cf. what the HTTP/2 dissector does for the streaming reassembly
     * mode.
     */

    tvbuff_t *data_tvb = reassemble_http3_data_into_full_content(tvb, pinfo, http3_tree, offset, stream_info, http3_stream, fin);
    if (data_tvb) {
        dissect_http3_data_full_body(data_tvb, pinfo, http3_tree, http3_stream);
    } else {
        dissect_http3_data_partial_body(tvb, pinfo, http3_tree, stream_info, http3_stream);
    }

    return tvb_reported_length(tvb);
}
#else
static int
dissect_http3_data(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *http3_tree, unsigned offset _U_,
                   quic_stream_info *stream_info _U_, http3_stream_info_t *http3_stream _U_, bool fin _U_)
{
    unsigned length = tvb_reported_length(tvb);
    /* Adding this seems redundant with http3.frame_payload. */
    proto_tree_add_item(http3_tree, hf_http3_data, tvb, 0, length, ENC_NA);

    return length;
}
#endif /* HAVE_NGHTTP3 */

static unsigned
#ifdef HAVE_NGHTTP3
dissect_http3_headers(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned tvb_offset, unsigned offset,
                      quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
#else
dissect_http3_headers(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree _U_, unsigned tvb_offset _U_, unsigned offset _U_,
                      quic_stream_info *stream_info _U_, http3_stream_info_t *http3_stream)
#endif
{
    if (http3_stream->direction == FROM_CLIENT_TO_SERVER) {
        if (http3_stream->request_frame_num == 0) {
            http3_stream->request_frame_num = pinfo->num;
            http3_stream->request_ts = pinfo->abs_ts;
        }
    } else {
        if (http3_stream->response_frame_num == 0) {
            http3_stream->response_frame_num = pinfo->num;
        }
    }
#ifdef HAVE_NGHTTP3
    decode_http3_headers(tvb, pinfo, tree, tvb_offset, offset, stream_info, http3_stream);
#else
    if (have_tap_listener(http3_follow_tap)) {
        quic_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, quic_follow_tap_data_t);

        follow_data->tvb = tvb;
        follow_data->stream_id = http3_stream->id;
        follow_data->from_server = stream_info->from_server;

        tap_queue_packet(http3_follow_tap, pinfo, follow_data);
    }
#endif
    return tvb_reported_length(tvb);
}

/* Settings */
static int
dissect_http3_settings(tvbuff_t *tvb, packet_info *pinfo, proto_tree *http3_tree, unsigned offset,
                       http3_stream_dir settings_dir _U_)
{
    uint64_t    settingsid, value;
    unsigned    lenvar;
    proto_item  *ti_settings, *pi;
    proto_tree  *settings_tree;

    while (tvb_reported_length_remaining(tvb, offset) > 0) {
        ti_settings   = proto_tree_add_item(http3_tree, hf_http3_settings, tvb, offset, 2, ENC_NA);
        settings_tree = proto_item_add_subtree(ti_settings, ett_http3_settings);
        pi            = proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_identifier, tvb, offset, -1,
                                            ENC_VARINT_QUIC, &settingsid, &lenvar);
        /* Check if it is a GREASE Settings ID */
        if (http3_is_reserved_code(settingsid)) {
            proto_item_set_text(pi, "Settings Identifier: Reserved (%#" PRIx64 ")", settingsid);
            proto_item_append_text(ti_settings, " - Reserved (GREASE)");
        } else {
            proto_item_append_text(ti_settings, " - %s",
                                   val64_to_str_wmem(pinfo->pool, settingsid, http3_settings_vals, "Unknown (%#" PRIx64 ")"));
        }

        offset += lenvar;
        proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_value, tvb, offset, -1, ENC_VARINT_QUIC, NULL,
                                       &lenvar);

        switch (settingsid) {
        case HTTP3_QPACK_MAX_TABLE_CAPACITY:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_qpack_max_table_capacity, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
#ifdef HAVE_NGHTTP3
            if (!PINFO_FD_VISITED(pinfo)) {
                /*
                 * RFC 9204, Section 3.2.3: this is the capacity of the
                 * sender's DECODER, i.e. of the table the peer's encoder
                 * fills. It fixes MaxEntries for every Required Insert
                 * Count the peer sends (Section 4.5.1.1). Apply it to the
                 * decoder of the opposite direction, while that decoder
                 * has not consumed an encoder instruction yet (the dynamic
                 * table capacity is 0 until SETTINGS arrive, Section 3.2.3).
                 */
                http3_session_info_t *http3_session = http3_session_lookup_or_create(pinfo);
                int peer_dir = settings_dir == FROM_CLIENT_TO_SERVER ? FROM_SERVER_TO_CLIENT : FROM_CLIENT_TO_SERVER;
                nghttp3_qpack_decoder *decoder = http3_session->qpack_decoder[peer_dir];
                if (!http3_session->qpack_capacity_announced[peer_dir] &&
                    nghttp3_qpack_decoder_get_icnt(decoder) == 0) {
                    http3_session->qpack_capacity_announced[peer_dir] = true;
                    /* The value comes from the capture: never let it raise
                     * the memory bound above the one used before SETTINGS. */
                    http3_create_qpack_decoder(http3_session, peer_dir,
                                               value > QPACK_MAX_DTABLE_SIZE ? QPACK_MAX_DTABLE_SIZE : (size_t)value);
                }
            }
            if (value > QPACK_MAX_DTABLE_SIZE) {
                /* Decoded with MaxEntries from QPACK_MAX_DTABLE_SIZE instead:
                 * field sections sent after 2 * MaxEntries insertions may not
                 * decode (RFC 9204, Section 4.5.1.1). */
                expert_add_info_format(pinfo, ti_settings, &ei_http3_qpack_capacity_clamped,
                    "QPACK table capacity %" PRIu64 " is above the supported %u; later field sections may not decode",
                    value, (unsigned)QPACK_MAX_DTABLE_SIZE);
            }
#endif
            break;
        case HTTP3_SETTINGS_MAX_FIELD_SECTION_SIZE:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_max_field_section_size, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
            break;
        case HTTP3_QPACK_BLOCKED_STREAMS:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_qpack_blocked_streams, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
            break;
        case HTTP3_EXTENDED_CONNECT:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_extended_connect, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
            break;
        case HTTP3_WEBTRANSPORT:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_webtransport, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
            break;
        case HTTP3_H3_DATAGRAM:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_h3_datagram, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
            break;
        case HTTP3_H3_DATAGRAM_DRAFT04:
            proto_tree_add_item_ret_varint(settings_tree, hf_http3_settings_h3_datagram_draft04, tvb, offset, -1,
                                           ENC_VARINT_QUIC, &value, &lenvar);
            proto_item_append_text(ti_settings, ": %" PRIu64, value);
            break;
        default:
            /* No Default */
            break;
        }
        offset += lenvar;
        proto_item_set_end(ti_settings, tvb, offset);
    }

    return offset;
}

/**
 * Priority Update
 */
static int
dissect_http3_priority_update(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *http3_tree, unsigned offset,
                              http3_stream_info_t *http3_stream)
{
    uint64_t element_id;
    unsigned priority_field_value_len;
    unsigned lenvar;

    proto_tree_add_item_ret_varint(http3_tree, hf_http3_priority_update_element_id, tvb, offset, -1, ENC_VARINT_QUIC,
                                   &element_id, &lenvar);
    offset += lenvar;
    priority_field_value_len = tvb_reported_length_remaining(tvb, offset);

    proto_tree_add_item(http3_tree, hf_http3_priority_update_field_value, tvb, offset, priority_field_value_len,
                        ENC_ASCII);

    if (have_tap_listener(http3_follow_tap)) {
        quic_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, quic_follow_tap_data_t);

        wmem_strbuf_t *priority_buf = wmem_strbuf_new(pinfo->pool, "priority: ");
        tvbuff_t *priority_tvb = tvb_new_composite();
        tvb_composite_append(priority_tvb,
                             tvb_new_child_real_data(tvb,
                                (const uint8_t*)wmem_strbuf_get_str(priority_buf),
                                (unsigned)wmem_strbuf_get_len(priority_buf),
                                (unsigned)wmem_strbuf_get_len(priority_buf)));
        tvb_composite_append(priority_tvb, tvb_new_subset_length(tvb, offset, priority_field_value_len));
        priority_buf = wmem_strbuf_create(pinfo->pool);
        wmem_strbuf_append_printf(priority_buf, " [Prioritized Element ID %" PRIu64 "]\n", element_id);
        tvb_composite_append(priority_tvb,
                             tvb_new_child_real_data(tvb,
                                (const uint8_t*)wmem_strbuf_get_str(priority_buf),
                                (unsigned)wmem_strbuf_get_len(priority_buf),
                                (unsigned)wmem_strbuf_get_len(priority_buf)));
        tvb_composite_finalize(priority_tvb);
        follow_data->tvb = priority_tvb;
        follow_data->stream_id = http3_stream->id;
        follow_data->from_server = http3_stream->direction;

        tap_queue_packet(http3_follow_tap, pinfo, follow_data);
    }

    offset += priority_field_value_len;

    return offset;
}

/* The request stream with the given ID, if HTTP/3 has seen it. */
static http3_stream_info_t *
http3_lookup_request_stream(packet_info *pinfo, struct quic_info_data *quic_info, uint64_t stream_id)
{
    quic_stream_info request = {
        .stream_id = stream_id,
        .quic_info = quic_info,
        .from_server = false,   /* Both directions share the client's state. */
    };

    if (QUIC_STREAM_TYPE(stream_id) != QUIC_STREAM_CLIENT_BIDI) {
        return NULL;
    }
    return (http3_stream_info_t *)quic_stream_get_proto_data(pinfo, &request);
}

/*
 * The WebTransport application protocol of a session: the server's
 * WT-Protocol, or else the only protocol the client offered.
 */
static const char *
http3_wt_session_protocol(const http3_stream_info_t *session)
{
    if (session == NULL) {
        return NULL;
    }
    if (session->wt_protocol) {
        return session->wt_protocol;
    }
    return session->wt_offered_count == 1 ? session->wt_offered : NULL;
}

/* What the protocol of an extended CONNECT request needs to know about it. */
static void
http3_fill_capsule_info(http_capsule_info_t *info, http3_stream_info_t *request, bool from_server)
{
    *info = (http_capsule_info_t){
        .protocol = request->protocol,
        .path = request->pseudo_headers.path,
        .connect_udp_bind = request->connect_udp_bind,
        .request_state = &request->connect_state,
        .from_server = from_server,
    };
}

static void
http3_dissect_capsules(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                       quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    http_capsule_info_t info;
    const char *wt_protocol = http3_wt_session_protocol(http3_stream);

    http3_fill_capsule_info(&info, http3_stream, stream_info->from_server);
    /* A DATAGRAM capsule carries what an HTTP Datagram would (RFC 9297). */
    if (wt_protocol) {
        info.datagram_handle = dissector_get_string_handle(http3_wt_protocol_datagram_table,
                                                           wt_protocol);
    } else if (http3_stream->protocol) {
        info.datagram_handle = dissector_get_string_handle(http3_connect_datagram_table,
                                                           http3_stream->protocol);
        info.datagram_data = &info;
    }
    call_dissector_with_data(http3_capsule_handle, tvb, pinfo, tree, &info);
}

/*
 * Hand the application data of a WebTransport stream, from offset on, to the
 * session's application protocol. The subdissector sees stream offsets that
 * start at its own data, and keeps its stream state apart from HTTP/3's.
 */
static void
http3_dissect_wt_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
                      quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    http3_stream_info_t *session;
    const char          *protocol;
    proto_item          *ti;
    tvbuff_t            *next_tvb;
    quic_stream_info     wt_info;
    bool                 from_opener;

    session = http3_lookup_request_stream(pinfo, stream_info->quic_info, http3_stream->wt_session_id);
    protocol = http3_wt_session_protocol(session);
    if (protocol) {
        ti = proto_tree_add_string(tree, hf_http3_wt_protocol, tvb, offset, 0, protocol);
        proto_item_set_generated(ti);
    }
    if (tvb_reported_length_remaining(tvb, offset) == 0) {
        return;
    }

    next_tvb = tvb_new_subset_remaining(tvb, offset);
    from_opener = stream_info->from_server == http3_stream->wt_opener_is_server;
    wt_info = *stream_info;
    wt_info.offset = stream_info->offset + offset -
                     (uint32_t)(from_opener ? http3_stream->wt_data_start : 0);
    wt_info.subdissector_slots = http3_stream->wt_slots;

    if (protocol) {
        uint32_t saved_desegment_len = pinfo->desegment_len;
        uint16_t saved_can_desegment = pinfo->can_desegment;
        int      handled;

        /*
         * QUIC reassembles for HTTP/3, so let the application protocol ask
         * for more stream data as if QUIC had called it directly.
         */
        if (pinfo->can_desegment > 0) {
            pinfo->can_desegment = 2;
        }
        pinfo->desegment_len = 0;
        handled = dissector_try_string_with_data(http3_wt_protocol_table, protocol, next_tvb,
                                                 pinfo, proto_tree_get_root(tree), true, &wt_info);
        pinfo->can_desegment = saved_can_desegment;
        if (handled) {
            if (pinfo->desegment_len) {
                /* The subdissector's offsets are relative to its own data. */
                pinfo->desegment_offset += offset;
            } else {
                pinfo->desegment_len = saved_desegment_len;
            }
            return;
        }
        pinfo->desegment_len = saved_desegment_len;
    }
    proto_tree_add_item(tree, hf_http3_wt_data, next_tvb, 0, -1, ENC_NA);
}

/* Session ID, at the start of a WebTransport stream after its type or signal. */
static bool
http3_dissect_wt_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int *offset,
                        quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    uint64_t session_id;
    int      lenvar;

    if (!try_get_quic_varint(tvb, *offset, &session_id, &lenvar)) {
        if (pinfo->can_desegment && !stream_info->fin) {
            pinfo->desegment_offset = 0;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
        }
        return false;
    }
    proto_tree_add_uint64(tree, hf_http3_wt_session_id, tvb, *offset, lenvar, session_id);
    *offset += lenvar;
    if (!PINFO_FD_VISITED(pinfo)) {
        http3_stream->is_wt_stream = true;
        http3_stream->wt_session_id = session_id;
        http3_stream->wt_opener_is_server = stream_info->from_server;
        http3_stream->wt_data_start = stream_info->offset + (uint64_t)*offset;
    }
    col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "WebTransport (session %" PRIu64 ")",
                        session_id);
    return true;
}

static int
dissect_http3_frame(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    uint64_t    frame_type, frame_length;
    unsigned    type_length_size, lenvar, payload_length, total_length;
    proto_item  *ti_ft, *ti_ft_type;
    proto_tree  *ft_tree;
    const char *ft_display_name;
    bool        fin = false;

    ti_ft = proto_tree_add_item(tree, hf_http3_frame, tvb, offset, -1, ENC_NA);
    ft_tree = proto_item_add_subtree(ti_ft, ett_http3_frame);

    ti_ft_type = proto_tree_add_item_ret_varint(ft_tree, hf_http3_frame_type, tvb, offset, -1, ENC_VARINT_QUIC, &frame_type,
                                        &lenvar);
    offset += lenvar;
    type_length_size = lenvar;
    if (http3_is_reserved_code(frame_type)) {
        proto_item_set_text(ti_ft_type, "Type: Reserved (%#" PRIx64 ")", frame_type);
        ft_display_name = "Reserved (GREASE)";
    } else {
        ft_display_name = val64_to_str_wmem(pinfo->pool, frame_type, http3_frame_types, "Unknown (%#" PRIx64 ")");
        col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", ft_display_name);
    }
    proto_tree_add_item_ret_varint(ft_tree, hf_http3_frame_length, tvb, offset, -1, ENC_VARINT_QUIC, &frame_length,
                                   &lenvar);
    proto_item_set_text(ti_ft, "%s len=%" PRId64, ft_display_name, frame_length);
    offset += lenvar;
    type_length_size += lenvar;

    if (ckd_add(&total_length, type_length_size, frame_length)) {
        // There is no way for us to correctly handle these sizes. Most likely
        // it is garbage.
        return INT32_MAX;
    }

    proto_item_set_len(ti_ft, total_length);
    payload_length = (unsigned)frame_length;
    if (payload_length == 0) {
        return offset;
    }

    if (stream_info->fin && tvb_reported_length_remaining(tvb, offset) == frame_length) {
        // If the QUIC stream is at FIN, then finish reassembly iff this
        // is the last HTTP/3 frame within the QUIC STREAM frame.
        fin = true;
    }
    proto_tree_add_item(ft_tree, hf_http3_frame_payload, tvb, offset, payload_length, ENC_NA);

    switch (frame_type) {
    case HTTP3_DATA: { /* TODO: dissect Data Frame */
        tvbuff_t *next_tvb = tvb_new_subset_length(tvb, offset, payload_length);
        if (http3_stream->capsule_protocol && http3_capsule_handle) {
            http3_dissect_capsules(next_tvb, pinfo, ft_tree, stream_info, http3_stream);
        } else {
            dissect_http3_data(next_tvb, pinfo, ft_tree, 0, stream_info, http3_stream, fin);
        }
        fin = false;
    } break;
    case HTTP3_HEADERS: {
        tvbuff_t *next_tvb = tvb_new_subset_length(tvb, offset, payload_length);
        dissect_http3_headers(next_tvb, pinfo, ft_tree, 0, 0, stream_info, http3_stream);
    } break;
    case HTTP3_CANCEL_PUSH: {
        uint64_t push_id;
        proto_tree_add_item_ret_varint(ft_tree, hf_http3_push_id, tvb, offset, -1,
                                       ENC_VARINT_QUIC, &push_id, NULL);
        proto_item_append_text(ti_ft, " Push ID=%" PRIu64, push_id);
    } break;
    case HTTP3_SETTINGS: { /* Settings Frame */
        tvbuff_t *next_tvb = tvb_new_subset_length(tvb, offset, payload_length);
        dissect_http3_settings(next_tvb, pinfo, ft_tree, 0, http3_packet_get_direction(stream_info));
    } break;
    case HTTP3_PUSH_PROMISE: {
        uint64_t push_id;
        unsigned push_id_len;
        proto_tree_add_item_ret_varint(ft_tree, hf_http3_push_id, tvb, offset, -1,
                                       ENC_VARINT_QUIC, &push_id, &push_id_len);
        proto_item_append_text(ti_ft, " Push ID=%" PRIu64, push_id);
        if (payload_length > push_id_len) {
            tvbuff_t *next_tvb = tvb_new_subset_length(tvb, offset + push_id_len, payload_length - push_id_len);
            dissect_http3_headers(next_tvb, pinfo, ft_tree, 0, 0, stream_info, http3_stream);
        }
    } break;
    case HTTP3_GOAWAY: {
        uint64_t stream_id;
        proto_tree_add_item_ret_varint(ft_tree, hf_http3_stream_id, tvb, offset, -1,
                                       ENC_VARINT_QUIC, &stream_id, NULL);
        proto_item_append_text(ti_ft, " Stream ID=%" PRIu64, stream_id);
    } break;
    case HTTP3_MAX_PUSH_ID: {
        uint64_t push_id;
        proto_tree_add_item_ret_varint(ft_tree, hf_http3_push_id, tvb, offset, -1,
                                       ENC_VARINT_QUIC, &push_id, NULL);
        proto_item_append_text(ti_ft, " Push ID=%" PRIu64, push_id);
    } break;
    case HTTP3_PRIORITY_UPDATE_REQUEST_STREAM:
        /* FALLTHROUGH */
    case HTTP3_PRIORITY_UPDATE_PUSH_STREAM: { /* Priority_Update Frame */
        tvbuff_t *next_tvb = tvb_new_subset_length(tvb, offset, payload_length);
        dissect_http3_priority_update(next_tvb, pinfo, ft_tree, 0, http3_stream);
    } break;
    default: /* TODO: add expert advice (remember to treat GREASE differently) */
        break;
    }

#ifdef HAVE_NGHTTP3
    if (fin) {
        fragment_head *head = NULL;
        head = fragment_end_seq_next(&http3_body_reassembly_table, pinfo, 0, stream_info);

        if (head) {
            tvbuff_t *reassembled_data = process_reassembled_data(tvb, offset, pinfo, "Reassembled body",
                head, &http3_body_fragment_items, NULL, ft_tree);
            if (reassembled_data)
                dissect_http3_data_full_body(reassembled_data, pinfo, ft_tree, http3_stream);
        }
    }
#endif

    offset += payload_length;
    return offset;
}

static void
report_unknown_stream_type(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
                           quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    /*
     * https://www.rfc-editor.org/rfc/rfc9114.html#name-unidirectional-streams
     *
     * "If the stream header indicates a stream type which is not supported by
     * the recipient, the remainder of the stream cannot be consumed as the
     * semantics are unknown."
     */
    proto_tree_add_expert_format(tree, pinfo, &ei_http3_unknown_stream_type, tvb, offset, 0,
                                 "Unknown stream type %#" PRIx64 " on Stream ID %#" PRIx64,
                                 http3_stream->uni_stream_type, stream_info->stream_id);
}

/**
 * https://www.rfc-editor.org/rfc/rfc7541#section-5.1
 * via
 * https://www.rfc-editor.org/rfc/rfc9204.html#name-prefixed-integers
 *
 * Read a QPACK varint value, return number of consumed bytes, including the prefix byte.
 *
 * Optionally return the value of the one-bit flag that precedes the QPACK prefixed integer.
 *
 * Such flag is is interpreted differently, depending on the context:
 * - If the prefixed integer represents length of a string literal, the flag value
 *   indicates that the following string literal is encoded using Huffman code.
 *   See https://www.rfc-editor.org/rfc/rfc7541#section-5.2 for details.
 * - If the prefixed integer represents a name index, the flag value indicates
 *   that the following name index belongs to the static/dynamic table.
 *   See https://www.rfc-editor.org/rfc/rfc9204.html#name-insert-with-name-reference
 *   for details.
 */
#define HTTP3_QPACK_MAX_SHIFT 62
#define HTTP3_QPACK_MAX_INT ((1ull << HTTP3_QPACK_MAX_SHIFT) - 1)

static unsigned
read_qpack_prefixed_integer(tvbuff_t *tvb, unsigned offset, unsigned prefix,
                            uint64_t *out_result, bool *out_flag)
{
    /*
     * This can throw a ReportedBoundError; in fact, we count on that
     * currently in order to detect QPACK fields split across packets.
     */
    uint64_t    k     = (uint8_t)((1 << prefix) - 1);
    uint64_t    n;
    uint64_t    shift = 0;
    uint8_t     byte;
    unsigned    start_offset = offset;

    byte = tvb_get_uint8(tvb, offset++);

    if (out_flag) {
        *out_flag = byte & (1 << prefix);
    }

    if ((byte & k) != k) {
        *out_result = byte & k;
        return 1;
    }

    n = k;

    for (; tvb_captured_length_remaining(tvb, offset); ++offset, shift += 7) {
        uint64_t    add;

        byte = tvb_get_uint8(tvb, offset);
        add = byte & 0x7f;
        if (shift > HTTP3_QPACK_MAX_SHIFT) {
            return 0;
        }
        if ((HTTP3_QPACK_MAX_INT >> shift) < add) {
            return 0;
        }
        add <<= shift;
        if (HTTP3_QPACK_MAX_INT - add < n) {
            return 0;
        }

        n += add;

        if ((byte & (1 << 7)) == 0) {
            break;
        }
    }

    *out_result = n;

    /* Otherwise, consume extra byte and mark the fin output param */
    return offset - start_offset + 1;
}

static int
dissect_http3_qpack_encoder_stream(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree,
                                   int start_offset, http3_stream_info_t *http3_stream, int *picnt)
{
    unsigned            end_offset;     /* Sentinel offset past the buffer. */
    tvbuff_t            *decoded_tvb;   /* TVB with the result of decoding the Huffman-encoding strings */
    volatile bool       can_continue;   /* Flag to indicate that we can parse the next QPACK instruction */
    volatile int        icnt;           /* Number of dissected QPACK instructions */
    volatile unsigned   offset;         /* Current parsing offset, relative to the start of the tvb */

    can_continue    = true;
    icnt            = 0;
    offset          = start_offset;
    end_offset      = start_offset + tvb_captured_length_remaining(tvb, start_offset);
    wmem_strbuf_t  *follow_buf = wmem_strbuf_create(pinfo->pool);
    wmem_strbuf_t  *instr_buf;

    while (offset < end_offset && can_continue) {
        int         inst_offset;        /* Starting offset of the currently parsed instruction in the tvb */
        int         inst_len;           /* Total length of the instruction */
        unsigned    varint_len;

        proto_item  *opcode_ti = NULL, *huffman_ti;
        proto_tree  *opcode_tree;

        inst_offset     = offset;

        TRY {
            uint8_t opcode;             /* The instruction opcode */

            opcode  = tvb_get_uint8(tvb, inst_offset) & QPACK_OPCODE_MASK;

            ws_noisy("Decoding opcode=%" PRIu8 " decoded=%d start=%d current=%d end=%d",
                opcode, (offset - start_offset), start_offset, offset, end_offset);

            if (opcode & QPACK_OPCODE_INSERT_INDEXED) {
                unsigned        name_idx_len    = 0;
                uint64_t        name_idx        = 0;
                unsigned        val_offset      = 0;
                uint64_t        val_len         = 0;
                bool            val_huffman     = false;
                const uint8_t   *val_str        = NULL;

                /* https://datatracker.ietf.org/doc/html/rfc9204#name-insert-with-name-reference
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 1 | T |    Name Index (6+)    |
                 * +---+---+-----------------------+
                 * | H | Value Length (7+)         |
                 * +---+---------------------------+
                 * |  Value String (Length bytes)  |
                 * +-------------------------------+
                 */

                 /* Read the 6-encoded name index len */
                name_idx_len  = read_qpack_prefixed_integer(tvb, offset, 6, &name_idx, NULL);
                if (name_idx_len == 0) {
                    THROW(ScsiBoundsError);
                }
                offset       += name_idx_len;

                /* Read the 7-encoded value len and set the value offset for subsequent dissection */
                varint_len    = read_qpack_prefixed_integer(tvb, offset, 7, &val_len, &val_huffman);
                if (varint_len == 0) {
                    THROW(ScsiBoundsError);
                }
                /* XXX - If val_len > UINT32_MAX, fail with expert info? */
                offset       += varint_len;
                val_offset    = offset;
                offset       += (uint32_t)val_len;

                /* Update the instruction length */
                inst_len     = offset - inst_offset;

                /* Add the protocol tree items */
                opcode_ti = proto_tree_add_item(tree, hf_http3_qpack_encoder_opcode_insert_indexed,
                    tvb, inst_offset,inst_len, ENC_NA);
                opcode_tree = proto_item_add_subtree(opcode_ti, ett_http3_qpack_opcode);
                proto_tree_add_uint64(opcode_tree, hf_http3_qpack_encoder_opcode_insert_indexed_ref,
                    tvb, inst_offset, inst_len, name_idx);

                if (val_huffman) {
                    huffman_ti = proto_tree_add_item(opcode_tree, hf_http3_qpack_encoder_opcode_insert_indexed_hval,
                        tvb, val_offset, (uint32_t)val_len, ENC_NA);
                    decoded_tvb = tvb_child_uncompress_hpack_huff(tvb, val_offset, (unsigned)val_len);
                    if (decoded_tvb) {
                        add_new_data_source(pinfo, decoded_tvb, "Decoded QPACK Value");
                        proto_tree_add_item_ret_string(opcode_tree, hf_http3_qpack_encoder_opcode_insert_indexed_val,
                             decoded_tvb, 0, tvb_captured_length(decoded_tvb), ENC_NA, pinfo->pool, &val_str);
                    } else {
                        expert_add_info(pinfo, huffman_ti, &ei_http3_huffman_failed);
                        val_str = (const uint8_t*)"???";
                    }
                } else {
                    proto_tree_add_item_ret_string(opcode_tree, hf_http3_qpack_encoder_opcode_insert_indexed_val,
                        tvb, val_offset, (uint32_t)val_len, ENC_NA, pinfo->pool, &val_str);
                }
                instr_buf = wmem_strbuf_new(pinfo->pool, "INSERT_INDEXED");
                wmem_strbuf_append_printf(instr_buf, "[%" PRIu64 "=%s]", name_idx, val_str);
                proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
            } else if (opcode & QPACK_OPCODE_INSERT) {
                unsigned        name_offset     = 0;
                uint64_t        name_len        = 0;
                bool            name_huffman    = false;
                const uint8_t   *name_str       = NULL;
                bool            val_huffman     = false;
                unsigned        val_offset      = 0;
                uint64_t        val_len         = 0;
                const uint8_t   *val_str        = NULL;


                /* https://datatracker.ietf.org/doc/html/rfc9204#name-insert-with-literal-name
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 1 | H | Name Length (5+)  |
                 * +---+---+---+-------------------+
                 * |  Name String (Length bytes)   |
                 * +---+---------------------------+
                 * | H |     Value Length (7+)     |
                 * +---+---------------------------+
                 * |  Value String (Length bytes)  |
                 * +-------------------------------+
                 */

                /* Read the 5-encoded name length and set the name offset for subsequent dissection */
                varint_len   = read_qpack_prefixed_integer(tvb, offset, 5, &name_len, &name_huffman);
                if (varint_len == 0) {
                    THROW(ScsiBoundsError);
                }
                /* XXX - If name_len > UINT32_MAX, fail with expert info? */
                offset      += varint_len;
                name_offset  = offset;
                offset      += (uint32_t)name_len;

                /* Read the 7-encoded value length and set the value offset for subsequent dissection */
                varint_len   = read_qpack_prefixed_integer(tvb, offset, 7, &val_len, &val_huffman);
                if (varint_len == 0) {
                    THROW(ScsiBoundsError);
                }
                /* XXX - If val_len > UINT32_MAX, fail with expert info? */
                offset       += varint_len;
                val_offset   = offset;
                offset      += (uint32_t)val_len;

                /* Update the instruction length */
                inst_len     = offset - inst_offset;

                /* Add the protocol tree items */
                opcode_ti   = proto_tree_add_item(tree, hf_http3_qpack_encoder_opcode_insert,
                        tvb, inst_offset, inst_len, ENC_NA);
                opcode_tree = proto_item_add_subtree(opcode_ti, ett_http3_qpack_opcode);

                if (name_huffman) {
                    huffman_ti = proto_tree_add_item(opcode_tree, hf_http3_qpack_encoder_opcode_insert_hname,
                        tvb, name_offset, (uint32_t)name_len, ENC_NA);
                    decoded_tvb = tvb_child_uncompress_hpack_huff(tvb, name_offset, (unsigned)name_len);
                    if (decoded_tvb) {
                        add_new_data_source(pinfo, decoded_tvb, "Decoded QPACK Name");
                        proto_tree_add_item_ret_string(opcode_tree, hf_http3_qpack_encoder_opcode_insert_name,
                             decoded_tvb, 0, tvb_captured_length(decoded_tvb), ENC_NA, pinfo->pool, &name_str);
                    } else {
                        expert_add_info(pinfo, huffman_ti, &ei_http3_huffman_failed);
                        name_str = (const uint8_t*)"???";
                    }
                } else {
                    proto_tree_add_item_ret_string(opcode_tree, hf_http3_qpack_encoder_opcode_insert_name,
                        tvb, name_offset,(uint32_t)name_len, ENC_NA, pinfo->pool, &name_str);
                }

                if (val_huffman) {
                    huffman_ti = proto_tree_add_item(opcode_tree, hf_http3_qpack_encoder_opcode_insert_hval,
                        tvb, val_offset,(uint32_t)val_len, ENC_NA);
                    decoded_tvb = tvb_child_uncompress_hpack_huff(tvb, val_offset, (unsigned)val_len);
                    if (decoded_tvb) {
                        add_new_data_source(pinfo, decoded_tvb, "Decoded QPACK Value");
                        proto_tree_add_item_ret_string(opcode_tree, hf_http3_qpack_encoder_opcode_insert_val,
                             decoded_tvb, 0, tvb_captured_length(decoded_tvb), ENC_NA, pinfo->pool, &val_str);
                    } else {
                        expert_add_info(pinfo, huffman_ti, &ei_http3_huffman_failed);
                        val_str = (const uint8_t*)"???";
                    }
                } else {
                    proto_tree_add_item_ret_string(opcode_tree, hf_http3_qpack_encoder_opcode_insert_val,
                        tvb, val_offset,(uint32_t)val_len, ENC_NA, pinfo->pool, &val_str);
                }

                instr_buf = wmem_strbuf_new(pinfo->pool, "INSERT");
                wmem_strbuf_append_printf(instr_buf, "[%s=%s]", name_str, val_str);
                proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
            } else if (opcode & QPACK_OPCODE_SET_DTABLE_CAP) {
                uint64_t dynamic_capacity = 0;

                /* https://datatracker.ietf.org/doc/html/rfc9204#name-set-dynamic-table-capacity
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 1 |   Capacity (5+)   |
                 * +---+---+---+-------------------+
                 */

                /* Read the 5-encoded table capacity */
                varint_len = read_qpack_prefixed_integer(tvb, offset, 5, &dynamic_capacity, NULL);
                if (varint_len == 0) {
                    THROW(ScsiBoundsError);
                }
                offset       += varint_len;

                /* Update the instruction length */
                inst_len  = offset - inst_offset;

                /* Add the protocol tree items */
                opcode_ti = proto_tree_add_item(tree, hf_http3_qpack_encoder_opcode_dtable_cap,
                    tvb, inst_offset,inst_len, ENC_NA);
                opcode_tree = proto_item_add_subtree(opcode_ti, ett_http3_qpack_opcode);
                proto_tree_add_uint64(opcode_tree, hf_http3_qpack_encoder_opcode_dtable_cap_val,
                    tvb, inst_offset, inst_len,dynamic_capacity);

                instr_buf = wmem_strbuf_new(pinfo->pool, "DTABLE_CAP");
                wmem_strbuf_append_printf(instr_buf, "[%" PRIu64 "]", dynamic_capacity);
                proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
            } else if (opcode == QPACK_OPCODE_DUPLICATE) {
                uint64_t duplicate_of = 0;

                /* https://datatracker.ietf.org/doc/html/rfc9204#name-duplicate
                 *
                 *   0   1   2   3   4   5   6   7
                 * +---+---+---+---+---+---+---+---+
                 * | 0 | 0 | 0 |    Index (5+)     |
                 * +---+---+---+-------------------+
                 */

                /* Read the 5-encoded index of a duplicate instruction  */
                varint_len = read_qpack_prefixed_integer(tvb, offset, 5, &duplicate_of, NULL);
                if (varint_len == 0) {
                    THROW(ScsiBoundsError);
                }
                offset       += varint_len;

                /* Update the instruction length */
                inst_len  = offset - inst_offset;

                /* Add the protocol tree items */
                proto_tree_add_item(tree, hf_http3_qpack_encoder_opcode_duplicate,
                        tvb, inst_offset, inst_len, ENC_NA);

                instr_buf = wmem_strbuf_new(pinfo->pool, "DUPLICATE");
                wmem_strbuf_append_printf(instr_buf, "[%" PRIu64 "]", duplicate_of);
                proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
            } else {
                ws_debug("Opcode=%" PRIu8 ": UNKNOWN", opcode);
                can_continue = false;
            }
            /* Increment the instruction count */
            icnt ++;
        }
        CATCH(ScsiBoundsError) {
            /* This is obviously not SCSI, but we use a bounds type error
             * which the main API won't throw. This too large integer is
             * possibly a QUIC reassembly error or the payload not actually
             * being HTTP/3. */
            proto_tree_add_expert(tree, pinfo, &ei_http3_prefix_int_failed, tvb, offset, 1);
            /* Above won't throw an exception because we would have thrown
             * an error retrieving the first octet of the prefixed integer. */
            offset = end_offset;
            can_continue = false;
        }
        CATCH(ReportedBoundsError) {
            /* We could not parse the last instruction, hence update `decoded' accordingly. */
            ws_debug("%u: Could not parse last instruction, rolling back parsing offset from %d to %d",
                pinfo->num, offset, inst_offset);
            offset = inst_offset;
            can_continue = false;
        }
        ENDTRY;
    }

    if (icnt && have_tap_listener(http3_follow_tap)) {
        quic_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, quic_follow_tap_data_t);

        follow_data->tvb = tvb_new_child_real_data(tvb,
            (const uint8_t*)wmem_strbuf_get_str(follow_buf),
            (unsigned)wmem_strbuf_get_len(follow_buf),
            (unsigned)wmem_strbuf_get_len(follow_buf));
        follow_data->stream_id = http3_stream->id;
        follow_data->from_server = http3_stream->direction;

        tap_queue_packet(http3_follow_tap, pinfo, follow_data);
    }

    *picnt = icnt;
    return offset - start_offset;
}

static int
dissect_http3_qpack_enc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
                        quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    int remaining;
    int remaining_captured;
    int retval;

    remaining_captured  = tvb_captured_length_remaining(tvb, offset);
    remaining           = tvb_reported_length_remaining(tvb, offset);
    retval              = remaining;

    DISSECTOR_ASSERT(remaining_captured == remaining);

    if (remaining > 0) {
        http3_session_info_t    *http3_session;
        proto_item              *qpack_update;
        proto_tree              *qpack_update_tree;
        int                     decoded;
        int                     icnt;

        http3_session = http3_session_lookup_or_create(pinfo);
        DISSECTOR_ASSERT(http3_session);

        /*
        * Add a QPACK encoder tree item.
        */
        qpack_update        = proto_tree_add_item(tree, hf_http3_qpack_encoder, tvb, offset, remaining, ENC_NA);
        qpack_update_tree   = proto_item_add_subtree(qpack_update, ett_http3_qpack_update);
        decoded             = dissect_http3_qpack_encoder_stream(tvb, pinfo, qpack_update_tree, offset,
                                                            http3_stream, &icnt);

        if (!PINFO_FD_VISITED(pinfo)) {
            ws_debug("decode encoder stream: Wireshark decoded=%u of %u", decoded, remaining);
        }
        if (decoded < remaining) {
            pinfo->desegment_offset = offset + decoded;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
        }

        col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "QPACK ENC[%d]", icnt);

#ifdef HAVE_NGHTTP3
        http3_stream_dir      packet_direction = http3_packet_get_direction(stream_info);
        nghttp3_qpack_decoder *decoder         = http3_session->qpack_decoder[packet_direction];
        proto_item            *ti              = NULL;
        http3_qpack_encoder_state_t *encoder_state = http3_get_qpack_encoder_state(pinfo, tvb, offset);

        if (!PINFO_FD_VISITED(pinfo)) {
            /*
             * Since we are now defragmenting, pass only the number of bytes
             * decoded to the nghttp3_qpack_decoder. Otherwise, we'll end up
             * sending the same bytes to the decoder again when the packet
             * is defragmented.
             */
            uint8_t *qpack_buf      = (uint8_t *)tvb_memdup(pinfo->pool, tvb, offset, decoded);
            int     qpack_buf_len   = decoded;

            /*
             * Get the instr count prior to processing the data.
             */
            uint64_t icnt_before = nghttp3_qpack_decoder_get_icnt(decoder);

            encoder_state->nread = nghttp3_qpack_decoder_read_encoder(decoder, qpack_buf, qpack_buf_len);
            encoder_state->icnt = nghttp3_qpack_decoder_get_icnt(decoder);
            encoder_state->icnt_inc = (uint32_t)(encoder_state->icnt - icnt_before);

            ws_debug("decode encoder stream: decoder=%p nread=%td new insertions=%u total insertions=%" PRIu64,
                    decoder, encoder_state->nread, encoder_state->icnt_inc, encoder_state->icnt);
        }

        /* nghttp3_qpack_decoder_read_encoder() returns a nghttp3_ssize
         * (ptrdiff_t), negative in the case of errors, but nghttp3_strerror()
         * accepts int instead.
         */
        if (encoder_state->nread < 0) {
            quic_cid_t quic_cid          = {.len = 0};
            bool       initial_cid_found = quic_conn_data_get_conn_client_dcid_initial(pinfo, &quic_cid);
            proto_tree_add_expert_format(tree, pinfo, &ei_http3_qpack_failed, tvb, offset, 0,
                    "QPACK decoder %p DCID %s [found=%d] error %d (%s)",
                    decoder, cid_to_string(&quic_cid, pinfo->pool), initial_cid_found,
                    (int)encoder_state->nread, nghttp3_strerror((int)encoder_state->nread));
        }

        proto_item_set_text(qpack_update, "QPACK encoder stream; %d instructions (%" PRIu64 " total)",
                encoder_state->icnt_inc, encoder_state->icnt);
        ti = proto_tree_add_uint(qpack_update_tree, hf_http3_qpack_encoder_icnt_inc, tvb, offset, 0,
                encoder_state->icnt_inc);
        proto_item_set_generated(ti);
        ti = proto_tree_add_uint64(qpack_update_tree, hf_http3_qpack_encoder_icnt, tvb, offset, 0,
                encoder_state->icnt);
        proto_item_set_generated(ti);
#else
    (void)stream_info;
    (void)qpack_update;
    (void)decoded;
#endif /* HAVE_NGHTTP3 */
    }

    return retval;
}

static int
dissect_http3_qpack_decoder_stream(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree,
                                   int start_offset, http3_stream_info_t *http3_stream, int *picnt)
{
    unsigned            end_offset;     /* Sentinel offset past the buffer. */
    volatile bool       can_continue;   /* Flag to indicate that we can parse the next QPACK instruction */
    volatile int        icnt;           /* Number of dissected QPACK instructions */
    volatile unsigned   offset;         /* Current parsing offset, relative to the start of the tvb */

    can_continue    = true;
    icnt            = 0;
    offset          = start_offset;
    end_offset      = start_offset + tvb_captured_length_remaining(tvb, start_offset);

    wmem_strbuf_t  *follow_buf = wmem_strbuf_create(pinfo->pool);
    wmem_strbuf_t  *instr_buf;

    while (offset < end_offset && can_continue) {
        int         inst_offset;        /* Starting offset of the currently parsed instruction in the tvb */
        int         inst_len;           /* Total length of the instruction */
        proto_item  *opcode_ti;
        proto_tree  *opcode_tree;

        inst_offset     = offset;

        TRY {
            uint8_t opcode;             /* The instruction opcode */
            unsigned varint_len;
            bool bad_integer = false;

            opcode = tvb_get_uint8(tvb, inst_offset) & QPACK_OPCODE_MASK;

            ws_noisy("Decoding opcode=%" PRIu8 " decoded=%d start=%d current=%d end=%d",
                opcode, (offset - start_offset), start_offset, offset, end_offset);

            /* A break below must not leave the TRY block, or ENDTRY
             * would not pop the exception handler. */
            do {
                if (opcode & QPACK_OPCODE_SECTION_ACK) {
                    uint64_t stream_id = 0;

                    /* https://datatracker.ietf.org/doc/html/rfc9204#section-4.4.1
                     *
                     *   0   1   2   3   4   5   6   7
                     * +---+---+---+---+---+---+---+---+
                     * | 1 |  Stream ID (7+)           |
                     * +---+---------------------------+
                     */

                    /* Read the 7-encoded name stream ID */
                    varint_len = read_qpack_prefixed_integer(tvb, offset, 7, &stream_id, NULL);
                    if (varint_len == 0) {
                        offset = end_offset;
                        bad_integer = true;
                        break;
                    }
                    offset       += varint_len;

                    /* Update the instruction length */
                    inst_len    = offset - inst_offset;

                    /* Add the protocol tree items */
                    opcode_ti   = proto_tree_add_item(tree, hf_http3_qpack_decoder_opcode_section_ack,
                            tvb, inst_offset, inst_len, ENC_NA);
                    opcode_tree = proto_item_add_subtree(opcode_ti, ett_http3_qpack_opcode);
                    proto_tree_add_uint64(opcode_tree, hf_http3_qpack_decoder_opcode_section_ack_stream_id,
                            tvb, inst_offset, inst_len, stream_id);

                    instr_buf = wmem_strbuf_new(pinfo->pool, "SECTION_ACK");
                    wmem_strbuf_append_printf(instr_buf, "[id=%" PRIu64 "]", stream_id);
                    proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                    wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
                } else if (opcode & QPACK_OPCODE_STREAM_CANCEL) {
                    uint64_t stream_id      = 0;

                    /* https://datatracker.ietf.org/doc/html/rfc9204#section-4.4.2
                     *
                     *   0   1   2   3   4   5   6   7
                     * +---+---+---+---+---+---+---+---+
                     * | 0 | 1 | Stream ID (6+)        |
                     * +---+---+---+-------------------+
                     */

                    /* Read the 6-encoded name stream ID */
                    varint_len = read_qpack_prefixed_integer(tvb, offset, 6, &stream_id, NULL);
                    if (varint_len == 0) {
                        offset = end_offset;
                        bad_integer = true;
                        break;
                    }
                    offset       += varint_len;

                    /* Update the instruction length */
                    inst_len  = offset - inst_offset;

                    /* Add the protocol tree items */
                    opcode_ti = proto_tree_add_item(tree, hf_http3_qpack_decoder_opcode_cancel_stream,
                            tvb, inst_offset, inst_len, ENC_NA);
                    opcode_tree = proto_item_add_subtree(opcode_ti, ett_http3_qpack_opcode);
                    proto_tree_add_uint64(opcode_tree, hf_http3_qpack_decoder_opcode_cancel_stream_id,
                            tvb, inst_offset, inst_len,stream_id);

                    instr_buf = wmem_strbuf_new(pinfo->pool, "STREAM_CANCEL");
                    wmem_strbuf_append_printf(instr_buf, "[id=%" PRIu64 "]", stream_id);
                    proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                    wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
                } else if (opcode == QPACK_OPCODE_ICNT_INCREMENT) {
                    uint64_t icnt_inc      = 0;

                    /* https://datatracker.ietf.org/doc/html/rfc9204#section-4.4.3
                     *
                     *   0   1   2   3   4   5   6   7
                     * +---+---+---+---+---+---+---+---+
                     * | 0 | 0 |  Increment (6+)       |
                     * +---+---+-----------------------+
                     */

                    /* Read the 6-encoded instruction count increment */
                    varint_len = read_qpack_prefixed_integer(tvb, offset, 6, &icnt_inc, NULL);
                    if (varint_len == 0) {
                        offset = end_offset;
                        bad_integer = true;
                        break;
                    }
                    offset       += varint_len;

                    /* Update the instruction length */
                    inst_len   = offset - inst_offset;
                    /* Add the protocol tree items */

                    opcode_ti   = proto_tree_add_item(tree, hf_http3_qpack_decoder_opcode_icnt_increment,
                            tvb, inst_offset, inst_len, ENC_NA);
                    opcode_tree = proto_item_add_subtree(opcode_ti, ett_http3_qpack_opcode);
                    proto_tree_add_uint64(opcode_tree, hf_http3_qpack_decoder_opcode_icnt_increment_value,
                            tvb, inst_offset, inst_len,icnt_inc);

                    instr_buf = wmem_strbuf_new(pinfo->pool, "ICNT_INC");
                    wmem_strbuf_append_printf(instr_buf, "[%" PRIu64 "]", icnt_inc);
                    proto_item_set_text(opcode_ti, "%s", wmem_strbuf_get_str(instr_buf));
                    wmem_strbuf_append_printf(follow_buf, "%s\n", wmem_strbuf_finalize(instr_buf));
                } else {
                    ws_debug("Opcode=%" PRIu8 ": UNKNOWN", opcode);
                    can_continue = false;
                }
            } while (0);
            /* Increment the instruction count */
            if (!bad_integer) {
                icnt ++;
            }
        }
        CATCH(ReportedBoundsError) {
            /* We could not parse the last instruction, hence roll back `parsing_offset' . */
            ws_noisy("Could not parse last instruction, rolling back parsing offset from %d to %d",
                offset, inst_offset);
            offset = inst_offset;
            can_continue = false;
        }
        ENDTRY;
    }

    if (icnt && have_tap_listener(http3_follow_tap)) {
        quic_follow_tap_data_t *follow_data = wmem_new0(pinfo->pool, quic_follow_tap_data_t);

        follow_data->tvb = tvb_new_child_real_data(tvb,
            (const uint8_t*)wmem_strbuf_get_str(follow_buf),
            (unsigned)wmem_strbuf_get_len(follow_buf),
            (unsigned)wmem_strbuf_get_len(follow_buf));
        follow_data->stream_id = http3_stream->id;
        follow_data->from_server = http3_stream->direction;

        tap_queue_packet(http3_follow_tap, pinfo, follow_data);
    }

    *picnt = icnt;
    return offset - start_offset;
}

static int
dissect_http3_qpack_dec(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
                        quic_stream_info *stream_info _U_, http3_stream_info_t *http3_stream)
{
    int remaining;
    int remaining_captured;
    int retval;

    remaining_captured  = tvb_captured_length_remaining(tvb, offset);
    remaining           = tvb_reported_length_remaining(tvb, offset);
    retval              = remaining;

    DISSECTOR_ASSERT(remaining_captured == remaining);

    if (remaining > 0) {
        http3_session_info_t    *http3_session;
        proto_item              *qpack_update;
        proto_tree              *qpack_update_tree;
        int                     decoded;
        int                     icnt;

        http3_session = http3_session_lookup_or_create(pinfo);
        DISSECTOR_ASSERT(http3_session);

        /*
        * Add a QPACK encoder tree item.
        */
        qpack_update      = proto_tree_add_item(tree, hf_http3_qpack_decoder, tvb, offset, remaining, ENC_NA);
        qpack_update_tree = proto_item_add_subtree(qpack_update, ett_http3_qpack_update);
        decoded           = dissect_http3_qpack_decoder_stream(tvb, pinfo, qpack_update_tree, offset, http3_stream, &icnt);

        col_append_sep_fstr(pinfo->cinfo, COL_INFO, ", ", "QPACK DEC[%d]", icnt);

        if (!PINFO_FD_VISITED(pinfo)) {
            ws_debug("decode decoder stream: Wireshark decoded=%u of %u", decoded, remaining);
        }
        if (decoded < remaining) {
            pinfo->desegment_offset = offset + decoded;
            pinfo->desegment_len = DESEGMENT_ONE_MORE_SEGMENT;
        }
        retval = decoded;
    }

    return retval;
}

static int
dissect_http3_client_bidi_stream(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
                                 quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    proto_item *ti_stream, *ti_stream_id;
    proto_tree *stream_tree;

    ti_stream = proto_tree_add_item(tree, hf_http3_stream_bidi, tvb, offset, -1, ENC_NA);
    stream_tree = proto_item_add_subtree(ti_stream, ett_http3_stream_bidi);

    ti_stream_id = proto_tree_add_uint64(stream_tree, hf_http3_stream_id, tvb, offset, 0, http3_stream->id);
    proto_item_set_generated(ti_stream_id);

    while (tvb_reported_length_remaining(tvb, offset)) {
        if (!http3_check_frame_size(tvb, pinfo, offset)) {
            offset = tvb_captured_length(tvb);
            break;
        }
        offset = dissect_http3_frame(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
    }

    const char *uri = http3_get_request_full_uri(pinfo, http3_stream);
    if (uri) {
        proto_item *ti_url = proto_tree_add_string(stream_tree, hf_http3_header_request_full_uri, tvb, 0, 0, uri);
        proto_item_set_url(ti_url);
        proto_item_set_generated(ti_url);
    }

    if (http3_stream->direction == FROM_CLIENT_TO_SERVER) {
        if (http3_stream->response_frame_num != 0) {
            proto_item_set_generated(proto_tree_add_uint(stream_tree, hf_http3_response_in, tvb, 0, 0, http3_stream->response_frame_num));
        }
    } else {
        if (http3_stream->request_frame_num != 0) {
            if (!nstime_is_unset(&http3_stream->request_ts)) {
                nstime_t delta;

                nstime_delta(&delta, &pinfo->abs_ts, &http3_stream->request_ts);
                proto_item_set_generated(proto_tree_add_time(stream_tree, hf_http3_time, tvb, 0, 0, &delta));
            }
            proto_item_set_generated(proto_tree_add_uint(stream_tree, hf_http3_request_in, tvb, 0, 0, http3_stream->request_frame_num));
        }
    }

    return offset;
}

static int
dissect_http3_uni_stream(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, quic_stream_info *stream_info,
                         http3_stream_info_t *http3_stream)
{
    uint64_t    stream_type;
    unsigned    lenvar;
    proto_item *ti_stream, *ti_stream_id, *ti_stream_type;
    proto_tree *stream_tree;
    const char *stream_display_name;

    ti_stream = proto_tree_add_item(tree, hf_http3_stream_uni, tvb, offset, -1, ENC_NA);
    stream_tree = proto_item_add_subtree(ti_stream, ett_http3_stream_uni);

    ti_stream_id = proto_tree_add_uint64(stream_tree, hf_http3_stream_id, tvb, offset, 0, http3_stream->id);
    proto_item_set_generated(ti_stream_id);

    if (stream_info->offset == 0) {
        ti_stream_type = proto_tree_add_item_ret_varint(stream_tree, hf_http3_stream_uni_type, tvb, offset, -1, ENC_VARINT_QUIC, &stream_type,
                                            &lenvar);
        offset += lenvar;
        http3_stream->uni_stream_type = stream_type;
        if (http3_is_reserved_code(stream_type)) {
            // Reserved to exercise requirement that unknown types are ignored.
            proto_item_set_text(ti_stream_type, "Stream Type: Reserved (%#" PRIx64 ")", stream_type);
            stream_display_name = "Reserved (GREASE)";
        }
        else {
            stream_display_name = val64_to_str_wmem(pinfo->pool, stream_type, http3_stream_types, "Unknown (%#" PRIx64 ")");
        }
        proto_item_set_text(ti_stream, "UNI STREAM: %s off=%" PRIu64, stream_display_name, stream_info->stream_offset);
    } else {
        stream_type = http3_stream->uni_stream_type;
        /*ti_stream_type = proto_tree_add_item(stream_tree, hf_http3_stream_uni_type, tvb, offset, -1, ENC_BIG_ENDIAN);*/
    }

    switch (stream_type) {
    case HTTP3_STREAM_TYPE_CONTROL:
        while (tvb_reported_length_remaining(tvb, offset)) {
            if (!http3_check_frame_size(tvb, pinfo, offset)) {
                return tvb_captured_length(tvb);
            }
            offset = dissect_http3_frame(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
        }
        break;
    case HTTP3_STREAM_TYPE_PUSH:
        // The remaining data of this stream consists of HTTP/3 frames.
        if (stream_info->offset == 0) {
            proto_tree_add_item_ret_varint(stream_tree, hf_http3_push_id, tvb, offset, -1, ENC_VARINT_QUIC, NULL, &lenvar);
            offset += lenvar;
        }
        break;
    case HTTP3_STREAM_TYPE_QPACK_ENCODER:
        offset = dissect_http3_qpack_enc(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
        break;
    case HTTP3_STREAM_TYPE_QPACK_DECODER:
        offset = dissect_http3_qpack_dec(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
        break;
    case HTTP3_STREAM_TYPE_WEBTRANSPORT:
        /* draft-ietf-webtrans-http3, Section 4.2: Session ID, then data. */
        if (stream_info->offset == 0) {
            if (!http3_dissect_wt_header(tvb, pinfo, stream_tree, &offset, stream_info,
                                         http3_stream)) {
                return tvb_captured_length(tvb);
            }
        } else {
            proto_item_set_generated(proto_tree_add_uint64(stream_tree, hf_http3_wt_session_id,
                                                           tvb, 0, 0, http3_stream->wt_session_id));
        }
        http3_dissect_wt_data(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
        offset = tvb_captured_length(tvb);
        break;
    default:
        // Unknown or reserved stream type, consume everything.
        if (!http3_is_reserved_code(stream_type)) {
            if (!PINFO_FD_VISITED(pinfo)) {
                http3_stream->broken_from_offset = stream_info->offset + offset;
            }
            report_unknown_stream_type(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
        }
        offset = tvb_captured_length(tvb);
        break;
    }

    return offset;
}

/*
 * A bidirectional stream opened with the WEBTRANSPORT_STREAM signal (0x41)
 * and a Session ID (draft-ietf-webtrans-http3, Section 4.3). Only the opener
 * sends the signal; the peer's data on the stream starts at offset 0.
 */
static bool
http3_is_wt_bidi_stream(tvbuff_t *tvb, quic_stream_info *stream_info,
                        http3_stream_info_t *http3_stream)
{
    uint64_t signal;
    int      lenvar;
    bool     opener_is_server = (stream_info->stream_id & 1) != 0;

    if (http3_stream->is_wt_stream) {
        return true;
    }
    return stream_info->offset == 0 && stream_info->from_server == opener_is_server &&
           try_get_quic_varint(tvb, 0, &signal, &lenvar) &&
           signal == HTTP3_WEBTRANSPORT_BISTREAM;
}

static void
dissect_http3_wt_bidi_stream(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                             quic_stream_info *stream_info, http3_stream_info_t *http3_stream)
{
    proto_item *ti_stream;
    proto_tree *stream_tree;
    int         offset = 0;
    bool        from_opener = stream_info->from_server == ((stream_info->stream_id & 1) != 0);

    ti_stream = proto_tree_add_item(tree, hf_http3_stream_bidi, tvb, 0, -1, ENC_NA);
    stream_tree = proto_item_add_subtree(ti_stream, ett_http3_stream_bidi);
    proto_item_set_generated(proto_tree_add_uint64(stream_tree, hf_http3_stream_id, tvb, 0, 0,
                                                   http3_stream->id));
    proto_item_append_text(ti_stream, " (WebTransport)");

    if (stream_info->offset == 0 && from_opener) {
        unsigned lenvar;

        proto_tree_add_item_ret_varint(stream_tree, hf_http3_wt_signal, tvb, 0, -1,
                                       ENC_VARINT_QUIC, NULL, &lenvar);
        offset += lenvar;
        if (!http3_dissect_wt_header(tvb, pinfo, stream_tree, &offset, stream_info,
                                     http3_stream)) {
            return;
        }
    } else {
        proto_item_set_generated(proto_tree_add_uint64(stream_tree, hf_http3_wt_session_id, tvb,
                                                       0, 0, http3_stream->wt_session_id));
    }
    http3_dissect_wt_data(tvb, pinfo, stream_tree, offset, stream_info, http3_stream);
}

static proto_tree *
start_http3_tree(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree) {
    proto_item * ti;

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "HTTP3");
    // Only clear the columns if this is the first HTTP/3 STREAM in the packet.
    if (proto_get_layer_num(pinfo, proto_http3) == 1) {
        col_clear(pinfo->cinfo, COL_INFO);
    }

    ti = proto_tree_add_item(tree, proto_http3, tvb, 0, -1, ENC_NA);
    return proto_item_add_subtree(ti, ett_http3);
}

static int
dissect_http3(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    quic_stream_info *    stream_info = (quic_stream_info *)data;
    proto_tree *          http3_tree;
    int                   offset = 0;
    http3_stream_info_t  *http3_stream;
    http3_session_info_t *http3_session;
    bool                  from_server;

    if (!stream_info) {
        return 0;
    }

    /* XXX - Handle implementations where QUIC signals FIN in a QUIC frame that
     * has no HTTP/3 frames, and we don't get a Content-Length header either?
     * Unlike HTTP/1.1, there might be nothing for QUIC itself to reassemble,
     * since each HTTP/3 frame has a TPKT-like header with its own length.
     * So tvb might be length 0 here. We also might want to handle the case
     * where FIN is set but the length is too short for a frame. In that
     * case, it is more likely that more DATA will be forthcoming, or would
     * the QUIC stream just abruptly stop like a RESET_STREAM? For that matter,
     * should we try to reassemble any leftover data on a RESET_STREAM? */

    /*
     * We need a single HTTP/3 stream for both directions of a bidirectional
     * stream, kept with the direction of the endpoint that opened it.
     */
    bool is_bidi = QUIC_STREAM_TYPE(stream_info->stream_id) == QUIC_STREAM_CLIENT_BIDI ||
                   QUIC_STREAM_TYPE(stream_info->stream_id) == QUIC_STREAM_SERVER_BIDI;
    from_server = stream_info->from_server;
    if (is_bidi) {
        stream_info->from_server = (stream_info->stream_id & 1) != 0;
    }
    http3_stream = (http3_stream_info_t *)quic_stream_get_proto_data(pinfo, stream_info);
    if (!http3_stream) {
        http3_stream = wmem_new0(wmem_file_scope(), http3_stream_info_t);
        nstime_set_unset(&http3_stream->request_ts);
        quic_stream_add_proto_data(pinfo, stream_info, http3_stream);
        http3_stream->id               = stream_info->stream_id;
    }
    stream_info->from_server = from_server;

    bool is_wt_bidi = is_bidi && http3_is_wt_bidi_stream(tvb, stream_info, http3_stream);

    switch (QUIC_STREAM_TYPE(stream_info->stream_id)) {
    case QUIC_STREAM_CLIENT_BIDI:
        /* Used for HTTP requests and responses. */
        if (!is_wt_bidi && !http3_check_frame_size(tvb, pinfo, offset)) {
            return tvb_captured_length(tvb);
        }
        break;
    case QUIC_STREAM_SERVER_BIDI:
        /* "HTTP/3 does not use server-initiated bidirectional streams,
         * though an extension could define a use for these streams." */
        break;
    case QUIC_STREAM_CLIENT_UNI:
    case QUIC_STREAM_SERVER_UNI:
        break;
    }

    http3_tree = start_http3_tree(tvb, pinfo, tree);

    http3_session = http3_session_lookup_or_create(pinfo);
    http3_session->current_stream = http3_stream;
    http3_stream->direction = http3_packet_get_direction(stream_info);

    uint64_t *stream_id = wmem_new(pinfo->pool, uint64_t);
    *stream_id = http3_stream->id;
    p_add_proto_data(pinfo->pool, pinfo, hf_http3_stream_id, 0, stream_id);

    // If a STREAM has unknown data, everything afterwards cannot be dissected.
    if (http3_stream->broken_from_offset && http3_stream->broken_from_offset <= stream_info->offset + offset) {
        report_unknown_stream_type(tvb, pinfo, tree, offset, stream_info, http3_stream);
        return tvb_captured_length(tvb);
    }

    if (is_wt_bidi) {
        /* WebTransport, on a client or server initiated stream. */
        dissect_http3_wt_bidi_stream(tvb, pinfo, http3_tree, stream_info, http3_stream);
        return tvb_captured_length(tvb);
    }

    switch (QUIC_STREAM_TYPE(stream_info->stream_id)) {
    case QUIC_STREAM_CLIENT_BIDI:
        /* Used for HTTP requests and responses. */
        dissect_http3_client_bidi_stream(tvb, pinfo, http3_tree, offset, stream_info, http3_stream);
        break;

    case QUIC_STREAM_SERVER_BIDI:
        /* "HTTP/3 does not use server-initiated bidirectional streams,
         * though an extension could define a use for these streams." */
        // XXX expert info?
        return tvb_captured_length(tvb);

    case QUIC_STREAM_CLIENT_UNI:
    case QUIC_STREAM_SERVER_UNI:
        dissect_http3_uni_stream(tvb, pinfo, http3_tree, offset, stream_info, http3_stream);
        break;
    }

    return tvb_captured_length(tvb);
}

static int
dissect_http3_datagram(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data) {
    quic_datagram_info * datagram_info = (quic_datagram_info *)data;
    uint64_t             request_stream_id;
    proto_item         * ti;
    proto_tree         * http3_tree, * datragram_tree, * stream_id_tree;
    uint32_t             lenvar;
    int                  offset = 0;

    if (!datagram_info) {
        return 0;
    }

    http3_tree = start_http3_tree(tvb, pinfo, tree);
    col_append_sep_str(pinfo->cinfo, COL_INFO, ", ", "DATAGRAM");

    ti = proto_tree_add_item(http3_tree, hf_http3_datagram, tvb, offset, -1, ENC_NA);
    datragram_tree = proto_item_add_subtree(ti, ett_http3_datagram);

    ti = proto_tree_add_item_ret_varint(datragram_tree, hf_http3_datagram_quarter_stream_id, tvb, offset, -1, ENC_VARINT_QUIC, &request_stream_id, &lenvar);
    stream_id_tree = proto_item_add_subtree(ti, ett_http3_datagram_stream_id);

    if (request_stream_id > ((1ULL << 60) - 1)) {
        proto_tree_add_expert_format(stream_id_tree, pinfo, &ei_http3_datagram_invalid_stream_id, tvb, offset, lenvar,
                                             "Quarter Stream ID is too big");
        return tvb_captured_length(tvb);
    }

    request_stream_id = request_stream_id * 4;
    ti = proto_tree_add_uint64(stream_id_tree, hf_http3_datagram_request_stream_id, tvb, offset, lenvar, request_stream_id);
    proto_item_set_generated(ti);
    offset += lenvar;

    http3_stream_info_t *request = http3_lookup_request_stream(pinfo, datagram_info->quic_info,
                                                               request_stream_id);
    const char          *wt_protocol = http3_wt_session_protocol(request);
    tvbuff_t            *payload_tvb = tvb_new_subset_remaining(tvb, offset);

    if (wt_protocol) {
        ti = proto_tree_add_string(datragram_tree, hf_http3_wt_protocol, tvb, offset, 0, wt_protocol);
        proto_item_set_generated(ti);
        if (dissector_try_string_with_data(http3_wt_protocol_datagram_table, wt_protocol,
                                           payload_tvb, pinfo, tree, true, datagram_info)) {
            return tvb_captured_length(tvb);
        }
    } else if (request && request->protocol) {
        /* An extended CONNECT protocol such as connect-udp (RFC 9298). */
        http_capsule_info_t info;

        http3_fill_capsule_info(&info, request, datagram_info->from_server);
        if (dissector_try_string_with_data(http3_connect_datagram_table, request->protocol,
                                           payload_tvb, pinfo, tree, true, &info)) {
            return tvb_captured_length(tvb);
        }
    }
    proto_tree_add_item(datragram_tree, hf_http3_datagram_payload, tvb, offset, -1, ENC_NA);

    return tvb_captured_length(tvb);
}

#ifdef HAVE_NGHTTP3
static void
register_static_headers(void)
{
    header_fields_hash = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);

    /*
     * Here hf[x].hfinfo.name is a header method which is used as key
     * for matching ids while processing http3 packets.
     */
    static hf_register_info hf[] = {
        { &hf_http3_headers_authority,
          { ":authority", "http3.headers.authority",
             FT_STRING, BASE_NONE, NULL, 0x0,
            "Authority portion of the target URI", HFILL }
        },
        { &hf_http3_headers_status,
          { ":status", "http3.headers.status",
            FT_UINT16, BASE_DEC, VALS(vals_http_status_code), 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_path,
          { ":path", "http3.headers.path",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_protocol,
          { ":protocol", "http3.headers.protocol",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_method,
          { ":method", "http3.headers.method",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_scheme,
          { ":scheme", "http3.headers.scheme",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_accept,
          { "accept", "http3.headers.accept",
             FT_STRING, BASE_NONE, NULL, 0x0,
            "Media types that are acceptable to the user agent", HFILL }
        },
        { &hf_http3_headers_accept_charset,
          { "accept-charset", "http3.headers.accept_charset",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Acceptable charsets in textual responses for the user agent", HFILL }
        },
        { &hf_http3_headers_accept_encoding,
          { "accept-encoding", "http3.headers.accept_encoding",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Acceptable content codings (like compression) in responses for the user agent", HFILL }
        },
        { &hf_http3_headers_accept_language,
          { "accept-language", "http3.headers.accept_language",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Preferred natural languages for the user agent", HFILL }
        },
        { &hf_http3_headers_accept_ranges,
          { "accept-ranges", "http3.headers.accept_ranges",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Bytes range which server may use for partial data transfer", HFILL }
        },
        { &hf_http3_headers_access_control_allow_origin,
          { "access-control-allow-origin", "http3.headers.access_control_allow_origin",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Origin control for cross-origin resource sharing", HFILL }
        },
        { &hf_http3_headers_age,
          { "age", "http3.headers.age",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Time in seconds which was spent for transferring data through proxy", HFILL }
        },
        { &hf_http3_headers_allow,
          { "allow", "http3.headers.allow",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "List of allowed methods for request", HFILL }
        },
        { &hf_http3_headers_authorization,
          { "authorization", "http3.headers.authorization",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Credentials for a server-side authorization", HFILL }
        },
        { &hf_http3_headers_cache_control,
          { "cache-control", "http3.headers.cache_control",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Request or response directives for a cache control", HFILL }
        },
        { &hf_http3_headers_content_disposition,
          { "content-disposition", "http3.headers.content_disposition",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Indicates that response will be displayed as page or downloaded with dialog box", HFILL }
        },
        { &hf_http3_headers_content_encoding,
          { "content-encoding", "http3.headers.content_encoding",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_content_language,
          { "content-language", "http3.headers.content_language",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_headers_content_length,
          { "content-length", "http3.headers.content_length",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Size of body in bytes", HFILL }
        },
        { &hf_http3_headers_content_location,
          { "content-location", "http3.headers.content_location",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Alternative URL for a response data", HFILL }
        },
        { &hf_http3_headers_content_range,
          { "content-range", "http3.headers.content_range",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Range of bytes which was sent by server for partial data transfer", HFILL }
        },
        { &hf_http3_headers_content_type,
          { "content-type", "http3.headers.content_type",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "MIME type of response", HFILL }
        },
        { &hf_http3_headers_cookie,
          { "cookie", "http3.headers.cookie",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Stored cookies", HFILL }
        },
        { &hf_http3_headers_date,
          { "date", "http3.headers.date",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Date and time at which the data was originated", HFILL }
        },
        { &hf_http3_headers_etag,
          { "etag", "http3.headers.etag",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Directive for version indication of resource", HFILL }
        },
        { &hf_http3_headers_expect,
          { "expect", "http3.headers.expect",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Expectations that need to be fulfilled for correct request", HFILL }
        },
        { &hf_http3_headers_expires,
          { "expires", "http3.headers.expires",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Data after which resource will be stale", HFILL }
        },
        { &hf_http3_headers_from,
          { "from", "http3.headers.from",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Email of a person who responsible for a requesting data", HFILL }
        },
        { &hf_http3_headers_if_match,
          { "if-match", "http3.headers.if_match",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism for requesting data matched by a list of ETags", HFILL }
        },
        { &hf_http3_headers_if_modified_since,
          { "if-modified-since", "http3.headers.if_modified_since",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Resource will be sent with status code 200 if it was modified otherwise with status code 304", HFILL }
        },
        { &hf_http3_headers_if_none_match,
          { "if-none-match", "http3.headers.if_none_match",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism for requesting data not matched by a list of ETags", HFILL }
        },
        { &hf_http3_headers_if_range,
          { "if-range", "http3.headers.if_range",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism for a range request which is used to check if a resource was modified", HFILL }
        },
        { &hf_http3_headers_if_unmodified_since,
          { "if-unmodified-since", "http3.headers.if_unmodified_since",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Resource will be processed if it was not modified otherwise 412 error will be returned", HFILL }
        },
        { &hf_http3_headers_last_modified,
          { "last-modified", "http3.headers.last_modified",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Date and time at which the origin server believes the resource was last modified", HFILL }
        },
        { &hf_http3_headers_link,
          { "link", "http3.headers.link",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism for indicating that resource will be preloaded", HFILL }
        },
        { &hf_http3_headers_location,
          { "location", "http3.headers.location",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism for indicating that client will be redirected", HFILL }
        },
        { &hf_http3_headers_max_forwards,
          { "max-forwards", "http3.headers.max_forwards",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Mechanism for limiting the number of proxies", HFILL }
        },
        { &hf_http3_headers_proxy_authenticate,
          { "proxy-authenticate", "http3.headers.proxy_authenticate",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Authentication method that should be used to gain access to a resource behind a proxy server", HFILL }
        },
        { &hf_http3_headers_proxy_authorization,
          { "proxy-authorization", "http3.headers.proxy_authorization",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Credentials for a proxy-side authorization", HFILL }
        },
        { &hf_http3_headers_range,
          { "range", "http3.headers.range",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Range of resource bytes that server should return", HFILL }
        },
        { &hf_http3_headers_referer,
          { "referer", "http3.headers.referer",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Address of the previous web page", HFILL }
        },
        { &hf_http3_headers_refresh,
          { "refresh", "http3.headers.refresh",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Time in seconds after which client will be redirected by given url", HFILL }
        },
        { &hf_http3_headers_retry_after,
          { "retry-after", "http3.headers.retry_after",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism to indicate when resource expected to be available", HFILL }
        },
        { &hf_http3_headers_server,
          { "server", "http3.headers.server",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Information about server software", HFILL }
        },
        { &hf_http3_headers_set_cookie,
          { "set-cookie", "http3.headers.set_cookie",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Send a cookie to the client", HFILL }
        },
        { &hf_http3_headers_strict_transport_security,
          { "strict-transport-security", "http3.headers.strict_transport_security",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "HSTS indicates that resource should be accessed only using HTTPS", HFILL }
        },
        { &hf_http3_headers_user_agent,
          { "user-agent", "http3.headers.user_agent",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Information about client software", HFILL }
        },
        { &hf_http3_headers_vary,
          { "vary", "http3.headers.vary",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Mechanism for selecting which header will be used for content negotiation algorithm", HFILL }
        },
        { &hf_http3_headers_via,
          { "via", "http3.headers.via",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Additional information for loop detection and protocol capabilities in proxy requests", HFILL }
        },
        { &hf_http3_headers_www_authenticate,
          { "www-authenticate", "http3.headers.www_authenticate",
            FT_STRING, BASE_NONE, NULL, 0x0,
            "Authentication method that should be used to gain access to a resource", HFILL }
        }
    };

    char *header_name;
    for (unsigned i = 0; i < G_N_ELEMENTS(hf); ++i) {
        header_name = g_strdup(hf[i].hfinfo.name);

        g_hash_table_insert(header_fields_hash, header_name, &hf[i].hfinfo.id);
    }
    proto_register_field_array(proto_http3, hf, G_N_ELEMENTS(hf));
}
#endif /* HAVE_NGHTTP3 */

void
proto_register_http3(void)
{
    expert_module_t *expert_http3;
    module_t        *module_http3 _U_;

    static hf_register_info hf[] = {
        { &hf_http3_stream_uni,
          { "Uni Stream", "http3.stream.uni",
             FT_NONE, BASE_NONE, NULL, 0x0,
             NULL, HFILL }
        },
        { &hf_http3_stream_uni_type,
          { "Uni Stream Type", "http3.stream_uni_type",
            FT_UINT64, BASE_HEX|BASE_VAL64_STRING, VALS64(http3_stream_types), 0x0,
            NULL, HFILL }
        },
        { &hf_http3_stream_bidi,
          { "Request Stream", "http3.stream",
             FT_NONE, BASE_NONE, NULL, 0x0,
             NULL, HFILL }
        },
        { &hf_http3_stream_id,
          { "Stream ID", "http3.stream.id",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "62-bit value identical to the QUIC Stream ID", HFILL }
        },
        { &hf_http3_push_id,
          { "Push ID", "http3.push_id",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_frame,
          { "Frame", "http3.frame",
            FT_NONE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_frame_type,
          { "Type", "http3.frame_type",
            FT_UINT64, BASE_HEX|BASE_VAL64_STRING, VALS64(http3_frame_types), 0x0,
            "Frame Type", HFILL }
        },
        { &hf_http3_frame_length,
          { "Length", "http3.frame_length",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            "Length of the Frame Payload", HFILL }
        },
        { &hf_http3_frame_payload,
          { "Frame Payload", "http3.frame_payload",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },

        /* Generated Fields */
        { &hf_http3_time,
          { "Time since request", "http3.time",
            FT_RELATIVE_TIME, BASE_NONE, NULL, 0,
            "Time since the request was sent", HFILL }
        },
        { &hf_http3_request_in,
            { "Request in frame", "http3.request_in",
              FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_REQUEST), 0x0,
              "This frame is part of a response to a HTTP/3 request that began in this frame", HFILL }
        },
        { &hf_http3_response_in,
            { "Response in frame", "http3.response_in",
              FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_RESPONSE), 0x0,
              "This frame is part of a request responded in the frame with this number", HFILL }
        },

        /* Data */
        { &hf_http3_data,
          { "Data", "http3.data",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        { &hf_http3_encoded_entity,
          { "Content-encoded entity body", "http3.body.content_encoded",
            FT_NONE, BASE_NONE, NULL, 0x0,
            NULL, HFILL }
        },
        /* Body fragments */
        { &hf_http3_body_fragments,
            { "Body fragments", "http3.body.fragments",
              FT_NONE, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment,
            { "Body fragment", "http3.body.fragment",
              FT_FRAMENUM, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment_overlap,
            { "Body fragment overlap", "http3.body.fragment.overlap",
              FT_BOOLEAN, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment_overlap_conflicts,
            { "Body fragment overlapping with conflicting data", "http3.body.fragment.overlap.conflicts",
              FT_BOOLEAN, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment_multiple_tails,
            { "Body has multiple tail fragments", "http3.body.fragment.multiple_tails",
              FT_BOOLEAN, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment_too_long_fragment,
            { "Body fragment too long", "http3.body.fragment.too_long_fragment",
              FT_BOOLEAN, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment_error,
            { "Body defragment error", "http3.body.fragment.error",
              FT_FRAMENUM, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_fragment_count,
            { "Body fragment count", "http3.body.fragment.count",
              FT_UINT32, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_body_reassembled_in,
            { "Reassembled body in frame", "http3.body.reassembled.in",
              FT_FRAMENUM, BASE_NONE, NULL, 0x0,
              "Reassembled body in frame number", HFILL }
        },
        { &hf_http3_body_reassembled_length,
            { "Reassembled body length", "http3.body.reassembled.length",
               FT_UINT32, BASE_DEC, NULL, 0x0,
              "Reassembled body in frame number", HFILL }
        },
        { &hf_http3_body_reassembled_data,
            { "Reassembled body data", "http3.body.reassembled.data",
               FT_BYTES, BASE_NONE, NULL, 0x0,
              "Reassembled body data for multisegment PDU spanning across DATAs", HFILL }
        },

        /* Headers */
        { &hf_http3_headers_count,
             { "Headers Count", "http3.headers.count",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_header,
             { "Header", "http3.headers.header",
                FT_NONE, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_headers_decoded_length,
             { "Decoded Headers Length", "http3.headers.decoded_length",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_header_name_length,
             { "Name Length", "http3.headers.header.name.length",
               FT_UINT32, BASE_DEC, NULL, 0x0,
               NULL, HFILL }
        },
        { &hf_http3_header_name,
             { "Name", "http3.header.header.name",
               FT_STRING, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_header_value_length,
            { "Value Length", "http3.headers.header.value.length",
              FT_UINT32, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_header_value,
            { "Value", "http3.headers.header.value",
                FT_STRING, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_header_request_full_uri,
            { "Full request URI", "http3.request.full_uri",
              FT_STRING, BASE_NONE, NULL, 0x0,
              "The full requested URI (including host name)", HFILL }
        },

        /* QPACK */
        { &hf_http3_header_qpack_blocked,
            { "HEADERS head-of-line-blocked on QPACK encoder stream", "http3.header.qpack.blocked",
                FT_BOOLEAN, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_header_qpack_blocked_stream_rcint,
            { "Required instruction count", "http3.header.qpack.blocked.rcint",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
       { &hf_http3_header_qpack_blocked_decoder_wicnt,
            { "Available instruction count", "http3.header.qpack.blocked.wcint",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_qpack_encoder,
            { "QPACK encoder", "http3.qpack.encoder",
                FT_BYTES, BASE_NONE, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_icnt,
            { "QPACK encoder instruction count", "http3.qpack.encoder.icnt",
                FT_UINT64, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_icnt_inc,
            { "QPACK encoder instruction count increment", "http3.qpack.encoder.icnt.inc",
                FT_UINT32, BASE_DEC, NULL, 0x0,
                NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_indexed,
            { "Insert with Name Reference", "http3.qpack.encoder.opcode.insert_indexed",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_indexed_ref,
            { "Name Reference", "http3.qpack.encoder.opcode.insert_indexed.ref",
              FT_UINT64, BASE_HEX, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_indexed_val,
            { "Value", "http3.qpack.encoder.opcode.insert_indexed.val",
              FT_STRING, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_indexed_hval,
            { "Value (Huffman)", "http3.qpack.encoder.opcode.insert_indexed.hval",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert,
            { "Insert with Literal Name", "http3.qpack.encoder.opcode.insert",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_name,
            { "Literal Name", "http3.qpack.encoder.opcode.insert.name",
                FT_STRING, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_hname,
            { "Literal Name (Huffman)", "http3.qpack.encoder.opcode.insert.hname",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_val,
            { "Value", "http3.qpack.encoder.opcode.insert.val",
                FT_STRING, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_insert_hval,
            { "Value (Huffman)", "http3.qpack.encoder.opcode.insert.hval",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_duplicate,
            { "Duplicate", "http3.qpack.encoder.opcode.duplicate",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_dtable_cap,
            { "Set Dynamic Table Capacity", "http3.qpack.encoder.opcode.dtable_cap",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_encoder_opcode_dtable_cap_val,
            { "Capacity", "http3.qpack.encoder.opcode.dtable_cap.val",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder,
            { "QPACK decoder", "http3.qpack.decoder",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder_opcode_section_ack,
            { "Section ACK", "http3.qpack.decoder.opcode.section_ack",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder_opcode_section_ack_stream_id,
            { "Section ACK stream ID", "http3.qpack.decoder.opcode.section_ack.stream_id",
              FT_UINT64, BASE_HEX, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder_opcode_cancel_stream,
            { "Cancel stream", "http3.qpack.decoder.opcode.cancel_stream",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder_opcode_cancel_stream_id,
            { "Cancel stream stream ID", "http3.qpack.decoder.opcode.cancel_stream.id",
              FT_UINT64, BASE_HEX, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder_opcode_icnt_increment,
            { "Instruction count increment", "http3.qpack.decoder.opcode.icnt_inc",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_qpack_decoder_opcode_icnt_increment_value,
            { "Instruction count increment value", "http3.qpack.decoder.opcode.icnt_inc.val",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },

        /* Settings */
        { &hf_http3_settings,
            { "Settings", "http3.settings",
               FT_NONE, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_identifier,
            { "Settings Identifier", "http3.settings.id",
               FT_UINT64, BASE_HEX|BASE_VAL64_STRING, VALS64(http3_settings_vals), 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_value,
            { "Settings Value", "http3.settings.value",
               FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_qpack_max_table_capacity,
            { "Max Table Capacity", "http3.settings.qpack.max_table_capacity",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_max_field_section_size,
            { "Max header list size", "http3.settings.max_field_section_size",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              "The default value is unlimited.", HFILL }
        },
        { &hf_http3_settings_qpack_blocked_streams,
            { "Blocked Streams", "http3.settings.qpack.blocked_streams",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_extended_connect,
            { "Extended CONNECT", "http3.settings.extended_connect",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_webtransport,
            { "WebTransport", "http3.settings.webtransport",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_h3_datagram,
            { "H3 DATAGRAM", "http3.settings.h3_datagram",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_settings_h3_datagram_draft04,
            { "H3 DATAGRAM Draft04", "http3.settings.h3_datagram_draft04",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },

        /* Priority Update */
        { &hf_http3_priority_update_element_id,
            { "Priority Update Element ID", "http3.priority_update_element_id",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_priority_update_field_value,
            { "Priority Update Field Value", "http3.priority_update_field_value",
              FT_STRING, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },

        /* Datagram */
        { &hf_http3_datagram,
            { "Datagram", "http3.datagram",
              FT_NONE, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_datagram_quarter_stream_id,
            { "Quarter Stream ID", "http3.datagram.quarter_stream_id",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              "Request stream id divided by 4", HFILL }
        },
        { &hf_http3_datagram_request_stream_id,
            { "Associated Request Stream ID", "http3.datagram.request_stream_id",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_datagram_payload,
            { "Datagram Payload", "http3.datagram.payload",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              NULL, HFILL }
        },
        { &hf_http3_wt_signal,
            { "Signal Value", "http3.webtransport.signal",
              FT_UINT64, BASE_HEX | BASE_VAL64_STRING, VALS64(http3_frame_types), 0x0,
              "WEBTRANSPORT_STREAM, which opens a bidirectional WebTransport stream", HFILL }
        },
        { &hf_http3_wt_session_id,
            { "Session ID", "http3.webtransport.session_id",
              FT_UINT64, BASE_DEC, NULL, 0x0,
              "Stream ID of the extended CONNECT request that established the session", HFILL }
        },
        { &hf_http3_wt_protocol,
            { "Application Protocol", "http3.webtransport.protocol",
              FT_STRING, BASE_NONE, NULL, 0x0,
              "WebTransport application protocol, from WT-Protocol", HFILL }
        },
        { &hf_http3_wt_data,
            { "Stream Data", "http3.webtransport.data",
              FT_BYTES, BASE_NONE, NULL, 0x0,
              "WebTransport application data", HFILL }
        },
    };

    static int *ett[] = {&ett_http3,
                          &ett_http3_stream_uni,
                          &ett_http3_stream_bidi,
                          &ett_http3_frame,
                          &ett_http3_body_fragment,
                          &ett_http3_body_fragments,
                          &ett_http3_encoded_entity,
                          &ett_http3_settings,
                          &ett_http3_headers,
                          &ett_http3_headers_qpack_blocked,
                          &ett_http3_qpack_update,
                          &ett_http3_qpack_opcode,
                          &ett_http3_datagram,
                          &ett_http3_datagram_stream_id};

    static ei_register_info ei[] = {
        { &ei_http3_unknown_stream_type,
          { "http3.unknown_stream_type", PI_UNDECODED, PI_WARN,
            "An unknown stream type was encountered", EXPFILL }
        },
        { &ei_http3_qpack_capacity_clamped,
          { "http3.qpack_capacity_clamped", PI_UNDECODED, PI_NOTE,
            "QPACK table capacity above the supported maximum", EXPFILL }
        },
        { &ei_http3_qpack_failed,
          { "http3.qpack_enc_failed", PI_UNDECODED, PI_NOTE,
            "Error decoding QPACK buffer", EXPFILL }
        },
        { &ei_http3_prefix_int_failed,
          { "http3.prefix_int.failed", PI_UNDECODED, PI_WARN,
            "Error decoding prefixed integer (too big)", EXPFILL }
        },
        { &ei_http3_huffman_failed,
          { "http3.huffman.failed", PI_UNDECODED, PI_WARN,
            "Error in Huffman decoding", EXPFILL }
        },
        { &ei_http3_header_encoded_state ,
          { "http3.expert.header.encoded_state", PI_DEBUG, PI_NOTE,
            "HTTP3 header encoded block", EXPFILL }
        },
        { &ei_http3_header_decoding_failed ,
          { "http3.expert.header_decoding.failed", PI_UNDECODED, PI_NOTE,
            "Failed to decode HTTP3 header name/value", EXPFILL }
        },
        { &ei_http3_header_decoding_blocked,
          { "http3.expert.header_decoding.blocked", PI_UNDECODED, PI_NOTE,
            "Failed to decode HTTP3 header name/value (blocked on QPACK)", EXPFILL}
        },
        { &ei_http3_header_decoding_no_output,
          { "http3.expert.header_decoding.no_output", PI_UNDECODED, PI_NOTE,
            "Failed to decode HTTP3 header name/value (QPACK decoder no emission)", EXPFILL}
        },
        /* Stopping due to excessive headers is possibly PI_SECURITY
         * (decompression bomb or other dangerous implementation). */
        { &ei_http3_header_size,
          { "http3.expert.header_decoding.header_size_exceeded", PI_UNDECODED, PI_WARN,
            "QPACK decompression stopped after " G_STRINGIFY(QPACK_MAX_HEADER_SIZE) " bytes", EXPFILL}
        },
        { &ei_http3_header_transfer_encoding,
          { "http3.header.transfer_encoding", PI_PROTOCOL, PI_WARN,
            "The Transfer-Encoding header field MUST NOT be used in HTTP/3", EXPFILL}
        },
        { &ei_http3_body_decompression_failed,
          { "http3.body.content_encoded.failed", PI_UNDECODED, PI_WARN,
            "Unable to decompress content-encoded entity", EXPFILL}
        },
        { &ei_http3_datagram_invalid_stream_id,
          { "http3.expert.datagram.invalid_stream_id", PI_UNDECODED, PI_WARN,
            "Failed to decode HTTP3 datagram stream id", EXPFILL}
        },
    };

    proto_http3 = proto_register_protocol("Hypertext Transfer Protocol Version 3", "HTTP3", "http3");

    proto_register_field_array(proto_http3, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    module_http3 = prefs_register_protocol(proto_http3, NULL);

    expert_http3 = expert_register_protocol(proto_http3);
    expert_register_field_array(expert_http3, ei, array_length(ei));

    http3_handle = register_dissector("http3", dissect_http3, proto_http3);
    http3_datagram_handle = register_dissector("http3.datagram", dissect_http3_datagram, proto_http3);
    http3_wt_protocol_table = register_dissector_table(
        "http3.wt.protocol", "WebTransport application protocol (WT-Protocol)",
        proto_http3, FT_STRING, STRING_CASE_SENSITIVE);
    http3_wt_protocol_datagram_table = register_dissector_table(
        "http3.wt.protocol.datagram", "WebTransport application protocol datagrams",
        proto_http3, FT_STRING, STRING_CASE_SENSITIVE);
#ifdef HAVE_NGHTTP3
    /* Fill hash table with static headers */
    register_static_headers();

#if defined(HAVE_ZLIB) || defined(HAVE_ZLIBNG) || defined(HAVE_BROTLI) || defined(HAVE_ZSTD)
    prefs_register_bool_preference(module_http3, "decompress_body",
        "Decompress entity bodies",
        "Whether to decompress entity bodies that are compressed "
        "using \"Content-Encoding: \"",
        &http3_decompress_body);
#else
    prefs_register_obsolete_preference(module_http3, "decompress_body");
#endif

    reassembly_table_register(&http3_body_reassembly_table,
        &quic_reassembly_table_functions);
#endif

    http3_follow_tap = register_tap("http3_follow");

    /* Just use the QUIC functions for now, since the IDs are the same.
     * This may change once QUIC multipath is supported. */
    register_follow_stream(proto_http3, "http3_follow", quic_follow_conv_filter, quic_follow_index_filter, udp_follow_address_filter, udp_port_to_display, follow_quic_tap_listener, get_quic_connections_count, quic_get_sub_stream_id);
}

void
proto_reg_handoff_http3(void)
{
#ifdef HAVE_NGHTTP3
    media_type_dissector_table = find_dissector_table("media_type");
    media_handle = find_dissector_add_dependency("media", proto_http3);

    register_eo_t *http_eo = get_eo_by_name("http");
    if (http_eo) {
        http_eo_tap = find_tap_id(get_eo_tap_listener_name(http_eo));
    }
#endif

    http3_capsule_handle = find_dissector_add_dependency("capsule", proto_http3);
    http3_connect_datagram_table = find_dissector_table("http.connect.datagram");

    dissector_add_string("quic.proto", "h3", http3_handle);
    dissector_add_string("quic.proto.datagram", "h3", http3_datagram_handle);
}

/**
 * Implementation of helper functions.
 */
static http3_file_local_ctx *g_http3_file_local_ctx;

static unsigned
http3_conn_info_hash(const void *key)
{
    uint8_t bkey[QUIC_MAX_CID_LENGTH];
    const quic_cid_t *v;
    unsigned h = 0;

    if (key) {
        v = (const quic_cid_t *)key;
        memset(&bkey[0], 0, QUIC_MAX_CID_LENGTH);
        memcpy(&bkey[0], &v->cid[0], MIN(v->len, QUIC_MAX_CID_LENGTH));
        h = wmem_strong_hash(&bkey[0], QUIC_MAX_CID_LENGTH);
    }
    return h;
}

static gboolean
http3_conn_info_equal(const void *lhs, const void *rhs)
{
    const quic_cid_t *a    = (const quic_cid_t *)lhs;
    const quic_cid_t *b    = (const quic_cid_t *)rhs;
    size_t            alen = a->len;
    size_t            blen = b->len;

    return alen == blen && memcmp(&a->cid[0], &b->cid[0], alen) == 0;
}

#ifdef HAVE_NGHTTP3
/* Due to QPACK compression, we may get lots of relatively large
   header decoded_header_fields (e.g., 4KiB).  Allocating each of them requires lots
   of memory.  The maximum compression is achieved in QPACK by
   referencing header field stored in dynamic table by one or two
   bytes.  We reduce memory usage by caching header field in this
   wmem_map_t to reuse its memory region when we see the same header
   field next time. */

static size_t
http3_hdrcache_length(const void *vv)
{
    const uint8_t *v = (const uint8_t *)vv;
    uint32_t      namelen, valuelen;

    namelen  = pntohu32(v);
    valuelen = pntohu32(v + sizeof(namelen) + namelen);

    return namelen + sizeof(namelen) + valuelen + sizeof(valuelen);
}

static unsigned
http3_hdrcache_hash(const void *key)
{
    return wmem_strong_hash((const uint8_t *)key, http3_hdrcache_length(key));
}

static gboolean
http3_hdrcache_equal(const void *lhs, const void *rhs)
{
    const uint8_t *a    = (const uint8_t *)lhs;
    const uint8_t *b    = (const uint8_t *)rhs;
    size_t        alen = http3_hdrcache_length(a);
    size_t        blen = http3_hdrcache_length(b);

    return alen == blen && memcmp(a, b, alen) == 0;
}
#endif

/* Deallocation callback */
static bool
http3_file_local_ctx_del_cb(wmem_allocator_t *allocator _U_, wmem_cb_event_t event _U_, void *user_data _U_)
{
    g_http3_file_local_ctx = NULL;
    return false;
}

static http3_file_local_ctx *
http3_get_file_local_ctx(void)
{
    if (g_http3_file_local_ctx == NULL) {
        /*
         * The file-local context hasn't been initialized yet
         * for the current file.
         */
        g_http3_file_local_ctx = wmem_new(wmem_file_scope(), http3_file_local_ctx);
        g_http3_file_local_ctx->conn_info_map =
            wmem_map_new(wmem_file_scope(), http3_conn_info_hash, http3_conn_info_equal);
#ifdef HAVE_NGHTTP3
        g_http3_file_local_ctx->hdr_cache_map =
            wmem_map_new(wmem_file_scope(), http3_hdrcache_hash, http3_hdrcache_equal);
#endif
        wmem_register_callback(wmem_file_scope(), http3_file_local_ctx_del_cb, NULL);
    }

    return g_http3_file_local_ctx;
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
