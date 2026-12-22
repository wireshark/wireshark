/* packet-tns.c
 * Routines for Oracle TNS packet dissection
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * Copied from packet-tftp.c
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include "packet-tcp.h"

#include <epan/prefs.h>
#include <epan/expert.h>
#include <epan/conversation.h>
#include <epan/proto_data.h>
#include <epan/unit_strings.h>
#include <epan/charsets.h>

#include <wsutil/array.h>
#include <wsutil/pint.h>
#include <wsutil/strtoi.h>

void proto_register_tns(void);

#define TNS_HDR_LEN 8

/* Packet Types */
#define TNS_TYPE_CONNECT        1
#define TNS_TYPE_ACCEPT         2
#define TNS_TYPE_ACK            3
#define TNS_TYPE_REFUSE         4
#define TNS_TYPE_REDIRECT       5
#define TNS_TYPE_DATA           6
#define TNS_TYPE_NULL           7
#define TNS_TYPE_ABORT          9
#define TNS_TYPE_RESEND         11
#define TNS_TYPE_MARKER         12
#define TNS_TYPE_ATTENTION      13
#define TNS_TYPE_CONTROL        14
#define TNS_TYPE_DD             15
#define TNS_TYPE_MAX            19

/* the flags byte of the packet header */
#define TNS_PACKET_FLAG_TLS_RENEG 0x08

/*
 * Oracle datatype codes as they appear on the wire and in tns_data_types[].
 * python-oracledb lists most of these as its ORA_TYPE_NUM_* constants.
 */
#define TNS_DATATYPE_VARCHAR        1
#define TNS_DATATYPE_NUMBER         2
#define TNS_DATATYPE_INTEGER        3    /* BINARY_INTEGER */
#define TNS_DATATYPE_FLOAT          4
#define TNS_DATATYPE_STRING         5
#define TNS_DATATYPE_VARNUM         6
#define TNS_DATATYPE_DECIMAL        7
#define TNS_DATATYPE_LONG           8
#define TNS_DATATYPE_VCS            9
#define TNS_DATATYPE_ROWID          11   /* RID */
#define TNS_DATATYPE_DATE           12
#define TNS_DATATYPE_VBI            15
#define TNS_DATATYPE_RAW            23
#define TNS_DATATYPE_LONG_RAW       24
#define TNS_DATATYPE_CHAR           96
#define TNS_DATATYPE_BINARY_FLOAT   100
#define TNS_DATATYPE_BINARY_DOUBLE  101
#define TNS_DATATYPE_REFCURSOR      102
#define TNS_DATATYPE_ROWID_EXT      104  /* ROWID */
#define TNS_DATATYPE_ADT            109  /* object */
#define TNS_DATATYPE_REF            111
#define TNS_DATATYPE_CLOB           112
#define TNS_DATATYPE_BLOB           113
#define TNS_DATATYPE_BFILE          114
#define TNS_DATATYPE_RSET           116
#define TNS_DATATYPE_JSON           119  /* OSON */
#define TNS_DATATYPE_VECTOR         127
#define TNS_DATATYPE_TIMESTAMP      180
#define TNS_DATATYPE_TIMESTAMP_TZ   181
#define TNS_DATATYPE_INTERVAL_YM    182
#define TNS_DATATYPE_INTERVAL_DS    183
#define TNS_DATATYPE_UROWID         208
#define TNS_DATATYPE_TIMESTAMP_LTZ  231
#define TNS_DATATYPE_BOOLEAN        252

/* DALC length byte marking a slot with no value (see get_dalc_custom). */
#define TNS_DALC_ABSENT             0xFD

/* TTC field versions (compile capability 7), as python-oracledb's
 * TNS_CCAP_FIELD_VERSION_* name them. The wire shape of several messages
 * depends on the one a connection negotiates. */
#define TNS_CCAP_FIELD_VERSION  7
/* Compile capability 27 asks for the server's type table in 16-bit
 * entries, which from 12.1 it gets regardless. */
#define TNS_CCAP_UB2_DTY        27
/* Runtime capability 1 says the client sends the session's time zone
 * block in its TTI_DTY, and from 7 runtime capabilities a timezone file
 * version after it; the server answers with its own. */
#define TNS_RCAP_TZ             1
#define TNS_RCAP_LEN_TZ_FILE    7
#define TNS_FV_10_2             4   /* older than any python-oracledb names */
#define TNS_FV_11_1             5
#define TNS_FV_11_2             6
#define TNS_FV_12_1             7
#define TNS_FV_12_2             8
#define TNS_FV_12_2_EXT1        9
#define TNS_FV_18_1             10
#define TNS_FV_18_1_EXT_1       11
#define TNS_FV_19_1             12
#define TNS_FV_19_1_EXT_1       13
#define TNS_FV_20_1             14
#define TNS_FV_20_1_EXT_1       15
#define TNS_FV_21_1             16
#define TNS_FV_23_1             17
#define TNS_FV_23_1_EXT_1       18
#define TNS_FV_23_1_EXT_2       19
#define TNS_FV_23_1_EXT_3       20
#define TNS_FV_23_1_EXT_4       21
#define TNS_FV_23_1_EXT_5       22
#define TNS_FV_23_3_EXT_6       23
#define TNS_FV_23_4             24

/* Data Packet Functions */
#define SQLNET_SET_PROTOCOL     1
#define SQLNET_SET_DATATYPES    2
#define SQLNET_USER_OCI_FUNC    3
#define SQLNET_RETURN_STATUS    4
#define SQLNET_ACCESS_USR_ADDR  5
#define SQLNET_ROW_TRANSF_HDR   6
#define SQLNET_ROW_TRANSF_DATA  7
#define SQLNET_RETURN_OPI_PARAM 8
#define SQLNET_FUNCCOMPLETE     9
#define SQLNET_NERROR_RET_DEF   10
#define SQLNET_IOVEC_4FAST_UPI  11
#define SQLNET_LONG_4FAST_UPI   12
#define SQLNET_INVOKE_USER_CB   13
#define SQLNET_LOB_FILE_DF      14
#define SQLNET_WARNING          15
#define SQLNET_DESCRIBE_INFO    16
#define SQLNET_PIGGYBACK_FUNC   17
#define SQLNET_SIG_4UCS         18
#define SQLNET_FLUSH_BIND_DATA  19
#define SQLNET_BIT_VECTOR       21
#define SQLNET_SERVER_PIGGYBACK 23
#define SQLNET_IMPLICIT_RESULTS 27
#define SQLNET_END_OF_RESPONSE  29
#define SQLNET_TOKEN            33
#define SQLNET_FAST_AUTH        34
#define SQLNET_SNS              0xdeadbeef
#define SQLNET_XTRN_PROCSERV_R1 32
#define SQLNET_XTRN_PROCSERV_R2 68

/* Return OPI Parameter's Type */
#define OPI_VERSION2            1
#define OPI_OSESSKEY            2
#define OPI_OAUTH               3

/* An OCI client's execute preamble: offsets from the TTI_FUN byte, and
 * the 8-byte pointer indicator its fixed slots sit between. */
#define TNS_OCI_INDICATOR        UINT64_C(0xfeffffffffffffff)
#define TNS_OCI_ALL8_OPTIONS     3
#define TNS_OCI_ALL8_CURSOR      7
#define TNS_OCI_ALL8_IND         11
#define TNS_OCI_ALL8_SQLLEN3     19
#define TNS_OCI_ALL8_IND2_NARROW 23
#define TNS_OCI_ALL8_IND2_WIDE   27
/* the al8i4 array's length, after the second indicator */
#define TNS_OCI_ALL8_AL8I4_NARROW 31
#define TNS_OCI_ALL8_AL8I4_WIDE   35

/* The encoding flag of an OCI client's TTI_DTY, which sends no type
 * table. */
#define TNS_DTY_ENCODING_OCI     2

/* An OCI client's object-type describe (TTI_KOD): the opcodes of its
 * request, where the request's name or REF sits from the TTI_FUN byte,
 * the kinds of message in its reply, and the last byte of SYS.KOTTD's
 * id, the type a type descriptor is an instance of. */
#define TNS_KOD_BY_NAME          3
#define TNS_KOD_BY_REF           4
#define TNS_KOD_FRAME            99
#define TNS_KOD_RECORD           1
#define TNS_KOD_HEADER           2
#define TNS_KOD_KOTTD            1

/* OCI function ids (TTI_FUN sub-functions). */
#define TTI_REEXECUTE           4
#define TTI_FETCH               5
#define TTI_REEXECUTE_AND_FETCH 78
#define TTI_KOD                 92
#define TTI_ALL8                94
#define TTI_LOBOPS              96
#define TTI_AQ_ENQUEUE          121
#define TTI_AQ_DEQUEUE          122
#define TTI_AQ_ARRAY            145
#define TTI_TPC_TXN_SWITCH      103
#define TTI_TPC_TXN_CHANGE_STATE 104
#define TTI_CLOSE_CURSORS       105
#define TTI_SET_END_TO_END_ATTR 135
#define TTI_SET_SCHEMA          152
#define TTI_APP_CONTEXT         154
#define TTI_SESSION_RELEASE     163
#define TTI_SESSION_STATE       176
#define TTI_PIPELINE_BEGIN      199
#define TTI_ALTER_SESSION       204
#define TTI_PIPELINE_END        200
#define TTI_END_USER_SEC_CTX    205

/* desegmentation of TNS over TCP */
static bool tns_desegment = true;

static dissector_handle_t tns_handle;

static int proto_tns;
static int hf_tns_request;
static int hf_tns_response;
static int hf_tns_length;
static int hf_tns_packet_checksum;
static int hf_tns_header_checksum;
static int hf_tns_packet_type;
static int hf_tns_packet_flags;
static int hf_tns_packet_flags_tls_reneg;
static int hf_tns_version;
static int hf_tns_compat_version;

static int hf_tns_service_options;
static int hf_tns_sopt_flag_bconn;
static int hf_tns_sopt_flag_pc;
static int hf_tns_sopt_flag_hc;
static int hf_tns_sopt_flag_fd;
static int hf_tns_sopt_flag_hd;
static int hf_tns_sopt_flag_dc1;
static int hf_tns_sopt_flag_dc2;
static int hf_tns_sopt_flag_dio;
static int hf_tns_sopt_flag_ap;
static int hf_tns_sopt_flag_ra;
static int hf_tns_sopt_flag_sa;

static int hf_tns_sdu_size;
static int hf_tns_max_tdu_size;

static int hf_tns_nt_proto_characteristics;
static int hf_tns_ntp_flag_hangon;
static int hf_tns_ntp_flag_crel;
static int hf_tns_ntp_flag_tduio;
static int hf_tns_ntp_flag_srun;
static int hf_tns_ntp_flag_dtest;
static int hf_tns_ntp_flag_cbio;
static int hf_tns_ntp_flag_asio;
static int hf_tns_ntp_flag_pio;
static int hf_tns_ntp_flag_grant;
static int hf_tns_ntp_flag_handoff;
static int hf_tns_ntp_flag_sigio;
static int hf_tns_ntp_flag_sigpipe;
static int hf_tns_ntp_flag_sigurg;
static int hf_tns_ntp_flag_urgentio;
static int hf_tns_ntp_flag_fdio;
static int hf_tns_ntp_flag_testop;

static int hf_tns_line_turnaround;
static int hf_tns_value_of_one;
static int hf_tns_connect_data_length;
static int hf_tns_connect_data_offset;
static int hf_tns_connect_data_max;

static int hf_tns_connect_flags0;
static int hf_tns_connect_flags1;
static int hf_tns_conn_flag_security_reneg;
static int hf_tns_conn_flag_nareq;
static int hf_tns_conn_flag_no_na_services;
static int hf_tns_conn_flag_na_disabled;
static int hf_tns_conn_flag_ichg;
static int hf_tns_conn_flag_wantna;

static int hf_tns_connect_data;
static int hf_tns_trace_cf1;
static int hf_tns_trace_cf2;
static int hf_tns_trace_cid;

static int hf_tns_accept_data_length;
static int hf_tns_accept_data_offset;
static int hf_tns_accept_sdu;
static int hf_tns_accept_flags2;
static int hf_tns_accept_flags2_check_oob;
static int hf_tns_accept_flags2_end_of_response;
static int hf_tns_accept_flags2_fast_auth;
static int hf_tns_accept_data;

static int hf_tns_refuse_reason_user;
static int hf_tns_refuse_reason_system;
static int hf_tns_refuse_data_length;
static int hf_tns_refuse_data;

static int hf_tns_abort_reason_user;
static int hf_tns_abort_reason_system;
static int hf_tns_abort_data;

static int hf_tns_marker_type;
static int hf_tns_marker_data_byte;
static int hf_tns_marker_function;
/* static int hf_tns_marker_data; */

static int hf_tns_redirect_data_length;
static int hf_tns_redirect_data;

static int hf_tns_control_cmd;
static int hf_tns_control_data;

static int hf_tns_data_flag;
static int hf_tns_data_flag_send;
static int hf_tns_data_flag_rc;
static int hf_tns_data_flag_c;
static int hf_tns_data_flag_reserved;
static int hf_tns_data_flag_more;
static int hf_tns_data_flag_eof;
static int hf_tns_data_flag_dic;
static int hf_tns_data_flag_rts;
static int hf_tns_data_flag_sntt;
static int hf_tns_data_flag_end_of_request;
static int hf_tns_data_flag_begin_pipeline;
static int hf_tns_data_flag_end_of_response;

static int hf_tns_data_id;
static int hf_tns_data_length;
static int hf_tns_data_oci_id;
static int hf_tns_data_tseq;
static int hf_tns_data_token;
static int hf_tns_data_piggyback_id;
static int hf_tns_data_unused;

static int hf_tns_cursor;

static int hf_tns_data_opi_version2_banner_len;
static int hf_tns_data_opi_version2_banner;
static int hf_tns_data_opi_version2_vsnum;

static int hf_tns_data_opi_num_of_params;
static int hf_tns_data_opi_param_length;
static int hf_tns_data_opi_param_name;
static int hf_tns_data_opi_param_value;
static int hf_tns_data_auth_version_no;
static int hf_tns_data_auth_mode;
static int hf_tns_data_auth_mode_logon;
static int hf_tns_data_auth_mode_change_password;
static int hf_tns_data_auth_mode_sysdba;
static int hf_tns_data_auth_mode_sysoper;
static int hf_tns_data_auth_mode_with_password;
static int hf_tns_data_auth_user;

static int hf_tns_data_setp_acc_version;
static int hf_tns_data_setp_cli_plat;
static int hf_tns_data_fastauth_version;
static int hf_tns_data_setp_version;
static int hf_tns_data_setp_banner;
static int hf_tns_data_setp_charset;
static int hf_tns_data_setp_flags;
static int hf_tns_data_setp_ncharset;
static int hf_tns_data_setp_compile_caps;
static int hf_tns_data_setp_runtime_caps;
static int hf_tns_data_setp_field_version;

static int hf_tns_data_sns_cli_vers;
static int hf_tns_data_sns_srv_vers;
static int hf_tns_data_sns_srvcnt;
static int hf_tns_data_sns_error;
static int hf_tns_data_sns_service;
static int hf_tns_data_sns_subpackets;
static int hf_tns_data_sns_svc_error;
static int hf_tns_data_sns_sub_type;
static int hf_tns_data_sns_sub_data;
static int hf_tns_data_sns_version;
static int hf_tns_data_sns_encryption;
static int hf_tns_data_sns_integrity;

static int hf_tns_data_setdt_charset_in;
static int hf_tns_data_setdt_charset_out;
static int hf_tns_data_setdt_flag;
static int hf_tns_data_setdt_tz;
static int hf_tns_data_setdt_tz_offset;
static int hf_tns_data_setdt_tzfile;
static int hf_tns_data_setdt_ncharset;
static int hf_tns_data_setdt_caphdr;
static int hf_tns_data_setdt_caphdr_version;
static int hf_tns_data_setdt_caphdr_flags;
static int hf_tns_data_setdt_field_version;
static int hf_tns_data_setdt_type;
static int hf_tns_data_setdt_conv_type;
static int hf_tns_data_setdt_rep;
static int hf_tns_data_setdt_conv_source;
static int hf_tns_data_field_version;
static int hf_tns_data_setdt_tblhdr;
static int hf_tns_data_setdt_idmap;
static int hf_tns_data_setdt_overrides;
static int hf_tns_data_setdt_override_client;
static int hf_tns_data_setdt_override_repr;
static int hf_tns_data_setdt_override_format;

static int hf_tns_data_oer_call_status;
static int hf_tns_data_oer_rowcount;
static int hf_tns_data_oer_err_code;
static int hf_tns_data_oer_cursor_id;
static int hf_tns_data_oer_rowid;
static int hf_tns_data_oer_n_batch_errcodes;
static int hf_tns_data_oer_n_batch_offsets;
static int hf_tns_data_oer_n_batch_messages;
static int hf_tns_data_oer_message;
static int hf_tns_data_oer_warn_flags;
static int hf_tns_data_oer_warn_compile;
static int hf_tns_data_oer_err_num_ext;
static int hf_tns_data_oer_rowcount_ext;
static int hf_tns_data_oer_sql_type;
static int hf_tns_data_oer_checksum;

static int hf_tns_data_rpa_num_al8o4;
static int hf_tns_data_rpa_al8o4;
static int hf_tns_data_rpa_al8txl;
static int hf_tns_data_rpa_num_kv;
static int hf_tns_data_rpa_registration;
static int hf_tns_data_rpa_num_rowcounts;
static int hf_tns_data_rpa_dml_rowcount;
static int hf_tns_data_spb_opcode;
static int hf_tns_data_spb_ltxid;
static int hf_tns_data_spb_os_pid;
static int hf_tns_data_spb_num_kv;
static int hf_tns_data_spb_flags;
static int hf_tns_data_spb_session_id;
static int hf_tns_data_spb_serial_num;
static int hf_tns_data_kv_text;
static int hf_tns_data_kv_binary;
static int hf_tns_data_kv_keyword;

static int hf_tns_data_wrn_code;
static int hf_tns_data_wrn_length;
static int hf_tns_data_wrn_flags;
static int hf_tns_data_wrn_message;

static int hf_tns_data_oci_oer_status;
static int hf_tns_data_oci_oer_seq;
static int hf_tns_data_oci_oer_error_pos;
static int hf_tns_data_oci_oer_command;
static int hf_tns_data_oci_oer_call_seq;

static int hf_tns_data_sta_call_status;
static int hf_tns_data_sta_seq;
static int hf_tns_data_call_status_txn;
static int hf_tns_data_call_status_sess_release;

static int hf_tns_data_iov_num_binds;
static int hf_tns_data_iov_bind_dir;
static int hf_tns_data_bind_actual_len;

static int hf_tns_data_dcb_num_columns;
static int hf_tns_data_col_type;
static int hf_tns_data_col_precision;
static int hf_tns_data_col_scale;
static int hf_tns_data_col_max_length;
static int hf_tns_data_col_charset;
static int hf_tns_data_col_csform;
static int hf_tns_data_col_max_size;
static int hf_tns_data_col_max_elements;
static int hf_tns_data_bind_num_elements;
static int hf_tns_data_bind_cursor_count;
static int hf_tns_data_bind_oci_flags;
static int hf_tns_data_bind_oci_repeat;
static int hf_tns_data_bind_oci_return_code;
static int hf_tns_data_col_nulls_ok;
static int hf_tns_data_col_name;
static int hf_tns_data_col_uds_flags;
static int hf_tns_data_col_domain_schema;
static int hf_tns_data_col_domain_name;
static int hf_tns_data_col_annotation;
static int hf_tns_data_col_vector_dims;
static int hf_tns_data_col_vector_format;

static int hf_tns_data_rxh_num_requests;
static int hf_tns_data_rxh_iter_num;
static int hf_tns_data_rxh_num_iters;
static int hf_tns_data_bit_vector;
static int hf_tns_data_bvc_num_cols_sent;
static int hf_tns_data_irs_num_results;

static int hf_tns_data_all8_options;
static int hf_tns_data_all8_opt_parse;
static int hf_tns_data_all8_opt_bind;
static int hf_tns_data_all8_opt_define;
static int hf_tns_data_all8_opt_execute;
static int hf_tns_data_all8_opt_commit;
static int hf_tns_data_all8_opt_plsql;
static int hf_tns_data_all8_opt_fetch;
static int hf_tns_data_all8_opt_not_plsql;
static int hf_tns_data_all8_parse_only;
static int hf_tns_data_all8_opt_describe;
static int hf_tns_data_all8_opt_batch_errors;
static int hf_tns_data_all8_iterations;
static int hf_tns_data_all8_prefetch;
static int hf_tns_data_all8_is_query;
static int hf_tns_data_all8_oci_stmt_type;
static int hf_tns_data_all8_exec_flags;
static int hf_tns_data_all8_xflag_scrollable;
static int hf_tns_data_all8_xflag_no_cancel_on_eof;
static int hf_tns_data_all8_xflag_dml_rowcounts;
static int hf_tns_data_all8_xflag_implicit_rs;
static int hf_tns_data_all8_fetch_orientation;
static int hf_tns_data_all8_fetch_pos;
static int hf_tns_data_all8_fetch_rows;
static int hf_tns_data_all8_bind_count;
static int hf_tns_data_all8_define_count;
static int hf_tns_data_all8_oci_preamble;
static int hf_tns_data_all8_sql;
static int hf_tns_data_bind_value;
static int hf_tns_data_fetch_rows;
static int hf_tns_data_kod_opcode;
static int hf_tns_data_kod_kind;
static int hf_tns_data_kod_schema;
static int hf_tns_data_kod_name;
static int hf_tns_data_kod_oid;
static int hf_tns_data_kod_type_oid;
static int hf_tns_data_kod_system_type;
static int hf_tns_data_kod_image;
static int hf_tns_data_kod_version;
static int hf_tns_data_kod_typecode;
static int hf_tns_data_reexec_iterations;
static int hf_tns_data_reexec_options2;
static int hf_tns_data_reexec_opt2_commit;
static int hf_tns_data_lob_op;
static int hf_tns_data_lob_offset;
static int hf_tns_data_lob_locator;
static int hf_tns_data_lob_directory;
static int hf_tns_data_lob_file_name;
static int hf_tns_data_lob_charset;
static int hf_tns_data_lob_csform;
static int hf_tns_data_lob_type;
static int hf_tns_data_lob_data;
static int hf_tns_data_lob_amount;
static int hf_tns_data_lob_flag;
static int hf_tns_data_tpc_switch_op;
static int hf_tns_data_aq_queue;
static int hf_tns_data_aq_consumer;
static int hf_tns_data_aq_correlation;
static int hf_tns_data_aq_exception_queue;
static int hf_tns_data_aq_condition;
static int hf_tns_data_aq_msgid;
static int hf_tns_data_aq_toid;
static int hf_tns_data_aq_payload;
static int hf_tns_data_aq_priority;
static int hf_tns_data_aq_delay;
static int hf_tns_data_aq_expiration;
static int hf_tns_data_aq_attempts;
static int hf_tns_data_aq_state;
static int hf_tns_data_aq_enq_time;
static int hf_tns_data_aq_visibility;
static int hf_tns_data_aq_deq_mode;
static int hf_tns_data_aq_navigation;
static int hf_tns_data_aq_wait;
static int hf_tns_data_aq_flags;
static int hf_tns_data_aq_delivery_flags;
static int hf_tns_data_aq_array_op;
static int hf_tns_data_aq_num_messages;
static int hf_tns_data_release_tag;
static int hf_tns_data_release_mode;
static int hf_tns_data_release_mode_deauth;
static int hf_tns_data_tpc_change_op;
static int hf_tns_data_tpc_format_id;
static int hf_tns_data_tpc_gtrid;
static int hf_tns_data_tpc_bqual;
static int hf_tns_data_tpc_flags;
static int hf_tns_data_tpc_timeout;
static int hf_tns_data_tpc_state;
static int hf_tns_data_tpc_context;
static int hf_tns_data_tpc_app_value;
static int hf_tns_data_tpc_internal_name;
static int hf_tns_data_tpc_external_name;
static int hf_tns_data_lob_text;
static int hf_tns_data_lob_total_size;
static int hf_tns_data_pgy_schema;
static int hf_tns_data_pgy_app_ctx_op;
static int hf_tns_data_pgy_app_ctx_namespace;
static int hf_tns_data_pgy_app_ctx_attr;
static int hf_tns_data_pgy_app_ctx_value;
static int hf_tns_data_pgy_alter_param;
static int hf_tns_data_pgy_alter_value;
static int hf_tns_data_pgy_session_state;
static int hf_tns_data_pgy_e2e_flags;
static int hf_tns_data_pgy_client_id;
static int hf_tns_data_pgy_module;
static int hf_tns_data_pgy_action;
static int hf_tns_data_pgy_client_info;
static int hf_tns_data_pgy_dbop;
static int hf_tns_data_pgy_error_set_id;
static int hf_tns_data_pgy_error_set_mode;
static int hf_tns_data_pgy_pipeline_mode;
static int hf_tns_data_pgy_sec_flags;
static int hf_tns_data_pgy_sec_key;
static int hf_tns_data_pgy_sec_value;
static int hf_tns_data_col_value;
static int hf_tns_data_lob_size;
static int hf_tns_data_lob_chunk_size;
static int hf_tns_data_json_image;
static int hf_tns_data_vector_image;
static int hf_tns_data_obj_toid;
static int hf_tns_data_obj_image;

static int hf_tns_data_descriptor_row_count;
static int hf_tns_data_descriptor_row_size;

static int ett_tns;
static int ett_tns_packet_flags;
static int ett_tns_connect;
static int ett_tns_accept;
static int ett_tns_refuse;
static int ett_tns_abort;
static int ett_tns_redirect;
static int ett_tns_marker;
static int ett_tns_attention;
static int ett_tns_control;
static int ett_tns_data;
static int ett_tns_data_flag;
static int ett_tns_acc_versions;
static int ett_tns_opi_params;
static int ett_tns_opi_par;
static int ett_tns_sopt_flag;
static int ett_tns_ntp_flag;
static int ett_tns_conn_flag;
static int ett_tns_accept_flags2;
static int ett_tns_rows;
static int ett_tns_setdt_caphdr;
static int ett_tns_setdt_overrides;
static int ett_tns_setdt_override;
static int ett_tns_oer;
static int ett_tns_call_status;
static int ett_tns_warn_flags;
static int ett_tns_auth_mode;
static int ett_tns_sns_service;
static int ett_tns_sns_subpacket;
static int ett_tns_release_mode;
static int ett_tns_aq_props;
static int ett_tns_rpa;
static int ett_tns_kv;
static int ett_tns_iov;
static int ett_tns_dcb_col;
static int ett_tns_all8_options;
static int ett_tns_all8_i4;
static int ett_tns_all8_exec_flags;
static int ett_tns_binds;
static int ett_tns_bind;
static int ett_tns_defines;
static int ett_tns_reexec_options2;
static int ett_tns_bind_row;
static int ett_tns_bind_oci_flags;
static int ett_tns_rxd_row;
static int ett_tns_value;
static int ett_tns_irs;
static int ett_tns_out_binds;
static int ett_sql;
static int ett_tns_kod;
static int ett_tns_app_ctx;
static int ett_tns_alter_session;

static expert_field ei_tns_connect_data_next_packet;
static expert_field ei_tns_data_descriptor_size_mismatch;
static expert_field ei_tns_data_piggyback_cursors;
static expert_field ei_tns_data_count_too_large;

/* Bound on the columns that consume no bytes (NULL, same as previous
 * row) in one TTI_RXD message; the rows cost one byte each. */
#define TNS_MAX_EMPTY_COLUMNS 100000
static expert_field ei_tns_data_encrypted;
static expert_field ei_tns_data_compilation_error;
static expert_field ei_tns_data_value_truncated;

#define TCP_PORT_TNS			1521 /* Not IANA registered */

/* The ACCEPT's flags2 word, what the server offers from version 318. */
static int * const tns_accept_flags2[] = {
	&hf_tns_accept_flags2_check_oob,
	&hf_tns_accept_flags2_end_of_response,
	&hf_tns_accept_flags2_fast_auth,
	NULL
};

static int * const tns_connect_flags[] = {
	&hf_tns_conn_flag_security_reneg,
	&hf_tns_conn_flag_nareq,
	&hf_tns_conn_flag_no_na_services,
	&hf_tns_conn_flag_na_disabled,
	&hf_tns_conn_flag_ichg,
	&hf_tns_conn_flag_wantna,
	NULL
};

static int * const tns_service_options[] = {
	&hf_tns_sopt_flag_bconn,
	&hf_tns_sopt_flag_pc,
	&hf_tns_sopt_flag_hc,
	&hf_tns_sopt_flag_fd,
	&hf_tns_sopt_flag_hd,
	&hf_tns_sopt_flag_dc1,
	&hf_tns_sopt_flag_dc2,
	&hf_tns_sopt_flag_dio,
	&hf_tns_sopt_flag_ap,
	&hf_tns_sopt_flag_ra,
	&hf_tns_sopt_flag_sa,
	NULL
};

/* The flag byte of an OCI client's bind descriptor. */
static int * const tns_bind_oci_flags[] = {
	&hf_tns_data_bind_oci_repeat,
	NULL
};

/* TTI_ALL8 (SQL execute) options bitmask. */
static int * const tns_all8_options[] = {
	&hf_tns_data_all8_opt_parse,
	&hf_tns_data_all8_opt_bind,
	&hf_tns_data_all8_opt_define,
	&hf_tns_data_all8_opt_execute,
	&hf_tns_data_all8_opt_fetch,
	&hf_tns_data_all8_opt_commit,
	&hf_tns_data_all8_opt_plsql,
	&hf_tns_data_all8_opt_not_plsql,
	&hf_tns_data_all8_opt_describe,
	&hf_tns_data_all8_opt_batch_errors,
	NULL
};

static const value_string tns_type_vals[] = {
	{TNS_TYPE_CONNECT,   "Connect" },
	{TNS_TYPE_ACCEPT,    "Accept" },
	{TNS_TYPE_ACK,       "Acknowledge" },
	{TNS_TYPE_REFUSE,    "Refuse" },
	{TNS_TYPE_REDIRECT,  "Redirect" },
	{TNS_TYPE_DATA,      "Data" },
	{TNS_TYPE_NULL,      "Null" },
	{TNS_TYPE_ABORT,     "Abort" },
	{TNS_TYPE_RESEND,    "Resend"},
	{TNS_TYPE_MARKER,    "Marker"},
	{TNS_TYPE_ATTENTION, "Attention"},
	{TNS_TYPE_CONTROL,   "Control"},
	{TNS_TYPE_DD,        "Data Descriptor"},
	{0, NULL}
};

static const value_string tns_data_funcs[] = {
	{SQLNET_SET_PROTOCOL,     "Set Protocol"},
	{SQLNET_SET_DATATYPES,    "Set Datatypes"},
	{SQLNET_USER_OCI_FUNC,    "User OCI Functions"},
	{SQLNET_RETURN_STATUS,    "Return Status"},
	{SQLNET_ACCESS_USR_ADDR,  "Access User Address Space"},
	{SQLNET_ROW_TRANSF_HDR,   "Row Transfer Header"},
	{SQLNET_ROW_TRANSF_DATA,  "Row Transfer Data"},
	{SQLNET_RETURN_OPI_PARAM, "Return OPI Parameter"},
	{SQLNET_FUNCCOMPLETE,     "Function Complete"},
	{SQLNET_NERROR_RET_DEF,   "N Error return definitions follow"},
	{SQLNET_IOVEC_4FAST_UPI,  "Sending I/O Vec only for fast UPI"},
	{SQLNET_LONG_4FAST_UPI,   "Sending long for fast UPI"},
	{SQLNET_INVOKE_USER_CB,   "Invoke user callback"},
	{SQLNET_LOB_FILE_DF,      "LOB/FILE data follows"},
	{SQLNET_WARNING,          "Warning messages - may be a set of them"},
	{SQLNET_DESCRIBE_INFO,    "Describe Information"},
	{SQLNET_PIGGYBACK_FUNC,   "Piggy back function follow"},
	{SQLNET_SIG_4UCS,         "Signals special action for untrusted callout support"},
	{SQLNET_FLUSH_BIND_DATA,  "Flush Out Bind data in DML/w RETURN when error"},
	{SQLNET_BIT_VECTOR,       "Bit Vector"},
	{SQLNET_SERVER_PIGGYBACK, "Server-side Piggyback"},
	{SQLNET_IMPLICIT_RESULTS, "Implicit Result Sets"},
	{SQLNET_END_OF_RESPONSE,  "End of Response"},
	{SQLNET_TOKEN,            "Token"},
	{SQLNET_FAST_AUTH,        "Fast Authentication"},
	{SQLNET_XTRN_PROCSERV_R1, "External Procedures and Services Registrations"},
	{SQLNET_XTRN_PROCSERV_R2, "External Procedures and Services Registrations"},
	{SQLNET_SNS,              "Secure Network Services"},
	{0, NULL}
};

/* The authentication mode of an authentication call. */
static int * const tns_auth_modes[] = {
	&hf_tns_data_auth_mode_logon,
	&hf_tns_data_auth_mode_change_password,
	&hf_tns_data_auth_mode_sysdba,
	&hf_tns_data_auth_mode_sysoper,
	&hf_tns_data_auth_mode_with_password,
	NULL
};

/* The mode of a DRCP session release. */
static int * const tns_release_modes[] = {
	&hf_tns_data_release_mode_deauth,
	NULL
};

/* The second options word of a re-execute. */
static int * const tns_reexec_options2[] = {
	&hf_tns_data_reexec_opt2_commit,
	NULL
};

/* Execute flags, the al8i4[9] word of a TTI_ALL8 execute. */
static int * const tns_all8_exec_flags[] = {
	&hf_tns_data_all8_xflag_scrollable,
	&hf_tns_data_all8_xflag_no_cancel_on_eof,
	&hf_tns_data_all8_xflag_dml_rowcounts,
	&hf_tns_data_all8_xflag_implicit_rs,
	NULL
};

/* Scrollable-cursor fetch orientation, al8i4[10] of a TTI_ALL8 execute. */
static const value_string tns_fetch_orientations[] = {
	{0x00, "None"},
	{0x01, "Current"},
	{0x02, "Next"},
	{0x04, "First"},
	{0x08, "Last"},
	{0x10, "Prior"},
	{0x20, "Absolute"},
	{0x40, "Relative"},
	{0, NULL}
};

/* Server-side piggyback opcodes (python-oracledb's
 * TNS_SERVER_PIGGYBACK_*). */
#define TNS_SPB_QUERY_CACHE_INVALIDATION 1
#define TNS_SPB_OS_PID_MTS               2
#define TNS_SPB_TRACE_EVENT              3
#define TNS_SPB_SESS_RET                 4
#define TNS_SPB_SYNC                     5
#define TNS_SPB_LTXID                    7
#define TNS_SPB_AC_REPLAY_CONTEXT        8
#define TNS_SPB_EXT_SYNC                 9
#define TNS_SPB_SESS_SIGNATURE           10

static const value_string tns_spb_opcodes[] = {
	{TNS_SPB_QUERY_CACHE_INVALIDATION, "Query Cache Invalidation"},
	{TNS_SPB_OS_PID_MTS,               "OS PID (shared server)"},
	{TNS_SPB_TRACE_EVENT,              "Trace Event"},
	{TNS_SPB_SESS_RET,                 "Session Return"},
	{TNS_SPB_SYNC,                     "Session State Sync"},
	{TNS_SPB_LTXID,                    "Logical Transaction Id"},
	{TNS_SPB_AC_REPLAY_CONTEXT,        "Application Continuity Replay Context"},
	{TNS_SPB_EXT_SYNC,                 "Extended Sync"},
	{TNS_SPB_SESS_SIGNATURE,           "Session Signature"},
	{0, NULL}
};

/* The statement type an OCI client's execute names in al8i4[7]: OCI's
 * statement types, and sqlplus's own for COMMIT and ROLLBACK. */
static const value_string tns_oci_stmt_types[] = {
	{1,  "SELECT"},
	{2,  "UPDATE"},
	{3,  "DELETE"},
	{4,  "INSERT"},
	{5,  "CREATE"},
	{6,  "DROP"},
	{7,  "ALTER"},
	{8,  "BEGIN"},
	{9,  "DECLARE"},
	{17, "ROLLBACK"},
	{21, "COMMIT"},
	{0, NULL}
};

/* Status byte of an OCI client's status block. */
static const value_string tns_oci_oer_status_vals[] = {
	{1, "Success"},
	{5, "Error"},
	{0, NULL}
};

/* Statement command types, as V$SQL.COMMAND_TYPE numbers them. */
static const value_string tns_command_types[] = {
	{1,  "CREATE TABLE"},
	{2,  "INSERT"},
	{3,  "SELECT"},
	{6,  "UPDATE"},
	{7,  "DELETE"},
	{9,  "CREATE INDEX"},
	{12, "DROP TABLE"},
	{15, "ALTER TABLE"},
	{21, "CREATE VIEW"},
	{22, "DROP VIEW"},
	{44, "COMMIT"},
	{45, "ROLLBACK"},
	{47, "PL/SQL EXECUTE"},
	{85, "TRUNCATE TABLE"},
	{0, NULL}
};

static const value_string tns_field_versions[] = {
	{TNS_FV_10_2,       "10.2"},
	{TNS_FV_11_1,       "11.1"},
	{TNS_FV_11_2,       "11.2"},
	{TNS_FV_12_1,       "12.1"},
	{TNS_FV_12_2,       "12.2"},
	{TNS_FV_12_2_EXT1,  "12.2 ext 1"},
	{TNS_FV_18_1,       "18.1"},
	{TNS_FV_18_1_EXT_1, "18.1 ext 1"},
	{TNS_FV_19_1,       "19.1"},
	{TNS_FV_19_1_EXT_1, "19.1 ext 1"},
	{TNS_FV_20_1,       "20.1"},
	{TNS_FV_20_1_EXT_1, "20.1 ext 1"},
	{TNS_FV_21_1,       "21.1"},
	{TNS_FV_23_1,       "23.1"},
	{TNS_FV_23_1_EXT_1, "23.1 ext 1"},
	{TNS_FV_23_1_EXT_2, "23.1 ext 2"},
	{TNS_FV_23_1_EXT_3, "23.1 ext 3"},
	{TNS_FV_23_1_EXT_4, "23.1 ext 4"},
	{TNS_FV_23_1_EXT_5, "23.1 ext 5"},
	{TNS_FV_23_3_EXT_6, "23.3 ext 6"},
	{TNS_FV_23_4,       "23.4"},
	{0, NULL}
};

/* Advanced Queuing (python-oracledb's TNS_AQ_*). */
static const value_string tns_aq_states[] = {
	{0, "Ready"},
	{1, "Waiting"},
	{2, "Processed"},
	{3, "Expired"},
	{0, NULL}
};

static const value_string tns_aq_visibility[] = {
	{1, "Immediate"},
	{2, "On commit"},
	{0, NULL}
};

static const value_string tns_aq_deq_modes[] = {
	{1, "Browse"},
	{2, "Locked"},
	{3, "Remove"},
	{4, "Remove, no data"},
	{0, NULL}
};

static const value_string tns_aq_navigation[] = {
	{1, "First message"},
	{2, "Next transaction"},
	{3, "Next message"},
	{0, NULL}
};

static const value_string tns_aq_array_ops[] = {
	{1, "Enqueue"},
	{2, "Dequeue"},
	{0, NULL}
};

/* Two-phase commit operations (python-oracledb's TNS_TPC_*). */
static const value_string tns_tpc_switch_ops[] = {
	{0x01, "Start"},
	{0x02, "Detach"},
	{0x04, "Post-detach"},
	{0, NULL}
};

static const value_string tns_tpc_change_ops[] = {
	{0x01, "Commit"},
	{0x02, "Abort"},
	{0x03, "Prepare"},
	{0x04, "Forget"},
	{0, NULL}
};

static const value_string tns_tpc_states[] = {
	{0, "Prepared"},
	{1, "Requires commit"},
	{2, "Committed"},
	{3, "Aborted"},
	{4, "Read only"},
	{5, "Forgotten"},
	{0, NULL}
};

/* Native network services (ANO) negotiation: services, sub-packet types
 * and the encryption and integrity algorithm ids. */
#define TNS_ANO_AUTHENTICATION   1
#define TNS_ANO_ENCRYPTION       2
#define TNS_ANO_DATA_INTEGRITY   3
#define TNS_ANO_SUPERVISOR       4
#define TNS_ANO_SP_BYTES         1
#define TNS_ANO_SP_UB1           2
#define TNS_ANO_SP_VERSION       5

static const value_string tns_sns_services[] = {
	{TNS_ANO_AUTHENTICATION, "Authentication"},
	{TNS_ANO_ENCRYPTION,     "Encryption"},
	{TNS_ANO_DATA_INTEGRITY, "Data Integrity"},
	{TNS_ANO_SUPERVISOR,     "Supervisor"},
	{0, NULL}
};

static const value_string tns_sns_subpacket_types[] = {
	{0, "String"},
	{1, "Bytes"},
	{2, "UB1"},
	{3, "UB2"},
	{4, "UB4"},
	{5, "Version"},
	{6, "Status"},
	{0, NULL}
};

static const value_string tns_sns_encryption_algs[] = {
	{0,  "None"},
	{1,  "RC4_40"},
	{2,  "DES"},
	{3,  "DES40"},
	{6,  "RC4_256"},
	{8,  "RC4_56"},
	{10, "RC4_128"},
	{11, "3DES112"},
	{12, "3DES168"},
	{15, "AES128"},
	{16, "AES192"},
	{17, "AES256"},
	{0, NULL}
};

static const value_string tns_sns_integrity_algs[] = {
	{0, "None"},
	{1, "MD5"},
	{3, "SHA1"},
	{4, "SHA512"},
	{5, "SHA256"},
	{6, "SHA384"},
	{0, NULL}
};

/* Keyword numbers of the key/value pairs a server reports back, for a
 * session attribute a statement changed (python-oracledb's
 * TNS_KEYWORD_NUM_*). */
static const value_string tns_kv_keywords[] = {
	{168, "CURRENT_SCHEMA"},
	{172, "EDITION"},
	{201, "TRANSACTION_ID"},
	{204, "TXN_PRIORITY"},
	{0, NULL}
};

/* Oracle TNS native data-type ids. Used by the Set Datatypes
 * negotiation to label override entries with human names. */
static const value_string tns_data_types[] = {
	{TNS_DATATYPE_VARCHAR,        "VARCHAR"},
	{TNS_DATATYPE_NUMBER,         "NUMBER"},
	{TNS_DATATYPE_INTEGER,        "BINARY_INTEGER"},
	{TNS_DATATYPE_FLOAT,          "FLOAT"},
	{TNS_DATATYPE_STRING,         "STRING"},
	{TNS_DATATYPE_VARNUM,         "VARNUM"},
	{TNS_DATATYPE_DECIMAL,        "DECIMAL"},
	{TNS_DATATYPE_LONG,           "LONG"},
	{TNS_DATATYPE_VCS,            "VCS"},
	{TNS_DATATYPE_ROWID,          "RID"},
	{TNS_DATATYPE_DATE,           "DATE"},
	{TNS_DATATYPE_VBI,            "VBI"},
	{TNS_DATATYPE_RAW,            "RAW"},
	{TNS_DATATYPE_LONG_RAW,       "LONG RAW"},
	{TNS_DATATYPE_CHAR,           "CHAR"},
	{TNS_DATATYPE_BINARY_FLOAT,   "BINARY_FLOAT"},
	{TNS_DATATYPE_BINARY_DOUBLE,  "BINARY_DOUBLE"},
	{TNS_DATATYPE_REFCURSOR,      "REFCURSOR"},
	{TNS_DATATYPE_ROWID_EXT,      "ROWID"},
	{TNS_DATATYPE_ADT,            "ADT"},
	{TNS_DATATYPE_REF,            "REF"},
	{TNS_DATATYPE_CLOB,           "CLOB"},
	{TNS_DATATYPE_BLOB,           "BLOB"},
	{TNS_DATATYPE_BFILE,          "BFILE"},
	{TNS_DATATYPE_RSET,           "RSET"},
	{TNS_DATATYPE_JSON,           "JSON"},
	{TNS_DATATYPE_VECTOR,         "VECTOR"},
	{TNS_DATATYPE_TIMESTAMP,      "TIMESTAMP"},
	{TNS_DATATYPE_TIMESTAMP_TZ,   "TIMESTAMP WITH TIME ZONE"},
	{TNS_DATATYPE_INTERVAL_YM,    "INTERVAL YEAR TO MONTH"},
	{TNS_DATATYPE_INTERVAL_DS,    "INTERVAL DAY TO SECOND"},
	{TNS_DATATYPE_UROWID,         "UROWID"},
	{TNS_DATATYPE_TIMESTAMP_LTZ,  "TIMESTAMP WITH LOCAL TIME ZONE"},
	{TNS_DATATYPE_BOOLEAN,        "BOOLEAN"},
	{0, NULL}
};

/* Oracle NLS character-set ids - the well-known subset, enough to name
 * the charsets seen in a Set Datatypes negotiation. */
static const value_string tns_charsets[] = {
	{1,    "US7ASCII"},
	{31,   "WE8ISO8859P1"},
	{32,   "EE8ISO8859P2"},
	{33,   "SE8ISO8859P3"},
	{34,   "NEE8ISO8859P4"},
	{35,   "CL8ISO8859P5"},
	{36,   "AR8ISO8859P6"},
	{37,   "EL8ISO8859P7"},
	{38,   "IW8ISO8859P8"},
	{39,   "WE8ISO8859P9"},
	{40,   "NE8ISO8859P10"},
	{41,   "TH8TISASCII"},
	{46,   "WE8ISO8859P15"},
	{47,   "BLT8ISO8859P13"},
	{170,  "EE8MSWIN1250"},
	{171,  "CL8MSWIN1251"},
	{172,  "EL8MSWIN1253"},
	{173,  "TR8MSWIN1254"},
	{174,  "IW8MSWIN1255"},
	{175,  "AR8MSWIN1256"},
	{176,  "BLT8MSWIN1257"},
	{177,  "VN8MSWIN1258"},
	{178,  "WE8MSWIN1252"},
	{351,  "WE8PC850"},
	{354,  "US8PC437"},
	{368,  "RU8PC866"},
	{382,  "EE8PC852"},
	{829,  "ZHT16BIG5"},
	{830,  "KO16KSC5601"},
	{831,  "JA16EUC"},
	{832,  "JA16SJIS"},
	{833,  "JA16SJISTILDE"},
	{834,  "JA16EUCTILDE"},
	{846,  "ZHS16GBK"},
	{850,  "ZHT16HKSCS"},
	{852,  "KO16MSWIN949"},
	{854,  "ZHT16MSWIN950"},
	{870,  "ZHS32GB18030"},
	{871,  "UTF8"},
	{873,  "AL32UTF8"},
	{2000, "AL16UTF16"},
	{0, NULL}
};

/* A LOB locator's flag bytes, at these offsets in the locator as a
 * client holds and sends it (python-oracledb's TNS_LOB_LOC_*). Flag 1
 * says what kind of LOB it is; flags 3 and 4 how a CLOB's characters are
 * encoded: UTF-16 with the variable-length charset bit, little-endian
 * with the little-endian bit too, UTF-8 without. An NCLOB is UTF-16. */
/* A LOB define's cont flag asking for the data with the locator, as much
 * of it as the define's max size says. */
#define TNS_LOB_PREFETCH_FLAG             0x02000000
#define TNS_LOB_LOC_FLAG_1                0x04
#define TNS_LOB_LOC_FLAG_3                0x06
#define TNS_LOB_LOC_FLAG_4                0x07
#define TNS_LOB_LOC_FLAGS_BLOB            0x01
#define TNS_LOB_LOC_FLAGS_CLOB            0x02
#define TNS_LOB_LOC_FLAGS_NCLOB           0x04
#define TNS_LOB_LOC_FLAGS_VAR_LENGTH_CHARSET 0x80
#define TNS_LOB_LOC_FLAGS_LITTLE_ENDIAN   0x40

/* TTI_LOBOPS operation opcodes. */
#define TNS_LOB_OP_FILE_ISOPEN   0x00400
#define TNS_LOB_OP_FILE_EXISTS   0x00800
#define TNS_LOB_OP_CREATE_TEMP   0x00110
#define TNS_LOB_OP_IS_OPEN       0x11000

static const value_string tns_lob_ops[] = {
	{0x00001, "GET_LENGTH"},
	{0x00002, "READ"},
	{0x00020, "TRIM"},
	{0x00040, "WRITE"},
	{0x00100, "FILE_OPEN"},
	{0x00110, "CREATE_TEMP"},
	{0x00111, "FREE_TEMP"},
	{0x00200, "FILE_CLOSE"},
	{0x00400, "FILE_ISOPEN"},
	{0x00800, "FILE_EXISTS"},
	{0x04000, "GET_CHUNK_SIZE"},
	{0x08000, "OPEN"},
	{0x10000, "CLOSE"},
	{0x11000, "IS_OPEN"},
	{0x80000, "ARRAY"},
	{0, NULL}
};

/* Column character-set form (csfrm) in an OAC descriptor: whether char data
 * is in the database charset or the national (AL16UTF16) charset. */
#define TNS_CSFORM_NCHAR 2
/* The charset form and type of a temporary LOB a CREATE_TEMP asks for. */
static const val64_string tns_csform_vals64[] = {
	{0, "None (BLOB)"},
	{1, "Implicit (CLOB)"},
	{2, "National (NCLOB)"},
	{0, NULL}
};

static const val64_string tns_lob_types64[] = {
	{TNS_DATATYPE_CLOB, "CLOB"},
	{TNS_DATATYPE_BLOB, "BLOB"},
	{0, NULL}
};

static const value_string tns_csform_vals[] = {
	{1, "Database charset"},
	{2, "National (AL16UTF16)"},
	{0, NULL}
};

/* Bind directions reported per bind in a TTI_IOV vector (TNS_BIND_DIR_*),
 * cross-referenced with python-oracledb's constants. */
#define TNS_BIND_DIR_OUTPUT 16
#define TNS_BIND_DIR_INPUT 32

/* The length of an Advanced Queuing message id. */
#define TNS_AQ_MSGID_LEN   16
#define TNS_AQ_TOID_LEN    16
#define TNS_AQ_ARRAY_ENQ   1

/* An OAC flag byte bit marking a PL/SQL associative-array bind. */
#define TNS_BIND_ARRAY     0x40
/* An OCI bind descriptor's flag marking a placeholder whose name came
 * earlier in the statement: the row carries no value for it. */
#define TNS_OCI_BIND_REPEAT 0x80
/* The smallest OCI bind descriptor, a scalar's before 12c. */
#define TNS_OCI_OAC_MIN_LEN 41
/* The header of the reply to an OCI client's PL/SQL block with OUT binds,
 * from the message id; the bind count is its fifth byte */
#define TNS_OCI_IOV_HEADER_LEN 50
#define TNS_OCI_IOV_BIND_COUNT 4
static const value_string tns_iov_bind_dirs[] = {
	{16, "OUT"},
	{32, "IN"},
	{48, "IN OUT"},
	{0, NULL}
};

/* What an application-context piggyback does to its namespace. */
static const value_string tns_app_ctx_ops[] = {
	{1, "Set"},
	{2, "Clear"},
	{0, NULL}
};

/* What a TTI_KOD call asks for. */
static const value_string tns_kod_opcodes[] = {
	{TNS_KOD_BY_NAME, "Describe by name"},
	{TNS_KOD_BY_REF,  "Describe by REF"},
	{0, NULL}
};

/* The messages of a TTI_KOD reply. */
static const value_string tns_kod_kinds[] = {
	{TNS_KOD_RECORD, "Type record"},
	{TNS_KOD_HEADER, "Name header"},
	{0, NULL}
};

/* The system types, by the last byte of an id whose first 15 are zero. */
static const value_string tns_kod_system_types[] = {
	{TNS_KOD_KOTTD, "SYS.KOTTD"},
	{0x02, "SYS.KOTTB"},
	{0x03, "SYS.KOTAD"},
	{0x0f, "SYS.NUMBER"},
	{0, NULL}
};

/* The typecodes a type descriptor names. */
static const value_string tns_kod_typecodes[] = {
	{108, "Object"},
	{122, "Named collection"},
	{0, NULL}
};

static const value_string tns_data_oci_subfuncs[] = {
	{1, "Logon to Oracle"},
	{2, "Open Cursor"},
	{3, "Parse a Row"},
	{4, "Execute a Row"},
	{5, "Fetch a Row"},
	{8, "Close Cursor"},
	{9, "Logoff of Oracle"},
	{10, "Describe a select list column"},
	{11, "Define where the column goes"},
	{12, "Auto commit on"},
	{13, "Auto commit off"},
	{14, "Commit"},
	{15, "Rollback"},
	{16, "Set fatal error options"},
	{17, "Resume current operation"},
	{18, "Get Oracle version-date string"},
	{19, "Until we get rid of OASQL"},
	{20, "Cancel the current operation"},
	{21, "Get error message"},
	{22, "Exit Oracle command"},
	{23, "Special function"},
	{24, "Abort"},
	{25, "Dequeue by RowID"},
	{26, "Fetch a long column value"},
	{27, "Create Access Module"},
	{28, "Save Access Module Statement"},
	{29, "Save Access Module"},
	{30, "Parse Access Module Statement"},
	{31, "How many items?"},
	{32, "Initialize Oracle"},
	{33, "Change User ID"},
	{34, "Bind by reference positional"},
	{35, "Get n'th Bind Variable"},
	{36, "Get n'th Into Variable"},
	{37, "Bind by reference"},
	{38, "Bind by reference numeric"},
	{39, "Parse and Execute"},
	{40, "Parse for syntax (only)"},
	{41, "Parse for syntax and SQL Dictionary lookup"},
	{42, "Continue serving after EOF"},
	{43, "Array describe"},
	{44, "Init sys pars command table"},
	{45, "Finalize sys pars command table"},
	{46, "Put sys par in command table"},
	{47, "Get sys pars from command table"},
	{48, "Start Oracle (V6)"},
	{49, "Shutdown Oracle (V6)"},
	{50, "Run Independent Process (V6)"},
	{51, "Test RAM (V6)"},
	{52, "Archive operation (V6)"},
	{53, "Media Recovery - start (V6)"},
	{54, "Media Recovery - record tablespace to recover (V6)"},
	{55, "Media Recovery - get starting log seq # (V6)"},
	{56, "Media Recovery - recover using offline log (V6)"},
	{57, "Media Recovery - cancel media recovery (V6)"},
	{58, "Logon to Oracle (V6)"},
	{59, "Get Oracle version-date string in new format"},
	{60, "Initialize Oracle"},
	{61, "Reserved for MAC; close all cursors"},
	{62, "Bundled execution call"},
	{65, "For direct loader: functions"},
	{66, "For direct loader: buffer transfer"},
	{67, "Distrib. trans. mgr. RPC"},
	{68, "Describe indexes for distributed query"},
	{69, "Session operations"},
	{70, "Execute using synchronized system commit numbers"},
	{71, "Fast UPI calls to OPIAL7"},
	{72, "Long Fetch (V7)"},
	{73, "Call OPIEXE from OPIALL: no two-task access"},
	{74, "Parse Call (V7) to deal with various flavours"},
	{76, "RPC call from PL/SQL"},
	{77, "Do a KGL operation"},
	{78, "Execute and Fetch"},
	{79, "X/Open XA operation"},
	{80, "New KGL operation call"},
	{81, "2nd Half of Logon"},
	{82, "1st Half of Logon"},
	{83, "Do Streaming Operation"},
	{84, "Open Session (71 interface)"},
	{85, "X/Open XA operations (71 interface)"},
	{86, "Debugging operations"},
	{87, "Special debugging operations"},
	{88, "XA Start"},
	{89, "XA Switch and Commit"},
	{90, "Direct copy from db buffers to client address"},
	{91, "OKOD Call (In Oracle <= 7 this used to be Connect"},
	{92, "Describe an object type (KOD)"},
	{93, "RPI Callback with ctxdef"},
	{94, "Bundled execution call (V7)"},
	{95, "Do Streaming Operation without begintxn"},
	{96, "LOB and FILE related calls"},
	{97, "File Create call"},
	{98, "Describe query (V8) call"},
	{99, "Connect (non-blocking attach host)"},
	{100, "Open a recursive cursor"},
	{101, "Bundled KPR Execution"},
	{102, "Bundled PL/SQL execution"},
	{103, "Transaction start, attach, detach"},
	{104, "Transaction commit, rollback, recover"},
	{105, "Cursor close all"},
	{106, "Failover into piggyback"},
	{107, "Session switching piggyback (V8)"},
	{108, "Do Dummy Defines"},
	{109, "Init sys pars (V8)"},
	{110, "Finalize sys pars (V8)"},
	{111, "Put sys par in par space (V8)"},
	{112, "Terminate sys pars (V8)"},
	{114, "Init Untrusted Callbacks"},
	{115, "Generic authentication call"},
	{116, "FailOver Get Instance call"},
	{117, "Oracle Transaction service Commit remote sites"},
	{118, "Get the session key"},
	{119, "Describe any (V8)"},
	{120, "Cancel All"},
	{121, "AQ Enqueue"},
	{122, "AQ Dequeue"},
	{123, "Object transfer"},
	{124, "RFS Call"},
	{125, "Kernel programmatic notification"},
	{126, "Listen"},
	{127, "Oracle Transaction service Commit remote sites (V >= 8.1.3)"},
	{128, "Dir Path Prepare"},
	{129, "Dir Path Load Stream"},
	{130, "Dir Path Misc. Ops"},
	{131, "Memory Stats"},
	{132, "AQ Properties Status"},
	{134, "Remote Fetch Archive Log FAL"},
	{135, "Client ID propagation"},
	{136, "DR Server CNX Process"},
	{138, "SPFILE parameter put"},
	{139, "KPFC exchange"},
	{140, "Object Transfer (V8.2)"},
	{141, "Push Transaction"},
	{142, "Pop Transaction"},
	{143, "KFN Operation"},
	{144, "Dir Path Unload Stream"},
	{145, "AQ batch enqueue dequeue"},
	{146, "File Transfer"},
	{147, "Ping"},
	{148, "TSM"},
	{150, "Begin TSM"},
	{151, "End TSM"},
	{152, "Set schema"},
	{153, "Fetch from suspended result set"},
	{154, "Key/Value pair"},
	{155, "XS Create session Operation"},
	{156, "XS Session Roundtrip Operation"},
	{157, "XS Piggyback Operation"},
	{158, "KSRPC Execution"},
	{159, "Streams combined capture apply"},
	{160, "AQ replay information"},
	{161, "SSCR"},
	{162, "Session Get"},
	{163, "Session RLS"},
	{165, "Workload replay data"},
	{166, "Replay statistic data"},
	{167, "Query Cache Stats"},
	{168, "Query Cache IDs"},
	{169, "RPC Test Stream"},
	{170, "Replay PL/SQL RPC"},
	{171, "XStream Out"},
	{172, "Golden Gate RPC"},
	{176, "Session state"},
	{187, "Notify"},
	{199, "Pipeline begin"},
	{200, "Pipeline end"},
	{204, "Alter session"},
	{205, "End-user security context"},
	{0, NULL}
};
static value_string_ext tns_data_oci_subfuncs_ext = VALUE_STRING_EXT_INIT(tns_data_oci_subfuncs);

/* The final byte of a TNS_MARKER body selects break vs reset:
 * 01 00 01 = break, 01 00 02 = reset. */
static const value_string tns_marker_functions[] = {
	{1, "Break (interrupt call)"},
	{2, "Reset (clear line)"},
	{0, NULL}
};

static const value_string tns_marker_types[] = {
	{0, "Data Marker - 0 Data Bytes"},
	{1, "Data Marker - 1 Data Bytes"},
	{2, "Attention Marker"},
	{0, NULL}
};

static const value_string tns_control_cmds[] = {
	{1, "Oracle Trace Command"},
	{0, NULL}
};

/* What a value decoder needs to know about one column or bind: its
 * datatype, character set form, and the data length (buffer size) the
 * describe gave it. */
typedef struct _tns_column_t {
	uint8_t type;
	uint8_t csform;         /* character set form: 2 = national */
	bool is_array;          /* a PL/SQL associative-array bind */
	bool lob_prefetch;      /* a LOB define that asks for the data with the locator */
	uint32_t data_len;
} tns_column_t;

/* Columns from the most recent describe (TTI_DCB), threaded to a later
 * TTI_RXD response so its row values can be split per column. */
typedef struct _tns_describe_t {
	uint32_t num_cols;
	tns_column_t *cols;
} tns_describe_t;

/* The bind types of a cursor, from the execute that opened it. A later
 * execute of the same cursor may send its values with no descriptors. */
typedef struct _tns_binds_t {
	uint32_t count;
	uint32_t num_return;    /* the last num_return are RETURNING ... INTO binds */
	bool plsql;             /* bound to a PL/SQL block */
	tns_column_t *cols;
	/* A PL/SQL block's bind directions, which only the reply to its
	 * first execute reports; NULL until then. Its re-executes send no
	 * value for an OUT bind and are answered with no directions. */
	uint8_t *dirs;
	uint32_t dirs_frame;    /* the frame that reported dirs */
} tns_binds_t;

/* A PL/SQL block's bind directions as the frame being dissected may use
 * them: only those reported by an earlier frame, so a later pass, which
 * sees every frame's state, reads what the first pass read. */
static const uint8_t *tns_binds_dirs(const tns_binds_t *binds, const packet_info *pinfo)
{
	if ( binds && binds->plsql && binds->dirs && binds->dirs_frame < pinfo->num )
		return binds->dirs;
	return NULL;
}

/* The call a response answers: some response messages can only be read
 * knowing what was asked. */
typedef struct _tns_call_t {
	uint8_t func;           /* OCI function id */
	uint32_t exec_flags;    /* al8i4[9] of a TTI_ALL8 execute */
	uint32_t num_binds;     /* bind types of an execute */
	uint32_t num_return;    /* ... of which the last are RETURNING ... INTO binds */
	tns_column_t *binds;
	tns_binds_t *bind_rec;  /* ... and the cursor's record of them */
	uint32_t lob_op;        /* TTI_LOBOPS operation */
	uint32_t lob_locator_len; /* ... its source locator length */
	bool lob_amount;        /* ... whether it sent an amount */
	uint32_t lob_scn_len;   /* ... the number of SCN slots it sent */
	uint8_t lob_flags[4];   /* ... its locator's flag bytes 1 to 4 */
	bool lob_flags_known;
} tns_call_t;

typedef struct _tns_conv_info_t {
	uint32_t pending_connect_data;
	/* The most recent call the client made. */
	tns_call_t *last_call;
	/* The client speaks the OCI dialect: fixed-width little-endian
	 * integers and 8-byte pointer indicators, where a thin client uses
	 * variable-length integers and 1-byte pointer flags. */
	bool oci_dialect;
	/* ... and at the 12c band, whose status blocks are 144 bytes. */
	bool oci_band_12c;
	/* The TTC field version the client and server settled on, from the
	 * client's TTI_DTY; 0 until seen. */
	uint8_t field_version;
	/* The TTC field version the server offered in its TTI_PRO reply,
	 * which can be higher; 0 until seen. */
	uint8_t server_field_version;
	/* What a thin client's TTI_DTY asked the reply to carry: the time
	 * zone block, the timezone file version after it, and the type table
	 * in 16-bit entries below 12.1. */
	bool dty_tz;
	bool dty_tz_file;
	bool dty_ub2;
	/* Native network encryption: the server picked an algorithm, and
	 * the frame of the client's last negotiation packet, after which the
	 * data packets are encrypted. */
	bool ano_encryption;
	uint32_t ano_active_after;
	tns_describe_t *last_describe;
	/* Bind types of an execute that opened a new cursor, waiting for the
	 * status that names the cursor id. */
	tns_binds_t *pending_binds;
	/* Cursor id -> tns_binds_t. */
	wmem_map_t *cursor_binds;
} tns_conv_info_t;

/* p_add_proto_data key for the describe a TTI_RXD response packet uses. */
#define TNS_PROTO_DATA_DESCRIBE 1
/* p_add_proto_data key for the remembered binds of a re-execute. */
#define TNS_PROTO_DATA_BINDS    2
/* p_add_proto_data key for the call a response packet answers. */
#define TNS_PROTO_DATA_CALL     3
/* p_add_proto_data key for whether a packet is in the OCI dialect. */
#define TNS_PROTO_DATA_OCI      4
/* p_add_proto_data key for the field version in force for a packet. */
#define TNS_PROTO_DATA_FV       5
/* p_add_proto_data key for whether a packet is encrypted. */
#define TNS_PROTO_DATA_ENCRYPTED 6
/* p_add_proto_data key for the field version the server offered. */
#define TNS_PROTO_DATA_SERVER_FV 7
/* p_add_proto_data key for whether an OCI session is at the 12c band. */
#define TNS_PROTO_DATA_OCI_12C  8

/* Execute option set on every SQL statement, clear on a PL/SQL block. */
#define TNS_EXEC_OPTION_NOT_PLSQL 0x8000

/* The execute options that ask the server to do something: run the
 * statement, take a set of defines, or return rows. */
#define TNS_EXEC_OPTION_DEFINE    0x0010
#define TNS_EXEC_OPTION_EXECUTE   0x0020
#define TNS_EXEC_OPTION_FETCH     0x0040

/* Execute flag asking for the rows each array DML iteration affected. */
#define TNS_EXEC_FLAGS_DML_ROWCOUNTS 0x4000

void proto_reg_handoff_tns(void);
static int dissect_tns_pdu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_);

static tns_conv_info_t*
tns_get_conv_info(packet_info *pinfo)
{
	conversation_t *conversation = find_or_create_conversation(pinfo);

	tns_conv_info_t *tns_info = (tns_conv_info_t *)conversation_get_proto_data(conversation, proto_tns);
	if (!tns_info) {
		tns_info = wmem_new0(wmem_file_scope(), tns_conv_info_t);
		tns_info->cursor_binds = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
		conversation_add_proto_data(conversation, proto_tns, tns_info);
	}
	return tns_info;
}

/* The TTC field version negotiated on the packet's connection, or 0 when
 * the negotiation was not seen - which the decoders read as the 11g
 * shape. Stored per packet on the first pass. */
static unsigned tns_field_version(packet_info *pinfo)
{
	void *stored = p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_FV);
	if ( stored || PINFO_FD_VISITED(pinfo) )
		return stored ? GPOINTER_TO_UINT(stored) - 1 : 0;

	unsigned fv = tns_get_conv_info(pinfo)->field_version;
	p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_FV, GUINT_TO_POINTER(fv + 1));
	return fv;
}

/* The TTC field version the server offered on the packet's connection -
 * its own release, before the client lowered it - or 0 when the
 * negotiation was not seen. Stored per packet on the first pass. */
static unsigned tns_server_field_version(packet_info *pinfo)
{
	void *stored = p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_SERVER_FV);
	if ( stored || PINFO_FD_VISITED(pinfo) )
		return stored ? GPOINTER_TO_UINT(stored) - 1 : 0;

	unsigned fv = tns_get_conv_info(pinfo)->server_field_version;
	p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_SERVER_FV, GUINT_TO_POINTER(fv + 1));
	return fv;
}

/* Whether the connection is known to predate 11g (a 10g server): its
 * describe lacks the fields 11g added. */
static bool tns_before_11g(packet_info *pinfo)
{
	unsigned fv = tns_field_version(pinfo);
	return fv != 0 && fv < TNS_FV_11_2;
}

/* Whether a data packet is encrypted by native network encryption.
 * Stored per packet on the first pass. */
static bool tns_is_encrypted(packet_info *pinfo)
{
	void *stored = p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_ENCRYPTED);
	if ( stored || PINFO_FD_VISITED(pinfo) )
		return GPOINTER_TO_UINT(stored) == 2;

	tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
	bool encrypted = tns_info->ano_active_after && pinfo->num > tns_info->ano_active_after;
	p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_ENCRYPTED, GUINT_TO_POINTER(encrypted ? 2 : 1));
	return encrypted;
}

static unsigned get_data_func_id(tvbuff_t *tvb, int offset)
{
	/* Determine Data Function id */
	uint8_t first_byte;

	first_byte =
	    tvb_reported_length_remaining(tvb, offset) > 0 ? tvb_get_uint8(tvb, offset) : 0;

	if ( tvb_bytes_exist(tvb, offset, 4) && first_byte == 0xDE &&
	     tvb_get_uint24(tvb, offset+1, ENC_BIG_ENDIAN) == 0xADBEEF )
	{
		return SQLNET_SNS;
	}
	else
	{
		return (unsigned)first_byte;
	}
}

static int get_strtype_custom(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, const char **value)
{
	int ret = 1; // 1st byte contains 254 or length if smaller than 64
	int len = 0;

	wmem_strbuf_t *strbuf = wmem_strbuf_new(pinfo->pool, "");

	len = tvb_get_uint8(tvb, offset);
	if (len == 254) {
		int actual_len = 0;
		do { // walk over the chunks
			len = tvb_get_uint8(tvb, offset  + ret);
			ret++; // 1st byte with the chunk size
			wmem_strbuf_append(strbuf, (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset  + ret, len, ENC_ASCII|ENC_NA));
			ret += len; // length of the string's chunk
			actual_len += len;
		} while (len == 64);
		ret++; // has to be null-terminated
		len = actual_len;
	}
	else {
		ret += len;
		wmem_strbuf_append(strbuf, (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset + 1, len, ENC_ASCII|ENC_NA));
	}

	proto_tree_add_uint(tree, hf_tns_data_opi_param_length, tvb, offset, 1, len);
	proto_tree_add_string(tree, hf_tns_data_opi_param_value, tvb, offset+1, ret-1, wmem_strbuf_get_str(strbuf));
	if ( value )
		*value = wmem_strbuf_get_str(strbuf);

	return ret;
}

/* Decode an Oracle variable-length integer (ub4 / sb4):
 * a length byte, then that many big-endian magnitude bytes. The low 7 bits
 * of the length byte are the magnitude width (0..4); the high bit flags a
 * negative value in sign-magnitude form (not two's complement) — so -1 is
 * 0x81 0x01 and NUMBER scale -127 is 0x81 0x7f.
 * Returns the number of bytes consumed. */
static int get_sb4_custom(tvbuff_t *tvb, int offset, int *result)
{
	uint8_t first_byte = tvb_get_uint8(tvb, offset); // Contains length of a value
	bool negative = (first_byte & 0x80) != 0;
	uint8_t width = first_byte & 0x7f;
	uint32_t magnitude = 0;

	switch(width)
	{
		case 0:
			magnitude = 0;
			break;
		case 1:
			magnitude = tvb_get_uint8(tvb, offset+1);
			break;
		case 2:
			magnitude = tvb_get_ntohs(tvb, offset+1);
			break;
		case 3:
			magnitude = tvb_get_ntoh24(tvb, offset+1);
			break;
		case 4:
			magnitude = tvb_get_ntohl(tvb, offset+1);
			break;
		default:
			/* Width 5..0x7f is not a valid 1..4-byte integer. In practice
			 * only a raw ub2 counter read through this helper reaches here;
			 * the historic client behaviour is to consume two bytes and
			 * return the negated second byte, which keeps the stream
			 * aligned. The value is discarded by such callers. */
			if ( tvb_reported_length_remaining(tvb, offset) < 2 )
			{
				/* Not even that second byte is present. The width came
				 * off the wire, so this is malformed input rather than
				 * a bug in the dissector - step over the width alone. */
				*result = 0;
				return 1;
			}
			*result = -(int)tvb_get_uint8(tvb, offset+1);
			return 2;
	}
	/* Negate in unsigned arithmetic: 0x80000000 has no positive int. */
	*result = (int)(negative ? 0U - magnitude : magnitude);
	return width + 1;
}

/* Decode an Oracle variable-length ub8: a width byte (0..8), then that
 * many big-endian bytes. Returns the number of bytes consumed. */
static int get_ub8_custom(tvbuff_t *tvb, int offset, uint64_t *result)
{
	uint8_t width = tvb_get_uint8(tvb, offset);
	uint64_t value = 0;

	if ( width > 8 )
	{
		/* Not a valid width; the value came off the wire, so step over
		 * the width byte alone rather than claim bytes. */
		*result = 0;
		return 1;
	}
	for ( int i = 0; i < width; i++ )
		value = (value << 8) | tvb_get_uint8(tvb, offset + 1 + i);
	*result = value;
	return 1 + width;
}

/* Walk the chunks of a chunked (0xFE) value, starting after the 0xFE:
 * (length, bytes) pairs until a zero length. A length is one byte below
 * field version 12.1 and a variable-length ub4 from 12.1 on. The data is
 * appended to strbuf as UTF-8 when strbuf is not NULL. Returns the bytes
 * consumed, the terminating zero included. */
static int tns_chunks_len(tvbuff_t *tvb, packet_info *pinfo, int offset, wmem_strbuf_t *strbuf)
{
	bool ub4_lengths = tns_field_version(pinfo) >= TNS_FV_12_1;
	int o = offset;

	while ( tvb_reported_length_remaining(tvb, o) > 0 )
	{
		int chunk_len;
		if ( ub4_lengths )
			o += get_sb4_custom(tvb, o, &chunk_len);
		else
		{
			chunk_len = tvb_get_uint8(tvb, o);
			o += 1;
		}
		if ( chunk_len <= 0 )
			break;
		if ( (unsigned)chunk_len > tvb_reported_length_remaining(tvb, o) )
		{
			o = tvb_reported_length(tvb);
			break;
		}
		if ( strbuf )
			wmem_strbuf_append(strbuf, (const char *)tvb_get_string_enc(pinfo->pool, tvb, o, chunk_len, ENC_UTF_8|ENC_NA));
		o += chunk_len;
	}
	return o - offset;
}

/* The data of a DALC value at offset, chunks joined, in pinfo->pool;
 * *len receives its length. NULL for an empty, NULL or absent value. */
static const uint8_t *tns_dalc_bytes(tvbuff_t *tvb, packet_info *pinfo, int offset, int *len)
{
	uint8_t first = tvb_get_uint8(tvb, offset);
	bool ub4_lengths = tns_field_version(pinfo) >= TNS_FV_12_1;
	wmem_array_t *out;
	int o;

	*len = 0;
	if ( first == 0 || first >= TNS_DALC_ABSENT )
	{
		if ( first != 0xfe )
			return NULL;
	}
	else
	{
		*len = first;
		return tvb_memdup(pinfo->pool, tvb, offset + 1, first);
	}

	out = wmem_array_new(pinfo->pool, 1);
	o = offset + 1;
	while ( tvb_reported_length_remaining(tvb, o) > 0 )
	{
		int chunk_len;
		if ( ub4_lengths )
			o += get_sb4_custom(tvb, o, &chunk_len);
		else
		{
			chunk_len = tvb_get_uint8(tvb, o);
			o += 1;
		}
		if ( chunk_len <= 0 )
			break;
		wmem_array_append(out, tvb_get_ptr(tvb, o, chunk_len), chunk_len);
		o += chunk_len;
	}
	*len = (int)wmem_array_get_count(out);
	return (const uint8_t *)wmem_array_get_raw(out);
}

/* Decode a DALC (Data-Length-And-Content) blob. The leading byte is a
 * length only in the middle of its range:
 *
 *   0x00        empty
 *   0x01..0xFC  that many data bytes follow (252 is the longest)
 *   0xFD        absent value: the two-byte placeholder FD 01, no data
 *   0xFE        chunked: (len, bytes) pairs until a 0-length chunk
 *   0xFF        null - a marker only, no data follows
 *
 * The top three bytes are markers, not lengths. The null marker consumes
 * just itself. The absent-value placeholder fills a bind slot that has no
 * inline value - a pure OUT bind, or a NULL of a type with no inline form
 * such as BOOLEAN - and consumes itself plus the 0x01 after it. Reading
 * either as a length would claim bytes that are not there and misalign
 * every field after it, so they have to be spelled out rather than left
 * to the default.
 *
 * The chunk lengths in the 0xFE form are plain counts, a single byte (up
 * to 255) below field version 12.1 and a variable-length ub4 from 12.1 on.
 *
 * Returns the number of bytes consumed from the tvb and, when content
 * is non-empty, a UTF-8 string allocated from pinfo->pool. */
static int get_dalc_custom(tvbuff_t *tvb, packet_info *pinfo, int offset, const char **out_str)
{
	uint8_t first = tvb_get_uint8(tvb, offset);
	if ( first == 0 || first == 255 )
	{
		if ( out_str )
			*out_str = NULL;
		return 1;
	}
	if ( first == TNS_DALC_ABSENT )
	{
		if ( out_str )
			*out_str = NULL;
		return 2;
	}
	if ( first != 254 )
	{
		if ( out_str )
			*out_str = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset + 1, first, ENC_UTF_8|ENC_NA);
		return 1 + first;
	}

	/* Chunked form: (len, bytes)+ until a zero-length chunk. */
	wmem_strbuf_t *strbuf = wmem_strbuf_new(pinfo->pool, "");
	int used = 1 + tns_chunks_len(tvb, pinfo, offset + 1, strbuf);
	if ( out_str )
		*out_str = wmem_strbuf_get_str(strbuf);
	return used;
}

/* A server's message text carries a trailing newline; a client strips it
 * before showing the error. Returns a pinfo->pool string, or NULL. */
static const char *tns_trim_message(packet_info *pinfo, const char *msg)
{
	size_t len;

	if ( !msg )
		return NULL;
	len = strlen(msg);
	while ( len > 0 && (msg[len - 1] == '\n' || msg[len - 1] == '\r' || msg[len - 1] == ' ') )
		len--;
	return wmem_strndup(pinfo->pool, msg, len);
}

/* Decode a bytes_with_length / str_with_length field: a ub4 count, and
 * a DALC carrying the value only when that count is non-zero. The count
 * is not simply a byte to step over - an empty field is the count
 * alone, so reading a DALC anyway consumes whatever follows it.
 * Returns bytes consumed; *out_str (when non-NULL) gets the string, or
 * NULL when the field is empty. */
static int get_field_with_length(tvbuff_t *tvb, packet_info *pinfo, int offset, const char **out_str)
{
	int count = 0;
	int used = get_sb4_custom(tvb, offset, &count);
	if ( out_str )
		*out_str = NULL;
	if ( count > 0 )
		used += get_dalc_custom(tvb, pinfo, offset + used, out_str);
	return used;
}

/* Render an Oracle NUMBER value as a decimal string.
 * Base-100 float: byte 0 is the biased exponent (top bit = sign, inverted
 * for negatives); the rest are base-100 mantissa groups, with a trailing
 * 0x66 terminator on negatives.
 * Returns a pinfo->pool string, or NULL if the value is not renderable. */
static const char *tns_format_number(packet_info *pinfo, const uint8_t *data, int len)
{
	if ( len <= 0 )
		return NULL;
	if ( len == 1 )
		return (data[0] == 0x80) ? "0" : NULL; /* 0x80 = zero; sentinels skipped */

	uint8_t exp_byte = data[0];
	bool is_pos = (exp_byte & 0x80) != 0;
	int exponent = is_pos ? (exp_byte & 0x7f) - 65 : ((~exp_byte) & 0x7f) - 65;

	int mant_len = len - 1;
	if ( !is_pos && mant_len > 0 && data[len - 1] == 0x66 )
		mant_len--; /* drop the negative terminator */

	/* Build the base-100 digit string (two decimal digits per group). */
	wmem_strbuf_t *digits = wmem_strbuf_new(pinfo->pool, "");
	for ( int i = 0; i < mant_len; i++ )
	{
		int pair = is_pos ? (data[1 + i] - 1) : (101 - data[1 + i]);
		if ( pair < 0 || pair > 99 )
			return NULL; /* malformed */
		wmem_strbuf_append_printf(digits, "%02d", pair);
	}
	const char *ds = wmem_strbuf_get_str(digits);
	int dlen = (int)wmem_strbuf_get_len(digits);
	int int_digits = (exponent + 1) * 2;

	wmem_strbuf_t *ip = wmem_strbuf_new(pinfo->pool, "");
	wmem_strbuf_t *fp = wmem_strbuf_new(pinfo->pool, "");
	if ( int_digits >= dlen )
	{
		wmem_strbuf_append(ip, ds);
		for ( int i = 0; i < int_digits - dlen; i++ )
			wmem_strbuf_append_c(ip, '0');
	}
	else if ( int_digits <= 0 )
	{
		wmem_strbuf_append_c(ip, '0');
		for ( int i = 0; i < -int_digits; i++ )
			wmem_strbuf_append_c(fp, '0');
		wmem_strbuf_append(fp, ds);
	}
	else
	{
		wmem_strbuf_append(ip, wmem_strndup(pinfo->pool, ds, int_digits));
		wmem_strbuf_append(fp, ds + int_digits);
	}

	/* Trim leading zeros on the integer part, trailing zeros on the fraction. */
	const char *ips = wmem_strbuf_get_str(ip);
	while ( ips[0] == '0' && ips[1] != '\0' )
		ips++;
	char *fps = wmem_strdup(pinfo->pool, wmem_strbuf_get_str(fp));
	int flen = (int)strlen(fps);
	while ( flen > 0 && fps[flen - 1] == '0' )
		fps[--flen] = '\0';

	const char *sign = is_pos ? "" : "-";
	if ( flen > 0 )
		return wmem_strdup_printf(pinfo->pool, "%s%s.%s", sign, ips, fps);
	return wmem_strdup_printf(pinfo->pool, "%s%s", sign, ips);
}

/* Render an Oracle DATE / TIMESTAMP value as an
 * ISO-ish string. 7 bytes: century+100, year+100, month, day, hour+1,
 * minute+1, second+1; 11 bytes add 4-byte big-endian nanoseconds.
 * A year before 1 - a DATE reaches back to 4712 BC, with no year 0 -
 * counts down from the same bias, so the same sum gives it negative,
 * and it is shown as the BC year it is. Returns a pinfo->pool string, or
 * NULL. */
static const char *tns_format_date(packet_info *pinfo, const uint8_t *data, int len)
{
	if ( len < 7 )
		return NULL;
	int year = (data[0] - 100) * 100 + (data[1] - 100);
	const char *era = "";
	if ( year < 0 )
	{
		year = -year;
		era = " BC";
	}
	int month = data[2], day = data[3];
	int hour = data[4] - 1, minute = data[5] - 1, second = data[6] - 1;
	if ( month < 1 || month > 12 || day < 1 || day > 31 ||
	     hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 )
		return NULL;
	if ( len >= 11 )
	{
		uint32_t nsec = ((uint32_t)data[7] << 24) | ((uint32_t)data[8] << 16) |
				((uint32_t)data[9] << 8) | data[10];
		if ( nsec > 0 )
			return wmem_strdup_printf(pinfo->pool, "%04d-%02d-%02d %02d:%02d:%02d.%09u%s",
				year, month, day, hour, minute, second, nsec, era);
	}
	return wmem_strdup_printf(pinfo->pool, "%04d-%02d-%02d %02d:%02d:%02d%s",
		year, month, day, hour, minute, second, era);
}

/* Days since 1970-01-01 of a proleptic Gregorian date, and back. */
static int64_t tns_days_from_civil(int64_t y, unsigned m, unsigned d)
{
	y -= m <= 2;
	int64_t era = (y >= 0 ? y : y - 399) / 400;
	unsigned yoe = (unsigned)(y - era * 400);
	unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	return era * 146097 + (int64_t)doe - 719468;
}

static void tns_civil_from_days(int64_t z, int64_t *y, unsigned *m, unsigned *d)
{
	z += 719468;
	int64_t era = (z >= 0 ? z : z - 146096) / 146097;
	unsigned doe = (unsigned)(z - era * 146097);
	unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	unsigned mp = (5 * doy + 2) / 153;
	*d = doy - (153 * mp + 2) / 5 + 1;
	*m = mp < 10 ? mp + 3 : mp - 9;
	*y = (int64_t)yoe + era * 400 + (*m <= 2);
}

/* Render an Oracle TIMESTAMP WITH TIME ZONE value: 13 bytes, the
 * 11-byte TIMESTAMP form holding the instant in UTC, then two zone
 * bytes. With the top bit of the first clear they are an offset, hour
 * + 20 and minute + 60, and the value is shown in local time with that
 * offset; with it set they hold a named zone's region id,
 * ((b0 & 0x7f) << 6) + (b1 >> 2), and the value is shown in UTC. A
 * server sends an OCI client the wall clock at the offset instead, and
 * says so with bit 0x40 of the hour byte.
 * Returns a pinfo->pool string, or NULL. */
static const char *tns_format_timestamp_tz(packet_info *pinfo, const uint8_t *data, int len)
{
	const char *utc;
	uint32_t nsec;
	int64_t minutes, days, year;
	unsigned month, day;
	int tz_hour, tz_min, minute_of_day;
	char sign;

	if ( len != 13 )
		return tns_format_date(pinfo, data, len);
	utc = tns_format_date(pinfo, data, 11);
	if ( !utc )
		return NULL;
	if ( data[11] & 0x80 )
		return wmem_strdup_printf(pinfo->pool, "%s UTC (time zone region %u)", utc,
			((unsigned)(data[11] & 0x7f) << 6) + (data[12] >> 2));

	/* Shift the UTC wall clock by the offset, in whole minutes, unless
	 * it is the local one already. */
	tz_hour = (data[11] & 0x3f) - 20;
	tz_min = data[12] - 60;
	days = tns_days_from_civil((data[0] - 100) * 100 + (data[1] - 100), data[2], data[3]);
	minutes = days * 1440 + (data[4] - 1) * 60 + (data[5] - 1);
	if ( !(data[11] & 0x40) )
		minutes += tz_hour * 60 + tz_min;
	days = minutes >= 0 ? minutes / 1440 : -((-minutes + 1439) / 1440);
	minute_of_day = (int)(minutes - days * 1440);
	tns_civil_from_days(days, &year, &month, &day);

	nsec = ((uint32_t)data[7] << 24) | ((uint32_t)data[8] << 16) | ((uint32_t)data[9] << 8) | data[10];
	/* The sign goes on the whole offset: -03:30 is hour -3, minute -30. */
	sign = (tz_hour < 0 || tz_min < 0) ? '-' : '+';
	if ( nsec )
		return wmem_strdup_printf(pinfo->pool, "%04" PRId64 "-%02u-%02u %02d:%02d:%02d.%09u %c%02d:%02d",
			year, month, day, minute_of_day / 60, minute_of_day % 60, data[6] - 1, nsec,
			sign, abs(tz_hour), abs(tz_min));
	return wmem_strdup_printf(pinfo->pool, "%04" PRId64 "-%02u-%02u %02d:%02d:%02d %c%02d:%02d",
		year, month, day, minute_of_day / 60, minute_of_day % 60, data[6] - 1,
		sign, abs(tz_hour), abs(tz_min));
}

/* Render an Oracle INTERVAL YEAR TO MONTH (5 bytes: years as a
 * big-endian ub4 biased by 2^31, months biased by 60) or INTERVAL DAY TO
 * SECOND (11 bytes: days as a ub4 biased by 2^31, hours, minutes and
 * seconds each biased by 60, nanoseconds as a ub4 biased by 2^31). All
 * fields carry the interval's sign. Rendered as Oracle writes an
 * interval literal: [-]Y-MM, or [-]D HH:MM:SS[.fffffffff].
 * Returns a pinfo->pool string, or NULL. */
static const char *tns_format_interval(packet_info *pinfo, uint8_t dtype, const uint8_t *data, int len)
{
	/* int64_t, so that negating INT32_MIN does not overflow */
	int64_t lead = (int64_t)(((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
		((uint32_t)data[2] << 8) | data[3]) - 0x80000000;

	if ( dtype == TNS_DATATYPE_INTERVAL_YM && len == 5 )
	{
		int months = data[4] - 60;
		bool neg = lead < 0 || months < 0;
		return wmem_strdup_printf(pinfo->pool, "%s%" PRId64 "-%02d", neg ? "-" : "",
			(lead < 0 ? -lead : lead), abs(months));
	}
	if ( dtype == TNS_DATATYPE_INTERVAL_DS && len == 11 )
	{
		int hours = data[4] - 60, minutes = data[5] - 60, seconds = data[6] - 60;
		int64_t nsec = (int64_t)(((uint32_t)data[7] << 24) | ((uint32_t)data[8] << 16) |
			((uint32_t)data[9] << 8) | data[10]) - 0x80000000;
		bool neg = lead < 0 || hours < 0 || minutes < 0 || seconds < 0 || nsec < 0;
		if ( nsec )
			return wmem_strdup_printf(pinfo->pool, "%s%" PRId64 " %02d:%02d:%02d.%09" PRId64, neg ? "-" : "",
				(lead < 0 ? -lead : lead), abs(hours), abs(minutes), abs(seconds), (nsec < 0 ? -nsec : nsec));
		return wmem_strdup_printf(pinfo->pool, "%s%" PRId64 " %02d:%02d:%02d", neg ? "-" : "",
			(lead < 0 ? -lead : lead), abs(hours), abs(minutes), abs(seconds));
	}
	return NULL;
}

/* Render an Oracle BINARY_FLOAT (4 bytes) / BINARY_DOUBLE (8 bytes) value
 * Stored in an order-preserving IEEE-754 form: if the
 * high bit is set the value was positive (clear it), else it was negative
 * (invert all bits); then read as big-endian IEEE-754. Returns a
 * pinfo->pool string, or NULL. */
static const char *tns_format_binary_float(packet_info *pinfo, const uint8_t *data, int len)
{
	char buf[G_ASCII_DTOSTR_BUF_SIZE];

	if ( len == 4 )
	{
		uint32_t u = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
			     ((uint32_t)data[2] << 8) | data[3];
		u = (u & 0x80000000u) ? (u & 0x7fffffffu) : ~u;
		float f;
		memcpy(&f, &u, 4);
		/* Locale-independent '.' decimal separator. */
		g_ascii_formatd(buf, sizeof(buf), "%g", (double)f);
		return wmem_strdup(pinfo->pool, buf);
	}
	if ( len == 8 )
	{
		uint64_t u = 0;
		for ( int i = 0; i < 8; i++ )
			u = (u << 8) | data[i];
		u = (u & UINT64_C(0x8000000000000000)) ? (u & UINT64_C(0x7fffffffffffffff)) : ~u;
		double d;
		memcpy(&d, &u, 8);
		g_ascii_formatd(buf, sizeof(buf), "%g", d);
		return wmem_strdup(pinfo->pool, buf);
	}
	return NULL;
}

/* The base-64 alphabet of Oracle's printable rowids. */
static const char tns_rowid_alphabet[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Append value to buf as `digits` base-64 characters, most significant
 * first. */
static void tns_rowid_append(wmem_strbuf_t *buf, uint32_t value, int digits)
{
	char chars[6];

	for ( int i = digits - 1; i >= 0; i-- )
	{
		chars[i] = tns_rowid_alphabet[value & 0x3f];
		value >>= 6;
	}
	wmem_strbuf_append_len(buf, chars, digits);
}

/* Render a physical rowid as the 18-character extended rowid ROWIDTOCHAR
 * prints: object, file, block and slot in 6, 3, 6 and 3 base-64 digits.
 * Returns a pinfo->pool string. */
static const char *tns_format_rowid(packet_info *pinfo, uint32_t rba, uint32_t part, uint32_t block, uint32_t slot)
{
	wmem_strbuf_t *buf = wmem_strbuf_new(pinfo->pool, "");

	tns_rowid_append(buf, rba, 6);
	tns_rowid_append(buf, part, 3);
	tns_rowid_append(buf, block, 6);
	tns_rowid_append(buf, slot, 3);
	return wmem_strbuf_get_str(buf);
}

/* Render a universal rowid. A leading type byte of 1 marks a physical
 * rowid, printed as above; anything else is a logical one - an
 * index-organized table's, carrying its primary key - printed as "*" and
 * the base-64 of the bytes after the type byte, unpadded. Returns a
 * pinfo->pool string, or NULL. */
static const char *tns_format_urowid(packet_info *pinfo, const uint8_t *data, int len)
{
	if ( len >= 13 && data[0] == 1 )
		return tns_format_rowid(pinfo,
			((uint32_t)data[1] << 24) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 8) | data[4],
			((uint32_t)data[5] << 8) | data[6],
			((uint32_t)data[7] << 24) | ((uint32_t)data[8] << 16) | ((uint32_t)data[9] << 8) | data[10],
			((uint32_t)data[11] << 8) | data[12]);
	if ( len < 2 )
		return NULL;

	wmem_strbuf_t *buf = wmem_strbuf_new(pinfo->pool, "*");
	for ( int i = 1; i < len; i += 3 )
	{
		int n = MIN(3, len - i);
		uint32_t group = (uint32_t)data[i] << 16;
		if ( n > 1 )
			group |= (uint32_t)data[i + 1] << 8;
		if ( n > 2 )
			group |= data[i + 2];
		/* n bytes give n + 1 characters */
		for ( int k = 0; k <= n; k++ )
			wmem_strbuf_append_c(buf, tns_rowid_alphabet[(group >> (18 - 6 * k)) & 0x3f]);
	}
	return wmem_strbuf_get_str(buf);
}

/* Render a VECTOR image:
 *   0xDB | version (ub1) | flags (be16) | format (ub1) | elements (be32) |
 *   [norm, 8 bytes, with flag 0x02 or 0x10] |
 *   [sparse (flag 0x20): count (be16), count x be32 index] | values
 * FLOAT32 / FLOAT64 values use the order-preserving BINARY_FLOAT /
 * BINARY_DOUBLE encoding, INT8 plain bytes, BINARY bits packed eight to a
 * byte (the element count is then a bit count). The first few values are
 * shown. Returns a pinfo->pool string, or NULL. */
static const char *tns_format_vector(packet_info *pinfo, const uint8_t *data, int len)
{
	static const char *formats[] = { NULL, NULL, "FLOAT32", "FLOAT64", "INT8", "BINARY" };
	const int shown = 16;
	uint16_t flags;
	uint8_t format;
	uint32_t count, dims;
	int pos = 9, size;
	const uint8_t *indices = NULL;
	wmem_strbuf_t *buf;

	if ( len < 9 || data[0] != 0xdb )
		return NULL;
	flags = (uint16_t)((data[2] << 8) | data[3]);
	format = data[4];
	dims = count = ((uint32_t)data[5] << 24) | ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 8) | data[8];
	if ( format < 2 || format > 5 )
		return NULL;
	if ( flags & 0x0012 )
		pos += 8;
	if ( pos > len )
		return NULL;
	if ( flags & 0x0020 )
	{
		if ( pos + 2 > len )
			return NULL;
		count = (uint32_t)((data[pos] << 8) | data[pos + 1]);
		pos += 2;
		indices = data + pos;
		if ( (uint64_t)count * 4 > (uint64_t)(len - pos) )
			return NULL;
		pos += count * 4;
	}
	else if ( format == 5 )
		count = (count + 7) / 8;
	size = format == 2 ? 4 : format == 3 ? 8 : 1;
	if ( (uint64_t)count * size > (uint64_t)(len - pos) )
		return NULL;

	buf = wmem_strbuf_new(pinfo->pool, "");
	if ( indices )
		wmem_strbuf_append_printf(buf, "sparse %s of %u dimensions: {", formats[format], dims);
	else
		wmem_strbuf_append_printf(buf, "%s[%u]: [", formats[format], dims);
	for ( uint32_t i = 0; i < count && i < (uint32_t)shown; i++ )
	{
		const uint8_t *e = data + pos + i * size;
		if ( i )
			wmem_strbuf_append(buf, ", ");
		if ( indices )
			wmem_strbuf_append_printf(buf, "%u: ", ((uint32_t)indices[4 * i] << 24)
				| ((uint32_t)indices[4 * i + 1] << 16) | ((uint32_t)indices[4 * i + 2] << 8) | indices[4 * i + 3]);
		if ( size > 1 )
			wmem_strbuf_append(buf, tns_format_binary_float(pinfo, e, size));
		else if ( format == 4 )
			wmem_strbuf_append_printf(buf, "%d", (int8_t)e[0]);
		else
			wmem_strbuf_append_printf(buf, "%u", e[0]);
	}
	if ( count > (uint32_t)shown )
		wmem_strbuf_append(buf, ", ...");
	wmem_strbuf_append_c(buf, indices ? '}' : ']');
	return wmem_strbuf_get_str(buf);
}

#define TNS_OSON_MAX_DEPTH   32
#define TNS_OSON_MAX_NODES   4096
#define TNS_OSON_MAX_TEXT    2048

/* A reader over an OSON image; every access is bounds checked, and a
 * failed one marks the reader bad instead of throwing. */
typedef struct _tns_oson_t {
	const uint8_t *data;
	uint32_t len;
	bool bad;
	uint32_t tree;          /* start of the tree segment */
	uint8_t field_id_len;   /* 1, 2 or 4 */
	bool relative;          /* container children count from the container */
	uint32_t num_names;
	const uint8_t **names;
	uint32_t *name_lens;
} tns_oson_t;

typedef struct _tns_oson_frame_t {
	bool is_object;
	uint8_t node_type;
	uint32_t count, next;
	uint32_t ids_pos, offsets_pos, container;
} tns_oson_frame_t;

static uint32_t tns_oson_uint(tns_oson_t *o, uint32_t pos, int width)
{
	uint32_t v = 0;

	if ( o->bad || pos > o->len || (uint32_t)width > o->len - pos )
	{
		o->bad = true;
		return 0;
	}
	for ( int i = 0; i < width; i++ )
		v = (v << 8) | o->data[pos + i];
	return v;
}

/* Read the field names of one segment: a hash array (hash_size bytes a
 * name), an offsets array, then the names, each behind a length of
 * len_size bytes. */
static uint32_t tns_oson_names(tns_oson_t *o, uint32_t pos, uint32_t first, uint32_t num,
	int hash_size, int off_size, uint32_t seg_size, int len_size)
{
	uint32_t offsets, seg, prod, end;

	/* The names live in [seg, seg + seg_size); require that whole range to
	 * lie within the buffer. Check for overflow; these inputs are 32-bit
	 * from packet data and so are their sums and products, but pointer
	 * widths might be 64-bit. */
	if ( ckd_mul(&prod, num, hash_size) || ckd_add(&offsets, pos, prod)
	  || ckd_mul(&prod, num, off_size) || ckd_add(&seg, offsets, prod)
	  || ckd_add(&end, seg, seg_size) || end > o->len )
	{
		o->bad = true;
		return o->len;
	}
	for ( uint32_t i = 0; i < num && !o->bad; i++ )
	{
		/* offsets + i*off_size <= seg and seg + at + len_size + n <= end
		 * <= o->len, so none of these overflow or leave the buffer. */
		uint32_t at = tns_oson_uint(o, offsets + i * off_size, off_size);
		uint32_t n;
		if ( at > seg_size || (uint32_t)len_size > seg_size - at )
		{
			o->bad = true;
			break;
		}
		n = tns_oson_uint(o, seg + at, len_size);
		if ( n > seg_size - at - len_size )
			o->bad = true;
		else
		{
			o->names[first + i] = o->data + seg + at + len_size;
			o->name_lens[first + i] = n;
		}
	}
	return end;
}

static void tns_oson_append_string(wmem_strbuf_t *buf, const uint8_t *s, uint32_t len)
{
	wmem_strbuf_append_c(buf, '"');
	for ( uint32_t i = 0; i < len; i++ )
	{
		if ( s[i] == '"' || s[i] == '\\' )
			wmem_strbuf_append_printf(buf, "\\%c", s[i]);
		else if ( s[i] < 0x20 )
			wmem_strbuf_append_printf(buf, "\\u%04x", s[i]);
		else
			wmem_strbuf_append_c(buf, s[i]);
	}
	wmem_strbuf_append_c(buf, '"');
}

/* How an OSON scalar's payload is rendered. */
typedef enum {
	TNS_OSON_STRING,
	TNS_OSON_NUMBER,
	TNS_OSON_DATETIME,
	TNS_OSON_FLOAT,
	TNS_OSON_INTERVAL,
	TNS_OSON_BYTES
} tns_oson_kind_t;

/* Render the scalar node at pos; returns false on a malformed or unknown
 * node. The tag selects the type and says where its length is: in a byte,
 * a be16 or a be32 after the tag, fixed by the type, or in the tag's low
 * bits. */
static bool tns_oson_scalar(packet_info *pinfo, tns_oson_t *o, uint32_t pos, wmem_strbuf_t *buf)
{
	uint8_t t = (uint8_t)tns_oson_uint(o, pos, 1);
	uint32_t n = 0, at = pos + 1;
	tns_oson_kind_t kind;
	const char *text = NULL;

	if ( o->bad )
		return false;
	switch ( t )
	{
		case 0x30: wmem_strbuf_append(buf, "null"); return true;
		case 0x31: wmem_strbuf_append(buf, "true"); return true;
		case 0x32: wmem_strbuf_append(buf, "false"); return true;
		case 0x33: kind = TNS_OSON_STRING; n = tns_oson_uint(o, at, 1); at += 1; break;
		case 0x37: kind = TNS_OSON_STRING; n = tns_oson_uint(o, at, 2); at += 2; break;
		case 0x38: kind = TNS_OSON_STRING; n = tns_oson_uint(o, at, 4); at += 4; break;
		case 0x34: kind = TNS_OSON_NUMBER; n = tns_oson_uint(o, at, 1); at += 1; break;
		case 0x3c: case 0x7d: kind = TNS_OSON_DATETIME; n = 7; break;
		case 0x39: kind = TNS_OSON_DATETIME; n = 11; break;
		case 0x7c: kind = TNS_OSON_DATETIME; n = 13; break;
		case 0x7f: kind = TNS_OSON_FLOAT; n = 4; break;
		case 0x36: kind = TNS_OSON_FLOAT; n = 8; break;
		case 0x3d: kind = TNS_OSON_INTERVAL; n = 5; break;
		case 0x3e: kind = TNS_OSON_INTERVAL; n = 11; break;
		case 0x7e: kind = TNS_OSON_BYTES; n = tns_oson_uint(o, at, 1); at += 1; break;
		case 0x3a: kind = TNS_OSON_BYTES; n = tns_oson_uint(o, at, 2); at += 2; break;
		case 0x3b: kind = TNS_OSON_BYTES; n = tns_oson_uint(o, at, 4); at += 4; break;
		case 0x7b:
			/* extended type: a vector, with a be32 image length */
			if ( tns_oson_uint(o, at, 1) != 0x01 )
				return false;
			n = tns_oson_uint(o, at + 1, 4);
			at += 5;
			if ( o->bad || n > o->len - at )
				return false;
			text = tns_format_vector(pinfo, o->data + at, n);
			if ( !text )
				return false;
			tns_oson_append_string(buf, (const uint8_t *)text, (uint32_t)strlen(text));
			return true;
		default:
			if ( (t & 0xf0) == 0x20 || (t & 0xf0) == 0x60 )
			{
				kind = TNS_OSON_NUMBER;
				n = (t & 0x0f) + 1u;
			}
			else if ( (t & 0xf0) == 0x40 || (t & 0xf0) == 0x50 )
			{
				kind = TNS_OSON_NUMBER;
				n = t & 0x0f;
			}
			else if ( (t & 0xe0) == 0 )
			{
				kind = TNS_OSON_STRING;
				n = t;
			}
			else
				return false;
			break;
	}
	if ( o->bad || n > o->len - at )
		return false;

	switch ( kind )
	{
		case TNS_OSON_STRING:
			tns_oson_append_string(buf, o->data + at, n);
			return true;
		case TNS_OSON_BYTES:
			wmem_strbuf_append_c(buf, '"');
			for ( uint32_t i = 0; i < n; i++ )
				wmem_strbuf_append_printf(buf, "%02x", o->data[at + i]);
			wmem_strbuf_append_c(buf, '"');
			return true;
		case TNS_OSON_NUMBER:
			text = n ? tns_format_number(pinfo, o->data + at, (int)n) : "0";
			break;
		case TNS_OSON_FLOAT:
			text = tns_format_binary_float(pinfo, o->data + at, (int)n);
			break;
		case TNS_OSON_DATETIME:
			text = t == 0x7c ? tns_format_timestamp_tz(pinfo, o->data + at, (int)n)
				: tns_format_date(pinfo, o->data + at, (int)n);
			break;
		case TNS_OSON_INTERVAL:
			text = tns_format_interval(pinfo, t == 0x3d ? TNS_DATATYPE_INTERVAL_YM : TNS_DATATYPE_INTERVAL_DS,
				o->data + at, (int)n);
			break;
	}
	if ( !text )
		return false;
	/* numbers stand bare; dates and intervals are strings in JSON */
	if ( kind == TNS_OSON_NUMBER || kind == TNS_OSON_FLOAT )
		wmem_strbuf_append(buf, text);
	else
		tns_oson_append_string(buf, (const uint8_t *)text, (uint32_t)strlen(text));
	return true;
}

/* Open the container node at pos into frame f. A container's tag says
 * whether it is an object or an array (0x40), how wide its child count is
 * (bits 0x18: one, two or four bytes), and how wide its offsets are
 * (0x20). With both count bits set, an object shares another object's
 * field ids: the donor's offset - absolute even in relative mode - takes
 * the count's place, and the donor supplies the count and ids. */
static bool tns_oson_open(tns_oson_t *o, uint32_t pos, tns_oson_frame_t *f)
{
	uint8_t t = (uint8_t)tns_oson_uint(o, pos, 1);
	int off_size = (t & 0x20) ? 4 : 2;
	uint32_t at = pos + 1;

	f->node_type = t;
	f->is_object = (t & 0x40) == 0;
	f->next = 0;
	f->container = pos - o->tree;
	switch ( t & 0x18 )
	{
		case 0x00: f->count = tns_oson_uint(o, at, 1); at += 1; break;
		case 0x08: f->count = tns_oson_uint(o, at, 2); at += 2; break;
		case 0x10: f->count = tns_oson_uint(o, at, 4); at += 4; break;
		default:
		{
			uint32_t donor = o->tree + tns_oson_uint(o, at, off_size);
			uint8_t dt = (uint8_t)tns_oson_uint(o, donor, 1);
			at += off_size;
			f->offsets_pos = at;
			switch ( dt & 0x18 )
			{
				case 0x00: f->count = tns_oson_uint(o, donor + 1, 1); f->ids_pos = donor + 2; break;
				case 0x08: f->count = tns_oson_uint(o, donor + 1, 2); f->ids_pos = donor + 3; break;
				case 0x10: f->count = tns_oson_uint(o, donor + 1, 4); f->ids_pos = donor + 5; break;
				default: return false;
			}
			return !o->bad;
		}
	}
	if ( f->is_object )
	{
		f->ids_pos = at;
		f->offsets_pos = at + o->field_id_len * f->count;
	}
	else
		f->offsets_pos = at;
	return !o->bad;
}

/* Render an OSON image as JSON text, or NULL when it is not one this
 * decoder understands. Containers are walked with an explicit stack, not
 * recursion, and the depth, the nodes visited and the text are bounded:
 * the offsets come off the wire and may point anywhere. */
static const char *tns_format_oson(packet_info *pinfo, const uint8_t *data, int len)
{
	tns_oson_t o = { data, (uint32_t)len, false, 0, 1, false, 0, NULL, NULL };
	tns_oson_frame_t stack[TNS_OSON_MAX_DEPTH];
	int depth = 0, nodes = 0;
	wmem_strbuf_t *buf;
	uint32_t pos, num_short, short_seg, num_long = 0, long_seg = 0;
	int short_off = 2, long_off = 4;
	uint16_t flags;
	uint8_t version;

	if ( len < 6 || data[0] != 0xff || data[1] != 0x4a || data[2] != 0x5a )
		return NULL;
	version = data[3];
	if ( version != 1 && version != 3 )
		return NULL;
	flags = (uint16_t)tns_oson_uint(&o, 4, 2);
	o.relative = (flags & 0x01) != 0;
	pos = 6;
	buf = wmem_strbuf_new(pinfo->pool, "");

	if ( flags & 0x10 )
	{
		/* a scalar document: the tree segment size, then the value */
		pos += (flags & 0x1000) ? 4 : 2;
		return tns_oson_scalar(pinfo, &o, pos, buf) ? wmem_strbuf_get_str(buf) : NULL;
	}

	if ( flags & 0x08 )
	{
		num_short = tns_oson_uint(&o, pos, 4);
		pos += 4;
		o.field_id_len = 4;
	}
	else if ( flags & 0x0400 )
	{
		num_short = tns_oson_uint(&o, pos, 2);
		pos += 2;
		o.field_id_len = 2;
	}
	else
	{
		num_short = tns_oson_uint(&o, pos, 1);
		pos += 1;
	}
	if ( flags & 0x0800 )
	{
		short_off = 4;
		short_seg = tns_oson_uint(&o, pos, 4);
		pos += 4;
	}
	else
	{
		short_seg = tns_oson_uint(&o, pos, 2);
		pos += 2;
	}
	/* version 3 adds a segment of field names over 255 bytes */
	if ( version == 3 )
	{
		if ( tns_oson_uint(&o, pos, 2) & 0x0100 )
			long_off = 2;
		num_long = tns_oson_uint(&o, pos + 2, 4);
		long_seg = tns_oson_uint(&o, pos + 6, 4);
		pos += 10;
	}
	pos += (flags & 0x1000) ? 4 : 2;   /* tree segment size */
	pos += 2;                          /* number of tiny nodes */
	if ( o.bad || num_short > o.len || num_long > o.len )
		return NULL;

	o.num_names = num_short + num_long;
	o.names = wmem_alloc0_array(pinfo->pool, const uint8_t *, o.num_names + 1);
	o.name_lens = wmem_alloc0_array(pinfo->pool, uint32_t, o.num_names + 1);
	if ( num_short )
		pos = tns_oson_names(&o, pos, 0, num_short, 1, short_off, short_seg, 1);
	if ( num_long )
		pos = tns_oson_names(&o, pos, num_short, num_long, 2, long_off, long_seg, 2);
	if ( o.bad )
		return NULL;
	o.tree = pos;

	/* the root node */
	if ( !(tns_oson_uint(&o, pos, 1) & 0x80) )
		return tns_oson_scalar(pinfo, &o, pos, buf) ? wmem_strbuf_get_str(buf) : NULL;
	if ( !tns_oson_open(&o, pos, &stack[0]) )
		return NULL;
	wmem_strbuf_append_c(buf, stack[0].is_object ? '{' : '[');
	depth = 1;

	while ( depth > 0 )
	{
		tns_oson_frame_t *f = &stack[depth - 1];
		uint32_t child, off;

		if ( f->next == f->count )
		{
			wmem_strbuf_append_c(buf, f->is_object ? '}' : ']');
			depth--;
			continue;
		}
		if ( ++nodes > TNS_OSON_MAX_NODES || wmem_strbuf_get_len(buf) > TNS_OSON_MAX_TEXT )
		{
			wmem_strbuf_append(buf, "...");
			return wmem_strbuf_get_str(buf);
		}
		if ( f->next > 0 )
			wmem_strbuf_append(buf, ", ");
		if ( f->is_object )
		{
			uint32_t id = tns_oson_uint(&o, f->ids_pos + f->next * o.field_id_len, o.field_id_len);
			if ( o.bad || id == 0 || id > o.num_names )
				return NULL;
			tns_oson_append_string(buf, o.names[id - 1], o.name_lens[id - 1]);
			wmem_strbuf_append(buf, ": ");
		}
		off = tns_oson_uint(&o, f->offsets_pos + f->next * ((f->node_type & 0x20) ? 4 : 2),
			(f->node_type & 0x20) ? 4 : 2);
		if ( o.relative )
			off += f->container;
		child = o.tree + off;
		f->next++;
		if ( o.bad )
			return NULL;

		if ( tns_oson_uint(&o, child, 1) & 0x80 )
		{
			if ( depth == TNS_OSON_MAX_DEPTH || !tns_oson_open(&o, child, &stack[depth]) )
				return NULL;
			wmem_strbuf_append_c(buf, stack[depth].is_object ? '{' : '[');
			depth++;
		}
		else if ( !tns_oson_scalar(pinfo, &o, child, buf) )
			return NULL;
	}
	return wmem_strbuf_get_str(buf);
}

static void vsnum_to_vstext_basecustom(char *result, uint32_t vsnum)
{
	/*
	 * Translate hex value to human readable version value, described at
	 * http://docs.oracle.com/cd/B28359_01/server.111/b28310/dba004.htm
	 * From 18c the word holds a release update's fields instead: major,
	 * update, revision, increment and extension, as python-oracledb
	 * reads them.
	 */
	if ( (vsnum >> 24) >= 18 )
	{
		snprintf(result, ITEM_LABEL_LENGTH, "%u.%u.%u.%u.%u",
			 vsnum >> 24,
			(vsnum >> 16) & 0xff,
			(vsnum >> 12) & 0xf,
			(vsnum >>  4) & 0xff,
			 vsnum & 0xf);
		return;
	}
	snprintf(result, ITEM_LABEL_LENGTH, "%d.%d.%d.%d.%d",
		 vsnum >> 24,
		(vsnum >> 20) & 0xf,
		(vsnum >> 12) & 0xff,
		(vsnum >>  8) & 0xf,
		 vsnum & 0xff);
}

/* The warning-flags byte of an error block: a PL/SQL object was created
 * with compilation errors, though the call itself succeeded. */
#define TNS_WARN_COMPILATION_ERROR  0x20

/* End-of-call status flags, carried by both TTI_OER and TTI_STA. */
#define TNS_CALL_STATUS_TXN_IN_PROGRESS  0x00000002
#define TNS_CALL_STATUS_SESS_RELEASE     0x00008000

/* Show the warning flags of an error block, and say so when the
 * compilation-warning bit is set. */
static void tns_add_warn_flags(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset)
{
	proto_item *ti = proto_tree_add_item(tree, hf_tns_data_oer_warn_flags, tvb, offset, 1, ENC_NA);
	proto_tree *wt = proto_item_add_subtree(ti, ett_tns_warn_flags);

	proto_tree_add_item(wt, hf_tns_data_oer_warn_compile, tvb, offset, 1, ENC_NA);
	if ( tvb_get_uint8(tvb, offset) & TNS_WARN_COMPILATION_ERROR )
	{
		expert_add_info(pinfo, ti, &ei_tns_data_compilation_error);
		col_append_str(pinfo->cinfo, COL_INFO, " [created with compilation errors]");
	}
}

/* Break out the flag bits of a call status item. A client reads the
 * transaction bit to decide whether closing or releasing the connection
 * owes a rollback. */
static void tns_add_call_status_flags(proto_item *ti, tvbuff_t *tvb, int start, int len, uint32_t status)
{
	proto_tree *st = proto_item_add_subtree(ti, ett_tns_call_status);
	proto_tree_add_boolean(st, hf_tns_data_call_status_txn, tvb, start, len, status);
	proto_tree_add_boolean(st, hf_tns_data_call_status_sess_release, tvb, start, len, status);
}

/* Decode an OAC (Oracle Access Column) descriptor — the type/format core
 * shared by describe columns and bind descriptors. Fields
 * use the Oracle variable-length form (get_sb4_custom). From field version
 * 12.1 the scale is a single signed byte, where 11g sends a variable-length
 * sb4 (NUMBER's default -127 as 0x81 0x7f); from 12.2 a ub4 oaccolid
 * also follows the max size. The flag byte marks an array bind, whose
 * capacity is the max number of array elements.
 * When col is not NULL it receives the type and data length.
 * Returns the new offset. */
static int dissect_tns_oac(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, tns_column_t *col)
{
	int v = 0, start;
	uint64_t u = 0, cont_flags;
	unsigned fv = tns_field_version(pinfo);
	bool fv_12_1 = fv >= TNS_FV_12_1, fv_12_2 = fv >= TNS_FV_12_2;

	if ( col )
		col->type = tvb_get_uint8(tvb, offset);
	/* type (ub1) */
	proto_tree_add_item(tree, hf_tns_data_col_type, tvb, offset, 1, ENC_BIG_ENDIAN);
	offset += 1;
	/* flag (ub1), which marks an array bind */
	if ( col )
		col->is_array = (tvb_get_uint8(tvb, offset) & TNS_BIND_ARRAY) != 0;
	offset += 1;
	/* precision (sb1) */
	proto_tree_add_item(tree, hf_tns_data_col_precision, tvb, offset, 1, ENC_BIG_ENDIAN);
	offset += 1;
	/* scale (may be negative — NUMBER default is -127) */
	start = offset;
	if ( fv_12_1 )
	{
		v = (int8_t)tvb_get_uint8(tvb, offset);
		offset += 1;
	}
	else
		offset += get_sb4_custom(tvb, offset, &v);
	proto_tree_add_int(tree, hf_tns_data_col_scale, tvb, start, offset - start, v);
	/* max data length / buffer size (ub4) */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &v);
	proto_tree_add_uint(tree, hf_tns_data_col_max_length, tvb, start, offset - start, v);
	if ( col )
		col->data_len = (uint32_t)v;
	/* max array elements (ub4) */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &v);
	if ( v > 0 )
		proto_tree_add_uint(tree, hf_tns_data_col_max_elements, tvb, start, offset - start, v);
	/* cont flags (ub8) */
	offset += get_ub8_custom(tvb, offset, &u);
	cont_flags = u;
	/* type OID (bytes_with_length, skip) */
	offset += get_field_with_length(tvb, pinfo, offset, NULL);
	/* version (ub4, skip) */
	offset += get_sb4_custom(tvb, offset, &v);
	/* charset id (ub4) */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &v);
	proto_tree_add_uint(tree, hf_tns_data_col_charset, tvb, start, offset - start, v);
	/* charset form (ub1) */
	proto_tree_add_item(tree, hf_tns_data_col_csform, tvb, offset, 1, ENC_BIG_ENDIAN);
	if ( col )
		col->csform = tvb_get_uint8(tvb, offset);
	offset += 1;
	/* max size (ub4) */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &v);
	proto_tree_add_uint(tree, hf_tns_data_col_max_size, tvb, start, offset - start, v);
	if ( col )
		col->lob_prefetch = (col->type == TNS_DATATYPE_CLOB || col->type == TNS_DATATYPE_BLOB)
			&& (cont_flags & TNS_LOB_PREFETCH_FLAG) && v > 0;
	/* oaccolid (ub4, skip) */
	if ( fv_12_2 )
		offset += get_sb4_custom(tvb, offset, &v);

	return offset;
}

/* Decode one per-column metadata block of a TTI_DCB describe (11g
 * shape): an OAC descriptor plus the nullability and naming fields.
 * When col is not NULL it receives what a row decoder needs.
 * Returns the new offset. */
static int dissect_tns_dcb_column(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, int idx, tns_column_t *col)
{
	unsigned fv = tns_field_version(pinfo);
	int start;
	proto_tree *col_tree;
	proto_item *col_item;
	int col_start = offset, v = 0;
	uint8_t col_type = tvb_get_uint8(tvb, offset);
	const char *name = NULL;

	col_tree = proto_tree_add_subtree_format(tree, tvb, offset, -1,
		ett_tns_dcb_col, &col_item, "Column %d", idx);

	offset = dissect_tns_oac(tvb, pinfo, col_tree, offset, col);

	/* nulls allowed (ub1) */
	proto_tree_add_item(col_tree, hf_tns_data_col_nulls_ok, tvb, offset, 1, ENC_BIG_ENDIAN);
	offset += 1;
	/* v7 name length (ub1, skip) */
	offset += 1;
	/* column name (str_with_length) */
	int name_start = offset;
	offset += get_field_with_length(tvb, pinfo, offset, &name);
	if ( name )
		proto_tree_add_string(col_tree, hf_tns_data_col_name, tvb, name_start, offset - name_start, name);
	/* schema name, type name (str_with_length, skip) */
	offset += get_field_with_length(tvb, pinfo, offset, NULL);
	offset += get_field_with_length(tvb, pinfo, offset, NULL);
	/* column position (ub4, skip) */
	offset += get_sb4_custom(tvb, offset, &v);
	/* uds flags (ub4) — an 11g addition; it marks a JSON column */
	if ( !tns_before_11g(pinfo) )
	{
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_uint(col_tree, hf_tns_data_col_uds_flags, tvb, start, offset - start, v);
	}
	/* 23ai: the column's SQL domain, its annotations, and a vector
	 * column's dimensions and format */
	if ( fv >= TNS_FV_23_1 )
	{
		const char *str = NULL;
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &str);
		if ( str )
			proto_tree_add_string(col_tree, hf_tns_data_col_domain_schema, tvb, start, offset - start, str);
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &str);
		if ( str )
			proto_tree_add_string(col_tree, hf_tns_data_col_domain_name, tvb, start, offset - start, str);
	}
	if ( fv >= TNS_FV_23_1_EXT_3 )
	{
		int num = 0;
		offset += get_sb4_custom(tvb, offset, &num);
		if ( num > 0 )
		{
			offset += 1;
			offset += get_sb4_custom(tvb, offset, &num);
			offset += 1;
			for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				const char *key = NULL, *value = NULL;
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, &key);
				offset += get_field_with_length(tvb, pinfo, offset, &value);
				proto_tree_add_string_format_value(col_tree, hf_tns_data_col_annotation, tvb,
					start, offset - start, key ? key : "", "%s = %s",
					key ? key : "", value ? value : "");
				offset += get_sb4_custom(tvb, offset, &v); /* flags */
			}
			offset += get_sb4_custom(tvb, offset, &v);     /* flags */
		}
	}
	if ( fv >= TNS_FV_23_4 )
	{
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_uint(col_tree, hf_tns_data_col_vector_dims, tvb, start, offset - start, v);
		proto_tree_add_item(col_tree, hf_tns_data_col_vector_format, tvb, offset, 1, ENC_NA);
		offset += 1;
		offset += 1;                                         /* vector flags */
	}

	if ( name )
		proto_item_append_text(col_item, ": %s (%s)", name,
			val_to_str_const(col_type, tns_data_types, "unknown"));
	proto_item_set_len(col_item, offset - col_start);
	return offset;
}

/* Decode a describe body - the column metadata of a result set - as a
 * TTI_DCB carries it after its preamble: a ub4 max row size, a ub4 column
 * count, a reserved byte when there are columns, the columns, and a
 * trailer. When out is not NULL it receives the columns, allocated in
 * file scope. Returns the new offset. */
static int dissect_tns_describe_body(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, tns_describe_t **out)
{
	int v = 0, num_cols = 0, nc_start;
	tns_column_t *cols = NULL;

	/* max row size (ub4, skip) */
	offset += get_sb4_custom(tvb, offset, &v);
	/* number of columns */
	nc_start = offset;
	offset += get_sb4_custom(tvb, offset, &num_cols);
	proto_tree_add_uint(tree, hf_tns_data_dcb_num_columns, tvb, nc_start, offset - nc_start, num_cols);
	/* The count comes off the wire and sizes the allocation below, so a
	 * count larger than the data left cannot be real - report it and
	 * decode no columns. */
	if ( num_cols < 0 ||
	     (unsigned)num_cols > tvb_reported_length_remaining(tvb, offset) )
	{
		proto_tree_add_expert(tree, pinfo, &ei_tns_data_count_too_large,
			tvb, nc_start, offset - nc_start);
		num_cols = 0;
	}
	if ( num_cols > 0 )
		offset += 1; /* reserved byte */

	if ( out && num_cols > 0 )
		cols = wmem_alloc0_array(wmem_file_scope(), tns_column_t, num_cols);
	for ( int i = 0; i < num_cols && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
		offset = dissect_tns_dcb_column(tvb, pinfo, tree, offset, i + 1,
			cols ? &cols[i] : NULL);
	if ( cols )
	{
		tns_describe_t *desc = wmem_new0(wmem_file_scope(), tns_describe_t);
		desc->num_cols = num_cols;
		desc->cols = cols;
		*out = desc;
	}

	/* Trailer: current date (bytes_with_length), four ub4 flags,
	 * and the query-cache key (bytes_with_length) — all skipped. The key
	 * came with the 11g result cache: a 10g describe ends after the
	 * flags. */
	offset += get_field_with_length(tvb, pinfo, offset, NULL);
	for ( int i = 0; i < 4; i++ )
		offset += get_sb4_custom(tvb, offset, &v);
	if ( !tns_before_11g(pinfo) )
		offset += get_field_with_length(tvb, pinfo, offset, NULL);
	return offset;
}

static tns_call_t *tns_answered_call(packet_info *pinfo);

/* A BFILE's locator names its file: a big-endian ub2 length and the
 * directory object's name, then a ub2 length and the file name, which end
 * the locator. They start 16 bytes into the locator as a value carries it,
 * behind its own ub2 length, and 14 bytes in in a LOB operation, which
 * sends it without that length. Finds the names in the len bytes at
 * offset, or returns false. */
static bool tns_bfile_names(tvbuff_t *tvb, int offset, int len,
		int *dir_off, int *dir_len, int *file_off, int *file_len)
{
	static const int bases[] = { 16, 14 };

	for ( unsigned i = 0; i < array_length(bases); i++ )
	{
		int b = bases[i], dl, fl;

		if ( len < b + 4 )
			continue;
		dl = tvb_get_ntohs(tvb, offset + b);
		if ( dl == 0 || b + 2 + dl + 2 > len )
			continue;
		fl = tvb_get_ntohs(tvb, offset + b + 2 + dl);
		if ( fl == 0 || b + 2 + dl + 2 + fl != len )
			continue;
		if ( !tvb_utf_8_isprint(tvb, offset + b + 2, dl)
			|| !tvb_utf_8_isprint(tvb, offset + b + 2 + dl + 2, fl) )
			continue;
		*dir_off = offset + b + 2;
		*dir_len = dl;
		*file_off = offset + b + 2 + dl + 2;
		*file_len = fl;
		return true;
	}
	return false;
}

/* Where a value is being carried, which decides the framing some types
 * use: a fetched row column, a value a client binds, or a value a server
 * returns for a bind - an OUT or IN OUT bind, or a RETURNING one. */
typedef enum {
	TNS_VALUE_FETCH,
	TNS_VALUE_PREFETCH,     /* a LOB fetched with its data, as its define asked */
	TNS_VALUE_BIND,
	TNS_VALUE_OUT
} tns_value_kind_t;

/* Decode one row/bind value by its data type, and add it as a
 * "<prefix> N (TYPE)" item under `hf`. Ordinary values are a
 * DALC blob; ROWID / UROWID / LONG / LOB / JSON / VECTOR / object carry
 * their own framings - though out of a fetch (fetch false: a bind or OUT
 * value) a ROWID or UROWID is its string and a LONG has no trailing
 * indicators. Returns the new offset. */
static int dissect_tns_value(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, uint8_t dtype, uint8_t csform, tns_value_kind_t kind, int idx, int hf, const char *prefix)
{
	int v_start = offset, disp_start = offset, v = 0;
	int is_null = 0, is_absent = 0;
	uint8_t first;
	const char *rendered = NULL;
	/* LOB metadata: size and chunk size, with where they sit */
	bool lob_meta = false;
	uint64_t lob_size = 0;
	int lob_chunk = 0, size_start = 0, size_len = 0, lchunk_start = 0, lchunk_len = 0;
	int lob_data_start = 0, lob_data_len = 0;
	int image_start = 0, image_len = 0, obj_toid_start = 0, obj_toid_len = 0;
	proto_item *ti;
	uint8_t frame = dtype;

	if ( kind != TNS_VALUE_FETCH && (dtype == TNS_DATATYPE_ROWID || dtype == TNS_DATATYPE_UROWID
		|| dtype == TNS_DATATYPE_LONG) )
		frame = TNS_DATATYPE_VARCHAR;
	else if ( kind != TNS_VALUE_FETCH && dtype == TNS_DATATYPE_LONG_RAW )
		frame = TNS_DATATYPE_RAW;

	switch ( frame )
	{
		case TNS_DATATYPE_REFCURSOR:
		{
			/* A cursor - a CURSOR(...) column, or a REF CURSOR OUT
			 * bind: a ub1 length (a fixed value, ignored), the describe
			 * of the cursor's result set inline, and the ub2 id the
			 * client drains it with. The value's length is known only
			 * once the describe is read, so read it once to size the
			 * item and again to show it. */
			proto_item *ci;
			proto_tree *ct;
			int end, cursor = 0, start;
			const tns_call_t *call = tns_answered_call(pinfo);

			if ( kind == TNS_VALUE_BIND )
			{
				/* A client's REF CURSOR bind carries no DALC but a ub4
				 * count, then that many ub4 cursor ids: none for an
				 * OUT bind, which asks the server to open one, and the
				 * id of the cursor an IN bind passes. */
				wmem_strbuf_t *ids = wmem_strbuf_new(pinfo->pool, "");
				int count = 0;

				end = offset + get_sb4_custom(tvb, offset, &count);
				for ( int i = 0; i < count; i++ )
				{
					end += get_sb4_custom(tvb, end, &cursor);
					wmem_strbuf_append_printf(ids, "%s%d", i ? ", " : "", cursor);
				}
				ci = proto_tree_add_bytes_format(tree, hf, tvb, offset, end - offset, NULL,
					"%s %d (%s): %s%s", prefix, idx,
					val_to_str_const(dtype, tns_data_types, "unknown"),
					count == 0 ? "a new cursor" : count == 1 ? "cursor " : "cursors ",
					wmem_strbuf_get_str(ids));
				ct = proto_item_add_subtree(ci, ett_tns_value);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &count);
				proto_tree_add_uint(ct, hf_tns_data_bind_cursor_count, tvb, start, offset - start, count);
				for ( int i = 0; i < count; i++ )
				{
					start = offset;
					offset += get_sb4_custom(tvb, offset, &cursor);
					proto_tree_add_uint(ct, hf_tns_cursor, tvb, start, offset - start, cursor);
				}
				return offset;
			}

			/* Rows a TTI_FETCH returns carry a cursor cut short before
			 * 23ai: the length byte and the id, with no describe. An
			 * execute's reply, and a fetch-only execute's, carry it
			 * whole. */
			if ( call && call->func == TTI_FETCH && tns_field_version(pinfo) < TNS_FV_23_1 )
			{
				start = offset;
				end = offset + 1;
				end += get_sb4_custom(tvb, end, &cursor);
				ci = proto_tree_add_bytes_format(tree, hf, tvb, start, end - start, NULL,
					"%s %d (%s): cursor %d", prefix, idx,
					val_to_str_const(dtype, tns_data_types, "unknown"), cursor);
				ct = proto_item_add_subtree(ci, ett_tns_value);
				proto_tree_add_uint(ct, hf_tns_cursor, tvb, offset + 1, end - offset - 1, cursor);
				return end;
			}

			end = dissect_tns_describe_body(tvb, pinfo, NULL, offset + 1, NULL);
			end += get_sb4_custom(tvb, end, &cursor);
			ci = proto_tree_add_bytes_format(tree, hf, tvb, offset, end - offset, NULL,
				"%s %d (%s): cursor %d", prefix, idx,
				val_to_str_const(dtype, tns_data_types, "unknown"), cursor);
			ct = proto_item_add_subtree(ci, ett_tns_value);
			offset = dissect_tns_describe_body(tvb, pinfo, ct, offset + 1, NULL);
			start = offset;
			offset += get_sb4_custom(tvb, offset, &cursor);
			proto_tree_add_uint(ct, hf_tns_cursor, tvb, start, offset - start, cursor);
			return offset;
		}

		case TNS_DATATYPE_ADT:
		{
			/* An object - or an XMLType, which is an ADT by describe - is
			 * framed the same way whether it is NULL or not:
			 *   bytes_with_length type OID | bytes_with_length OID |
			 *   bytes_with_length snapshot | ub2 version |
			 *   ub4 image length | ub2 flags | [DALC image]
			 * A NULL object has an image length of 0 and no image. */
			int toid_start = offset, img_len = 0;
			offset += get_field_with_length(tvb, pinfo, offset, NULL);
			obj_toid_start = toid_start;
			obj_toid_len = offset - toid_start;
			offset += get_field_with_length(tvb, pinfo, offset, NULL); /* OID */
			offset += get_field_with_length(tvb, pinfo, offset, NULL); /* snapshot */
			offset += get_sb4_custom(tvb, offset, &v);                  /* version */
			offset += get_sb4_custom(tvb, offset, &img_len);
			offset += get_sb4_custom(tvb, offset, &v);                  /* flags */
			if ( img_len > 0 )
			{
				image_start = offset;
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				image_len = offset - image_start;
				rendered = wmem_strdup_printf(pinfo->pool, "object, %d-byte image", img_len);
			}
			else
				rendered = "NULL object";
			break;
		}

		case TNS_DATATYPE_JSON:   /* OSON */
		case TNS_DATATYPE_VECTOR:
			/* LOB-class, but the value itself rides in the row: the LOB
			 * metadata framing with the image spliced in ahead of the
			 * locator,
			 *   ub4 locator length | ub8 image size | ub4 chunk size |
			 *   DALC image | DALC locator
			 * The locator is a placeholder. A 0x00 is NULL. A server may
			 * instead send a bare locator, as for a CLOB, and leave the
			 * image to a LOB read; that is told apart as for a CLOB.
			 *
			 * A bind sends the locator and the image behind it, and a
			 * value a server returns for a bind is the LOB block alone,
			 * as for a CLOB. */
			first = tvb_get_uint8(tvb, offset);
			if ( first == 0 )
			{
				offset += 1;
				is_null = 1;
				break;
			}
			offset += get_sb4_custom(tvb, offset, &v);
			if ( kind == TNS_VALUE_OUT )
			{
				lob_meta = true;
				size_start = offset;
				offset += get_ub8_custom(tvb, offset, &lob_size);
				size_len = offset - size_start;
				lchunk_start = offset;
				offset += get_sb4_custom(tvb, offset, &lob_chunk);
				lchunk_len = offset - lchunk_start;
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				rendered = wmem_strdup_printf(pinfo->pool, "locator, size %" PRIu64, lob_size);
				break;
			}
			if ( kind == TNS_VALUE_BIND )
			{
				/* the locator the value rides under, then the image */
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				image_start = offset;
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				image_len = offset - image_start;
			}
			else if ( v > 8 && tvb_get_uint8(tvb, offset) == v )
			{
				/* bare locator */
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				rendered = "locator only";
				break;
			}
			else
			{
				lob_meta = true;
				size_start = offset;
				offset += get_ub8_custom(tvb, offset, &lob_size);
				size_len = offset - size_start;
				lchunk_start = offset;
				offset += get_sb4_custom(tvb, offset, &lob_chunk);
				lchunk_len = offset - lchunk_start;
				image_start = offset;
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				image_len = offset - image_start;
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			}
			if ( image_len > 1 )
			{
				int img_len = 0;
				const uint8_t *img = tns_dalc_bytes(tvb, pinfo, image_start, &img_len);
				if ( img )
					rendered = dtype == TNS_DATATYPE_VECTOR ? tns_format_vector(pinfo, img, img_len)
						: tns_format_oson(pinfo, img, img_len);
				if ( rendered )
					rendered = (const char *)get_utf_8_string(pinfo->pool, (const uint8_t *)rendered, strlen(rendered));
			}
			if ( !rendered )
				rendered = wmem_strdup_printf(pinfo->pool, "%s image, %d bytes",
					dtype == TNS_DATATYPE_JSON ? "OSON" : "vector",
					lob_meta ? (int)lob_size : image_len - 1);
			break;

		case TNS_DATATYPE_ROWID:
		{
			/* a present indicator (0 / 0xff = NULL), then the object id
			 * (ub4), file number (ub2), an unused byte, block number
			 * (ub4) and slot number (ub2) */
			int rba = 0, part = 0, block = 0, slot = 0;
			first = tvb_get_uint8(tvb, offset);
			offset += 1;
			if ( first == 0 || first == 0xff )
			{
				is_null = 1;
				break;
			}
			offset += get_sb4_custom(tvb, offset, &rba);
			offset += get_sb4_custom(tvb, offset, &part);
			offset += 1;
			offset += get_sb4_custom(tvb, offset, &block);
			offset += get_sb4_custom(tvb, offset, &slot);
			rendered = tns_format_rowid(pinfo, (uint32_t)rba, (uint32_t)part, (uint32_t)block, (uint32_t)slot);
			break;
		}

		case TNS_DATATYPE_UROWID: /* ub4 num_bytes, a length echo byte, then the bytes */
			offset += get_sb4_custom(tvb, offset, &v);
			if ( v > 0 )
			{
				offset += 1;
				rendered = tns_format_urowid(pinfo, tvb_get_ptr(tvb, offset, v), v);
				offset += v;
			}
			else
				is_null = 1;
			break;

		case TNS_DATATYPE_LONG:
		case TNS_DATATYPE_LONG_RAW: /* value then two trailing ub4 length indicators */
			first = tvb_get_uint8(tvb, offset);
			if ( first == 0 )
			{
				offset += 1;
				is_null = 1;
			}
			else if ( first == 0xfe ) /* chunked */
				offset += 1 + tns_chunks_len(tvb, pinfo, offset + 1, NULL);
			else
				offset += 1 + first;
			offset += get_sb4_custom(tvb, offset, &v);
			offset += get_sb4_custom(tvb, offset, &v);
			break;

		case TNS_DATATYPE_CLOB:
		case TNS_DATATYPE_BLOB:
		case TNS_DATATYPE_BFILE:
			/* 0x00 NULL, else a ub4 locator length and the locator. A
			 * server sends CLOB / BLOB in one of two forms: with the LOB's
			 * size (ub8) and chunk size (ub4) between the two, or bare -
			 * and which one it picks for a client is not known. They are
			 * told apart by the byte after the length: the bare form's is
			 * the locator's own length prefix (or 0xFE when chunked), the
			 * metadata form's is the size's width, at most 8. A real
			 * locator is far longer than 8 bytes, so the two cannot meet.
			 * A BFILE is always bare, as is the locator a client binds;
			 * a value a server returns for a bind carries the size and
			 * chunk size from 12.1, and is bare below. */
			first = tvb_get_uint8(tvb, offset);
			if ( first == 0 )
			{
				offset += 1;
				is_null = 1;
			}
			else
			{
				offset += get_sb4_custom(tvb, offset, &v);
				if ( kind == TNS_VALUE_PREFETCH )
				{
					/* The size and chunk size, for a CLOB whether a
					 * charset follows, the charset and the form, then the
					 * data the define asked for ahead of the locator. */
					lob_meta = true;
					size_start = offset;
					offset += get_ub8_custom(tvb, offset, &lob_size);
					size_len = offset - size_start;
					lchunk_start = offset;
					offset += get_sb4_custom(tvb, offset, &lob_chunk);
					lchunk_len = offset - lchunk_start;
					if ( dtype == TNS_DATATYPE_CLOB )
					{
						int cs = 0;
						if ( tvb_get_uint8(tvb, offset++) != 0 )
							offset += get_sb4_custom(tvb, offset, &cs);
						offset += 1; /* form */
					}
					lob_data_start = offset;
					offset += get_dalc_custom(tvb, pinfo, offset, NULL);
					lob_data_len = offset - lob_data_start;
					rendered = wmem_strdup_printf(pinfo->pool, "locator, size %" PRIu64, lob_size);
				}
				else if ( dtype != TNS_DATATYPE_BFILE && v > 8 && kind != TNS_VALUE_BIND )
				{
					uint8_t next = tvb_get_uint8(tvb, offset);
					unsigned fv = tns_field_version(pinfo);
					bool out_meta = kind == TNS_VALUE_OUT && (fv == 0 || fv >= TNS_FV_12_1);
					if ( out_meta || (next <= 8 && next != v) )
					{
						lob_meta = true;
						size_start = offset;
						offset += get_ub8_custom(tvb, offset, &lob_size);
						size_len = offset - size_start;
						lchunk_start = offset;
						offset += get_sb4_custom(tvb, offset, &lob_chunk);
						lchunk_len = offset - lchunk_start;
						rendered = wmem_strdup_printf(pinfo->pool, "locator, size %" PRIu64, lob_size);
					}
				}
				int loc_start = offset, dir_off, dir_len, file_off, file_len;
				uint8_t loc_len = tvb_get_uint8(tvb, offset);
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
				if ( dtype == TNS_DATATYPE_BFILE && loc_len <= 0xfc
					&& tns_bfile_names(tvb, loc_start + 1, loc_len, &dir_off, &dir_len, &file_off, &file_len) )
					rendered = wmem_strdup_printf(pinfo->pool, "BFILENAME('%s', '%s')",
						tvb_get_string_enc(pinfo->pool, tvb, dir_off, dir_len, ENC_UTF_8),
						tvb_get_string_enc(pinfo->pool, tvb, file_off, file_len, ENC_UTF_8));
				if ( !rendered )
					rendered = "locator";
			}
			break;

		default: /* ordinary: a single DALC value */
			first = tvb_get_uint8(tvb, offset);
			offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			if ( first == 0 || first == 0xff ) /* 0xFF is the null marker */
				is_null = 1;
			else if ( first == TNS_DALC_ABSENT )
				is_absent = 1;
			else
			{
				disp_start = v_start + 1; /* show the value bytes, not the length */
				/* Render common scalar types (never chunked): NUMBER as
				 * decimal, DATE / TIMESTAMP / TIMESTAMP LTZ as a datetime. */
				if ( first != 254 && offset > disp_start )
				{
					const uint8_t *vb = tvb_get_ptr(tvb, disp_start, offset - disp_start);
					int vlen = offset - disp_start;
					/* A BINARY_INTEGER carries NUMBER bytes, not a native
					 * integer. */
					if ( dtype == TNS_DATATYPE_NUMBER || dtype == TNS_DATATYPE_INTEGER )
						rendered = tns_format_number(pinfo, vb, vlen);
					else if ( dtype == TNS_DATATYPE_DATE || dtype == TNS_DATATYPE_TIMESTAMP || dtype == TNS_DATATYPE_TIMESTAMP_LTZ )
						rendered = tns_format_date(pinfo, vb, vlen);
					else if ( dtype == TNS_DATATYPE_TIMESTAMP_TZ )
						rendered = tns_format_timestamp_tz(pinfo, vb, vlen);
					else if ( (dtype == TNS_DATATYPE_INTERVAL_YM || dtype == TNS_DATATYPE_INTERVAL_DS) && vlen >= 5 )
						rendered = tns_format_interval(pinfo, dtype, vb, vlen);
					else if ( dtype == TNS_DATATYPE_BOOLEAN )
						/* an encoded integer: 00 false, 01 01 true */
						rendered = vb[0] == 1 ? "TRUE" : "FALSE";
					else if ( dtype == TNS_DATATYPE_BINARY_FLOAT || dtype == TNS_DATATYPE_BINARY_DOUBLE )
						rendered = tns_format_binary_float(pinfo, vb, vlen);
					else if ( frame == TNS_DATATYPE_VARCHAR || dtype == TNS_DATATYPE_STRING || dtype == TNS_DATATYPE_CHAR )
						/* VARCHAR / STRING / CHAR: character data, in the
						 * session charset (ordinarily UTF-8), or UTF-16BE
						 * for the national charset form (NCHAR,
						 * NVARCHAR2) - in a column and an OUT bind alike. */
						rendered = (const char *)tvb_get_string_enc(pinfo->pool,
							tvb, disp_start, vlen,
							csform == TNS_CSFORM_NCHAR ? ENC_UTF_16|ENC_BIG_ENDIAN : ENC_UTF_8|ENC_NA);
				}
				else if ( first == 254 && (frame == TNS_DATATYPE_VARCHAR || dtype == TNS_DATATYPE_STRING
					|| dtype == TNS_DATATYPE_CHAR) )
				{
					/* Chunked character data: the chunks joined. A chunk
					 * can end inside a UTF-16 character. */
					int clen;
					const uint8_t *cb = tns_dalc_bytes(tvb, pinfo, v_start, &clen);
					if ( cb && clen > 0 )
					{
						tvbuff_t *ctvb = tvb_new_real_data(cb, clen, clen);
						rendered = (const char *)tvb_get_string_enc(pinfo->pool, ctvb, 0, clen,
							csform == TNS_CSFORM_NCHAR ? ENC_UTF_16|ENC_BIG_ENDIAN : ENC_UTF_8|ENC_NA);
						tvb_free(ctvb);
					}
				}
			}
			break;
	}

	if ( is_null )
		proto_tree_add_bytes_format(tree, hf, tvb,
			v_start, offset - v_start, NULL, "%s %d (%s): NULL", prefix, idx,
			val_to_str_const(dtype, tns_data_types, "unknown"));
	else if ( is_absent )
		proto_tree_add_bytes_format(tree, hf, tvb,
			v_start, offset - v_start, NULL, "%s %d (%s): no value", prefix, idx,
			val_to_str_const(dtype, tns_data_types, "unknown"));
	else if ( rendered )
	{
		ti = proto_tree_add_bytes_format(tree, hf, tvb,
			disp_start, offset - disp_start, NULL, "%s %d (%s): %s", prefix, idx,
			val_to_str_const(dtype, tns_data_types, "unknown"), rendered);
		if ( dtype == TNS_DATATYPE_ADT )
		{
			proto_tree *vt = proto_item_add_subtree(ti, ett_tns_value);
			/* the type OID, without its ub4 count and DALC length */
			if ( obj_toid_len > 2 )
			{
				/* get_sb4_custom() consumes two bytes for a width above 4 */
				int wb = tvb_get_uint8(tvb, obj_toid_start) & 0x7f;
				int w = (wb > 4) ? 2 : 1 + wb;
				if ( obj_toid_len - w - 1 > 0 )
					proto_tree_add_item(vt, hf_tns_data_obj_toid, tvb,
						obj_toid_start + w + 1, obj_toid_len - w - 1, ENC_NA);
			}
			if ( image_len > 1 )
			{
				bool chunked = tvb_get_uint8(tvb, image_start) == 0xfe;
				proto_tree_add_item(vt, hf_tns_data_obj_image, tvb,
					chunked ? image_start : image_start + 1, chunked ? image_len : image_len - 1, ENC_NA);
			}
		}
		if ( lob_meta )
		{
			proto_tree *vt = proto_item_add_subtree(ti, ett_tns_value);
			proto_tree_add_uint64(vt, hf_tns_data_lob_size, tvb, size_start, size_len, lob_size);
			proto_tree_add_uint(vt, hf_tns_data_lob_chunk_size, tvb, lchunk_start, lchunk_len, lob_chunk);
			/* the data fetched with a LOB, without its DALC length byte
			 * (chunked data is shown whole) */
			if ( lob_data_len > 1 )
			{
				bool chunked = tvb_get_uint8(tvb, lob_data_start) == 0xfe;
				proto_tree_add_item(vt, hf_tns_data_lob_data, tvb, chunked ? lob_data_start : lob_data_start + 1,
					chunked ? lob_data_len : lob_data_len - 1, ENC_NA);
			}
			/* the image of a prefetched JSON / VECTOR value, without its
			 * DALC length byte (chunked images are shown whole) */
			if ( image_len > 1 )
			{
				bool chunked = tvb_get_uint8(tvb, image_start) == 0xfe;
				proto_tree_add_item(vt, dtype == TNS_DATATYPE_JSON ? hf_tns_data_json_image : hf_tns_data_vector_image,
					tvb, chunked ? image_start : image_start + 1, chunked ? image_len : image_len - 1, ENC_NA);
			}
		}
	}
	else
		proto_tree_add_bytes_format(tree, hf, tvb,
			disp_start, offset - disp_start, NULL, "%s %d (%s)", prefix, idx,
			val_to_str_const(dtype, tns_data_types, "unknown"));
	return offset;
}

/* The describe a row-data message is split by: the conversation's most
 * recent one, stored per packet on the first pass so a later pass uses
 * the same. */
static tns_describe_t *tns_current_describe(packet_info *pinfo)
{
	tns_describe_t *desc;

	if ( PINFO_FD_VISITED(pinfo) )
		return (tns_describe_t *)p_get_proto_data(wmem_file_scope(), pinfo,
			proto_tns, TNS_PROTO_DATA_DESCRIBE);

	desc = tns_get_conv_info(pinfo)->last_describe;
	if ( desc && !p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_DESCRIBE) )
		p_add_proto_data(wmem_file_scope(), pinfo, proto_tns,
			TNS_PROTO_DATA_DESCRIBE, desc);
	return desc;
}

/* Count the RETURNING ... INTO binds of a statement: the placeholders
 * after INTO, in a DML statement that has RETURNING ... INTO. Each
 * placeholder is a bind of its own, and those after INTO come last. A
 * PL/SQL block is never this form - a RETURNING INTO inside one is its
 * own PL/SQL, and its target an ordinary OUT bind. String literals and
 * comments are skipped. */
static unsigned tns_count_return_binds(const char *sql)
{
	const char *p = sql;
	bool first_word = true, returning = false, into = false;
	unsigned n = 0;

	while ( *p )
	{
		if ( *p == '\'' )
		{
			for ( p++; *p && *p != '\''; p++ )
				;
			if ( *p )
				p++;
		}
		else if ( p[0] == '-' && p[1] == '-' )
		{
			while ( *p && *p != '\n' )
				p++;
		}
		else if ( p[0] == '/' && p[1] == '*' )
		{
			const char *end = strstr(p + 2, "*/");
			p = end ? end + 2 : p + strlen(p);
		}
		else if ( g_ascii_isalpha(*p) )
		{
			const char *w = p;
			size_t len;
			while ( g_ascii_isalnum(*p) || *p == '_' || *p == '$' || *p == '#' )
				p++;
			len = p - w;
			if ( first_word )
			{
				first_word = false;
				if ( !((len == 6 && (g_ascii_strncasecmp(w, "INSERT", 6) == 0
						|| g_ascii_strncasecmp(w, "UPDATE", 6) == 0
						|| g_ascii_strncasecmp(w, "DELETE", 6) == 0))
					|| (len == 5 && g_ascii_strncasecmp(w, "MERGE", 5) == 0)) )
					return 0;
			}
			else if ( !returning && len == 9 && g_ascii_strncasecmp(w, "RETURNING", 9) == 0 )
				returning = true;
			else if ( returning && !into && len == 4 && g_ascii_strncasecmp(w, "INTO", 4) == 0 )
				into = true;
		}
		else if ( *p == ':' && into && (g_ascii_isalnum(p[1]) || p[1] == '_' || p[1] == '"') )
		{
			n++;
			for ( p++; g_ascii_isalnum(*p) || *p == '_' || *p == '"'; p++ )
				;
		}
		else
			p++;
	}
	return n;
}

/* Look up the bind types remembered for a cursor, for an execute that
 * sends its values without descriptors. Stashed per packet on the first
 * pass, so a later pass gets the same answer. */
static tns_binds_t *tns_lookup_cursor_binds(packet_info *pinfo, uint32_t cursor)
{
	if ( PINFO_FD_VISITED(pinfo) )
		return (tns_binds_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_BINDS);

	tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
	tns_binds_t *binds = (tns_binds_t *)wmem_map_lookup(tns_info->cursor_binds, GUINT_TO_POINTER(cursor));
	/* One entry per frame: a TCP segment can hold many messages, and the
	 * frame's proto data is a list. */
	if ( binds && !p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_BINDS) )
		p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_BINDS, binds);
	return binds;
}

/* Whether a bind is LONG-class: a LONG or LONG RAW whose buffer exceeds
 * the longest string a server takes in place. */
static bool tns_is_long_bind(const tns_column_t *col)
{
	return (col->type == TNS_DATATYPE_LONG || col->type == TNS_DATATYPE_LONG_RAW)
		&& col->data_len > 4000;
}

/* Decode one bind's value in a bind row or an OUT reply, framed as out of
 * a fetch. An array bind's value is a ub4 element count and that many
 * elements. In an OUT reply each value - each element of an array - is
 * followed by its sb4 return code. Returns the new offset. */
/* After each value a server returns for a bind - an OUT bind or a
 * RETURNING one, never a fetched column - comes an sb4 with the value's
 * actual length: 0 when it fitted, -1 when it is NULL, and otherwise the
 * length the value had before the server cut it to the size the client
 * declared. Only a value that arrived as plain bytes can have been cut -
 * VARCHAR2, CHAR or RAW; the others are fixed width or carry framing of
 * their own. value_start is where the value began. Returns the new
 * offset. */
static int dissect_tns_actual_length(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
		int value_start, uint8_t dtype)
{
	int actual = 0, start = offset, got = 0;
	proto_item *ti;

	offset += get_sb4_custom(tvb, offset, &actual);
	ti = proto_tree_add_int(tree, hf_tns_data_bind_actual_len, tvb, start, offset - start, actual);
	if ( actual == -1 )
		proto_item_append_text(ti, " (NULL)");
	else if ( actual > 0 && (dtype == TNS_DATATYPE_VARCHAR || dtype == TNS_DATATYPE_CHAR
		|| dtype == TNS_DATATYPE_RAW || dtype == TNS_DATATYPE_LONG || dtype == TNS_DATATYPE_LONG_RAW) )
	{
		/* A server may echo the length of a value that fitted, so the
		 * value is cut only when it had more than arrived. */
		tns_dalc_bytes(tvb, pinfo, value_start, &got);
		if ( actual > got )
		{
			proto_item_append_text(ti, " (truncated to %d)", got);
			expert_add_info_format(pinfo, ti, &ei_tns_data_value_truncated,
				"The value was cut to %d of its %d", got, actual);
			col_append_str(pinfo->cinfo, COL_INFO, " [truncated]");
		}
	}
	return offset;
}

static int dissect_tns_bind_value(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, const tns_column_t *col, int idx, bool out)
{
	int num = 1, start;

	if ( col->is_array )
	{
		start = offset;
		offset += get_sb4_custom(tvb, offset, &num);
		proto_tree_add_uint(tree, hf_tns_data_bind_num_elements, tvb, start, offset - start, num);
	}
	for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
	{
		start = offset;
		offset = dissect_tns_value(tvb, pinfo, tree, offset, col->type, col->csform,
			out ? TNS_VALUE_OUT : TNS_VALUE_BIND, idx, hf_tns_data_bind_value, "Bind");
		if ( out )
			offset = dissect_tns_actual_length(tvb, pinfo, tree, offset, start, col->type);
	}
	return offset;
}

/* Decode the TTI_RXD value rows of a bind section - one row per
 * execution - with each value typed by cols[]. Returns the new offset. */
static int dissect_tns_bind_rows(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, const tns_column_t *cols, uint32_t count, bool plsql, const uint8_t *dirs)
{
	int rownum = 0;

	while ( tvb_reported_length_remaining(tvb, offset) > 0
		&& tvb_get_uint8(tvb, offset) == SQLNET_ROW_TRANSF_DATA )
	{
		proto_tree *row_tree;
		proto_item *row_item;
		int r_start = offset;

		offset += 1; /* TTI_RXD token */
		row_tree = proto_tree_add_subtree_format(tree, tvb, offset, -1,
			ett_tns_bind_row, &row_item, "Row %d", ++rownum);
		/* In a SQL statement a LONG-class value - one too long for a
		 * string, sent as LONG or LONG RAW - rides after all the others;
		 * a PL/SQL block takes its values in bind order. */
		for ( int pass = 0; pass < 2; pass++ )
			for ( uint32_t i = 0; i < count
				&& tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				bool late = !plsql && tns_is_long_bind(&cols[i]);
				/* a re-executed block sends no value for an OUT bind */
				if ( dirs && dirs[i] == TNS_BIND_DIR_OUTPUT )
					continue;
				if ( late == (pass == 1) )
					offset = dissect_tns_bind_value(tvb, pinfo, row_tree, offset, &cols[i], i + 1, false);
			}
		proto_item_set_len(row_item, offset - r_start);
	}
	return offset;
}

/* Whether an OCI client sends a bind's value behind the others in the
 * value row: a char or RAW bind whose buffer is wider than 4000 bytes, as
 * a thin client sends a LONG-class one. */
static bool tns_oci_bind_rides_last(const tns_column_t *col)
{
	return (col->type == TNS_DATATYPE_VARCHAR || col->type == TNS_DATATYPE_CHAR
		|| col->type == TNS_DATATYPE_RAW) && col->data_len > 4000;
}

/* Whether an OCI client sends a bind's value as the value decoder reads
 * it. A LOB's, an object's and a REF CURSOR's come in forms of their
 * own. */
static bool tns_oci_bind_is_plain(uint8_t type)
{
	switch ( type )
	{
		case TNS_DATATYPE_VARCHAR:
		case TNS_DATATYPE_NUMBER:
		case TNS_DATATYPE_DATE:
		case TNS_DATATYPE_RAW:
		case TNS_DATATYPE_CHAR:
		case TNS_DATATYPE_BINARY_FLOAT:
		case TNS_DATATYPE_BINARY_DOUBLE:
		case TNS_DATATYPE_TIMESTAMP:
		case TNS_DATATYPE_TIMESTAMP_TZ:
			return true;
		default:
			return false;
	}
}

/* Decode an OCI client's bind descriptor: the thin OAC's fields at fixed
 * width, little-endian, with OCI's own parts - a lead byte (01 for a
 * scalar, 00 for an object), from 12c four zero bytes before the
 * continuation flags and four before the charset, and for a scalar six
 * zero bytes after the version, one after the form and a ub4 column id
 * after the max characters. A scalar's descriptor is 41 bytes before 12c
 * and 49 from it. The lengths are the client's buffer: three bytes a
 * character for the database charset, two for NCHAR. *repeat is set when
 * the flags mark a name that occurs again. A describe column carries the
 * same fields, whose flags mean other things; it passes a NULL repeat.
 * Returns the new offset. */
static int dissect_tns_oci_oac(tvbuff_t *tvb, proto_tree *tree, int offset, bool band_12c, tns_column_t *col, bool *repeat)
{
	uint32_t v;
	bool plain;

	/* lead byte */
	offset += 1;
	col->type = tvb_get_uint8(tvb, offset);
	plain = col->type != TNS_DATATYPE_ADT;
	proto_tree_add_item(tree, hf_tns_data_col_type, tvb, offset, 1, ENC_NA);
	offset += 1;
	if ( repeat )
	{
		*repeat = (tvb_get_uint8(tvb, offset) & TNS_OCI_BIND_REPEAT) != 0;
		proto_tree_add_bitmask(tree, tvb, offset, hf_tns_data_bind_oci_flags,
			ett_tns_bind_oci_flags, tns_bind_oci_flags, ENC_NA);
	}
	offset += 1;
	proto_tree_add_item(tree, hf_tns_data_col_precision, tvb, offset, 1, ENC_NA);
	offset += 1;
	proto_tree_add_int(tree, hf_tns_data_col_scale, tvb, offset, 1, (int8_t)tvb_get_uint8(tvb, offset));
	offset += 1;
	proto_tree_add_item_ret_uint(tree, hf_tns_data_col_max_length, tvb, offset, 4, ENC_LITTLE_ENDIAN, &col->data_len);
	offset += 4;
	v = tvb_get_letohl(tvb, offset);
	if ( v > 0 )
		proto_tree_add_uint(tree, hf_tns_data_col_max_elements, tvb, offset, 4, v);
	offset += 4;
	if ( band_12c )
		offset += 4;
	/* continuation flags */
	offset += 4;
	/* the type OID: a ub4 length, then, when not empty, a ub1 length
	 * and the id */
	v = tvb_get_letohl(tvb, offset);
	offset += 4;
	if ( v > 0 )
		offset += 1 + tvb_get_uint8(tvb, offset);
	/* version */
	offset += 2;
	if ( plain )
		offset += 6;
	if ( band_12c )
		offset += 4;
	proto_tree_add_item(tree, hf_tns_data_col_charset, tvb, offset, 2, ENC_LITTLE_ENDIAN);
	offset += 2;
	col->csform = tvb_get_uint8(tvb, offset);
	proto_tree_add_item(tree, hf_tns_data_col_csform, tvb, offset, 1, ENC_NA);
	offset += 1;
	if ( plain )
		offset += 1;
	/* max characters */
	proto_tree_add_item(tree, hf_tns_data_col_max_size, tvb, offset, 4, ENC_LITTLE_ENDIAN);
	offset += 4;
	/* column id */
	if ( plain )
		offset += 4;
	return offset;
}

/* Decode a describe body as a server sends it to an OCI client, as a
 * REF CURSOR OUT value and an implicit result carry it: thin's fields at
 * fixed width, little-endian. A ub4 max row size and column count, then
 * per column a marker byte (nonzero on the first, as thin's reserved
 * byte), a bind descriptor's fields - at the 12c band when band_12c - the
 * nullability, the name's lengths and the name, the type's schema and
 * name - each a ub4 length and, when not empty, a ub1 length and the
 * text - from 11.2 the uds flags, and a reserved byte. The trailer: a
 * byte, the describe time as a ub4 length and a ub1-length value, four
 * flag words and, from 11.2, the query key's length. Returns the new
 * offset. */
static int dissect_tns_oci_describe_body(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
		bool band_12c, bool fv_11_2)
{
	uint32_t num_cols, v;

	/* max row size */
	offset += 4;
	proto_tree_add_item_ret_uint(tree, hf_tns_data_dcb_num_columns, tvb, offset, 4, ENC_LITTLE_ENDIAN, &num_cols);
	offset += 4;
	for ( uint32_t i = 0; i < num_cols && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
	{
		proto_tree *col_tree;
		proto_item *col_item;
		tns_column_t col = { 0 };
		int col_start = offset;
		const char *name;
		uint8_t len;

		col_tree = proto_tree_add_subtree_format(tree, tvb, offset, -1,
			ett_tns_dcb_col, &col_item, "Column %u", i + 1);
		/* marker */
		offset += 1;
		offset = dissect_tns_oci_oac(tvb, col_tree, offset, band_12c, &col, NULL);
		proto_tree_add_item(col_tree, hf_tns_data_col_nulls_ok, tvb, offset, 1, ENC_NA);
		offset += 1;
		/* the name's v7 length and its length in characters */
		offset += 1 + 4;
		len = tvb_get_uint8(tvb, offset);
		name = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset + 1, len, ENC_UTF_8|ENC_NA);
		proto_tree_add_string(col_tree, hf_tns_data_col_name, tvb, offset, 1 + len, name);
		offset += 1 + len;
		for ( int k = 0; k < 2; k++ )
		{
			v = tvb_get_letohl(tvb, offset);
			offset += 4;
			if ( v > 0 )
				offset += 1 + tvb_get_uint8(tvb, offset);
		}
		if ( fv_11_2 )
		{
			proto_tree_add_item(col_tree, hf_tns_data_col_uds_flags, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			offset += 4;
		}
		/* reserved */
		offset += 1;
		proto_item_append_text(col_item, ": %s (%s)", name,
			val_to_str_const(col.type, tns_data_types, "unknown"));
		proto_item_set_len(col_item, offset - col_start);
	}
	/* The trailer: a byte that closes the column array, so a cursor
	 * left unopened or closed, with no columns, has none; then the
	 * describe time as a ub4 length and the value. */
	if ( num_cols > 0 )
		offset += 1;
	offset += 4;
	offset += 1 + tvb_get_uint8(tvb, offset);
	offset += 4 * 4;
	if ( fv_11_2 )
		offset += 4;
	return offset;
}

/* Show the al8i4 array of an OCI client's execute: count ub4 LE words.
 * Slot 1 is the execution count, or for a query the rows to fetch with
 * the execute; slot 7 the statement type; slots 9 to 11 the execute
 * flags and, for a scrollable cursor, the fetch orientation and the row
 * it asks for. */
static void dissect_tns_oci_al8i4(tvbuff_t *tvb, proto_tree *tree, int offset, uint32_t count)
{
	proto_tree *i4_tree;
	uint32_t stmt_type;

	if ( count < 12 || !tvb_bytes_exist(tvb, offset, 4 * count) )
		return;
	i4_tree = proto_tree_add_subtree(tree, tvb, offset, 4 * count, ett_tns_all8_i4, NULL,
		"Execute Arguments (al8i4)");
	stmt_type = tvb_get_letohl(tvb, offset + 4 * 7);
	proto_tree_add_item(i4_tree, stmt_type == 1 ? hf_tns_data_all8_prefetch : hf_tns_data_all8_iterations,
		tvb, offset + 4 * 1, 4, ENC_LITTLE_ENDIAN);
	proto_tree_add_item(i4_tree, hf_tns_data_all8_oci_stmt_type, tvb, offset + 4 * 7, 4, ENC_LITTLE_ENDIAN);
	proto_tree_add_bitmask(i4_tree, tvb, offset + 4 * 9, hf_tns_data_all8_exec_flags,
		ett_tns_all8_exec_flags, tns_all8_exec_flags, ENC_LITTLE_ENDIAN);
	proto_tree_add_item(i4_tree, hf_tns_data_all8_fetch_orientation, tvb, offset + 4 * 10, 4, ENC_LITTLE_ENDIAN);
	proto_tree_add_item(i4_tree, hf_tns_data_all8_fetch_pos, tvb, offset + 4 * 11, 4, ENC_LITTLE_ENDIAN);
}

/* Decode the TTI_RXD value row of an OCI client's execute. The values
 * ride in descriptor order, except that a repeated name sends none and a
 * wide char or RAW bind rides last. A chunked value's chunk lengths are
 * one byte to a server before 12.1; past that their width follows a
 * capability, not the field version, so the row stops being read there.
 * Returns the new offset. */
static int dissect_tns_oci_bind_row(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
		const tns_column_t *cols, const bool *repeat, uint32_t count)
{
	proto_tree *row_tree;
	proto_item *row_item;
	int r_start = offset;
	bool stop = false;

	offset += 1; /* TTI_RXD token */
	row_tree = proto_tree_add_subtree(tree, tvb, r_start, -1, ett_tns_bind_row, &row_item, "Row 1");
	for ( int pass = 0; pass < 2 && !stop; pass++ )
		for ( uint32_t i = 0; i < count && !stop; i++ )
		{
			if ( repeat[i] || tns_oci_bind_rides_last(&cols[i]) != (pass == 1) )
				continue;
			if ( tvb_reported_length_remaining(tvb, offset) <= 0
				|| (tvb_get_uint8(tvb, offset) == 0xfe && tns_field_version(pinfo) >= TNS_FV_12_1) )
				stop = true;
			else if ( cols[i].type == TNS_DATATYPE_REFCURSOR )
			{
				/* a REF CURSOR: a ub1 length and the ub4 id of the
				 * cursor; 0 asks the server to open one */
				proto_item *ci;
				uint32_t cursor;

				if ( tvb_get_uint8(tvb, offset) != 4 || !tvb_bytes_exist(tvb, offset, 5) )
				{
					stop = true;
					continue;
				}
				cursor = tvb_get_letohl(tvb, offset + 1);
				if ( cursor )
					ci = proto_tree_add_bytes_format(row_tree, hf_tns_data_bind_value, tvb, offset, 5, NULL,
						"Bind %u (REFCURSOR): cursor %u", i + 1, cursor);
				else
					ci = proto_tree_add_bytes_format(row_tree, hf_tns_data_bind_value, tvb, offset, 5, NULL,
						"Bind %u (REFCURSOR): a new cursor", i + 1);
				proto_tree_add_item(proto_item_add_subtree(ci, ett_tns_value), hf_tns_cursor, tvb,
					offset + 1, 4, ENC_LITTLE_ENDIAN);
				offset += 5;
			}
			else
				offset = dissect_tns_bind_value(tvb, pinfo, row_tree, offset, &cols[i], i + 1, false);
		}
	proto_item_set_len(row_item, offset - r_start);
	return offset;
}

/* Remember the call a request makes, so the response can be read in its
 * light. Returns the record to fill in, or NULL on a later pass. */
static tns_call_t *tns_remember_call(packet_info *pinfo, uint8_t func)
{
	if ( PINFO_FD_VISITED(pinfo) )
		return NULL;

	tns_call_t *call = wmem_new0(wmem_file_scope(), tns_call_t);
	call->func = func;
	tns_get_conv_info(pinfo)->last_call = call;
	return call;
}

/* The call a response packet answers, or NULL if none was seen. */
static tns_call_t *tns_answered_call(packet_info *pinfo)
{
	if ( PINFO_FD_VISITED(pinfo) )
		return (tns_call_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_CALL);

	tns_call_t *call = tns_get_conv_info(pinfo)->last_call;
	/* One entry per frame, not per message. */
	if ( call && !p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_CALL) )
		p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_CALL, call);
	return call;
}

/* The form an authentication, Advanced Queuing or two-phase commit call
 * or reply is written in. A thin client writes its integers and pointers
 * as TTC's variable-width fields. An OCI client writes them at fixed
 * widths, little-endian, a pointer as 8 bytes, and a string's bytes always
 * behind a length byte; in the wide form some of its counts are ub8s: five
 * of a dequeue's lengths to 11.2, a two-phase commit call's operation, and
 * an authentication call's number of pairs. Measured from OCI 11.2 with
 * Oracle 10.2.0.5 and 11.2.0.2. */
typedef struct {
	bool native;
	bool wide;
} tns_aq_form_t;

static const tns_aq_form_t tns_aq_thin = { false, false };

static bool tns_is_oci(packet_info *pinfo);

/* Read an integer of an AQ or two-phase commit call or reply: thin's variable-width one, or
 * the native form's little-endian one of size bytes. Advances *offset
 * and returns the value. */
static int tns_aq_int(tvbuff_t *tvb, int *offset, const tns_aq_form_t *form, int size)
{
	int v = 0;

	if ( !form->native )
		*offset += get_sb4_custom(tvb, *offset, &v);
	else
	{
		if ( size == 2 )
			v = tvb_get_letohs(tvb, *offset);
		else if ( size == 8 )
			v = (int)tvb_get_letoh64(tvb, *offset);
		else
			v = (int)tvb_get_letohl(tvb, *offset);
		*offset += size;
	}
	return v;
}

/* Read one of the counts the wide form writes as a ub8. Advances *offset
 * and returns the value. */
static int tns_aq_len(tvbuff_t *tvb, int *offset, const tns_aq_form_t *form)
{
	return tns_aq_int(tvb, offset, form, form->wide ? 8 : 4);
}

/* Read a pointer of an AQ or two-phase commit call: thin's byte, or the native form's 8
 * bytes. Advances *offset and returns whether it is set. */
static bool tns_aq_ptr(tvbuff_t *tvb, int *offset, const tns_aq_form_t *form)
{
	bool set;

	if ( form->native )
	{
		set = tvb_get_letoh64(tvb, *offset) != 0;
		*offset += 8;
	}
	else
	{
		set = tvb_get_uint8(tvb, *offset) != 0;
		*offset += 1;
	}
	return set;
}

/* Read a string of an AQ message: a count and, when it is not zero, the
 * string behind its own length, as get_field_with_length() reads one.
 * Returns bytes consumed; *out_str (when non-NULL) gets the string, or
 * NULL when the field is empty. */
static int tns_aq_string(tvbuff_t *tvb, packet_info *pinfo, int offset, const tns_aq_form_t *form,
		const char **out_str)
{
	int start = offset;
	int count = tns_aq_int(tvb, &offset, form, 4);

	if ( out_str )
		*out_str = NULL;
	if ( count > 0 )
		offset += get_dalc_custom(tvb, pinfo, offset, out_str);
	return offset - start;
}

/* Decode num key/value pairs: each a ub2 text length and text, a ub2
 * binary length and bytes, and a ub2 keyword number saying which session
 * attribute the value is for. In the native form of an AQ message the
 * lengths are ub4s and the keyword a ub2, at fixed widths. Returns the
 * new offset. */
static int dissect_tns_kv_pairs(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, int num,
		bool native)
{
	const tns_aq_form_t form = { native, false };

	for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
	{
		proto_tree *kv_tree;
		proto_item *kv_item;
		const char *text = NULL;
		int kv_start = offset, len = 0, keyword = 0, start;

		kv_tree = proto_tree_add_subtree_format(tree, tvb, offset, -1, ett_tns_kv,
			&kv_item, "Key/Value Pair %d", i + 1);
		len = tns_aq_int(tvb, &offset, &form, 4);
		if ( len > 0 )
		{
			start = offset;
			offset += get_dalc_custom(tvb, pinfo, offset, &text);
			proto_tree_add_string(kv_tree, hf_tns_data_kv_text, tvb, start, offset - start, text);
		}
		len = tns_aq_int(tvb, &offset, &form, 4);
		if ( len > 0 )
		{
			start = offset;
			offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			proto_tree_add_item(kv_tree, hf_tns_data_kv_binary, tvb, start + 1, offset - start - 1, ENC_NA);
		}
		start = offset;
		keyword = tns_aq_int(tvb, &offset, &form, 2);
		proto_tree_add_uint(kv_tree, hf_tns_data_kv_keyword, tvb, start, offset - start, keyword);
		proto_item_append_text(kv_item, ": %s", val_to_str(pinfo->pool, keyword, tns_kv_keywords, "keyword %u"));
		if ( text )
			proto_item_append_text(kv_item, " = %s", text);
		proto_item_set_len(kv_item, offset - kv_start);
	}
	return offset;
}

/* Decode the return-parameters block (TTI_RPA) that answers an execute,
 * ahead of its closing status. With DML_ROWCOUNTS requested it ends with
 * the rows each iteration of an array DML affected. Returns the new
 * offset. */
static int dissect_tns_return_params(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, bool rowcounts)
{
	proto_tree *rpa_tree;
	proto_item *rpa_item;
	int rpa_start = offset, num = 0, len = 0, start;

	rpa_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_tns_rpa, &rpa_item, "Return Parameters");

	/* al8o4l: a count of ub4 words */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &num);
	proto_tree_add_uint(rpa_tree, hf_tns_data_rpa_num_al8o4, tvb, start, offset - start, num);
	for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
	{
		int v = 0;
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_uint(rpa_tree, hf_tns_data_rpa_al8o4, tvb, start, offset - start, v);
	}
	/* al8txl: a byte count and the bytes */
	offset += get_sb4_custom(tvb, offset, &len);
	if ( len > 0 )
	{
		proto_tree_add_item(rpa_tree, hf_tns_data_rpa_al8txl, tvb, offset, len, ENC_NA);
		offset += len;
	}
	/* key/value pairs: a changed session attribute is reported here */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &num);
	proto_tree_add_uint(rpa_tree, hf_tns_data_rpa_num_kv, tvb, start, offset - start, num);
	offset = dissect_tns_kv_pairs(tvb, pinfo, rpa_tree, offset, num, false);
	/* registration: a byte count and the bytes */
	offset += get_sb4_custom(tvb, offset, &len);
	if ( len > 0 )
	{
		proto_tree_add_item(rpa_tree, hf_tns_data_rpa_registration, tvb, offset, len, ENC_NA);
		offset += len;
	}
	/* per-iteration row counts, when the execute asked for them */
	if ( rowcounts )
	{
		start = offset;
		offset += get_sb4_custom(tvb, offset, &num);
		proto_tree_add_uint(rpa_tree, hf_tns_data_rpa_num_rowcounts, tvb, start, offset - start, num);
		for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
		{
			uint64_t rows = 0;
			start = offset;
			offset += get_ub8_custom(tvb, offset, &rows);
			proto_tree_add_uint64(rpa_tree, hf_tns_data_rpa_dml_rowcount, tvb, start, offset - start, rows);
		}
	}
	proto_item_set_len(rpa_item, offset - rpa_start);
	return offset;
}

/* Decode the return parameters a server sends an OCI client ahead of an
 * execute's status: thin's block at fixed widths. A ub2 count of ub4
 * words, the third the statement's cursor; a ub2 length and the
 * transaction id; a ub2 count of the session settings the statement
 * changed, each a ub4 length and the key, a ub4 length and the value,
 * and a ub2 keyword number; then a ub4 registration. Returns the new
 * offset, or -1 when the block does not fit. */
static int dissect_tns_oci_return_params(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset)
{
	proto_tree *rpa_tree;
	proto_item *rpa_item;
	int rpa_start = offset;
	uint32_t num, len;

	if ( !tvb_bytes_exist(tvb, offset, 2) )
		return -1;
	num = tvb_get_letohs(tvb, offset);
	if ( !tvb_bytes_exist(tvb, offset + 2, num * 4 + 2) )
		return -1;
	rpa_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_tns_rpa, &rpa_item, "Return Parameters");
	proto_tree_add_uint(rpa_tree, hf_tns_data_rpa_num_al8o4, tvb, offset, 2, num);
	offset += 2;
	for ( uint32_t i = 0; i < num; i++ )
	{
		proto_tree_add_item(rpa_tree, i == 2 ? hf_tns_cursor : hf_tns_data_rpa_al8o4, tvb, offset, 4, ENC_LITTLE_ENDIAN);
		offset += 4;
	}
	len = tvb_get_letohs(tvb, offset);
	offset += 2;
	if ( len > 0 )
	{
		proto_tree_add_item(rpa_tree, hf_tns_data_rpa_al8txl, tvb, offset, len, ENC_NA);
		offset += len;
	}
	proto_tree_add_item_ret_uint(rpa_tree, hf_tns_data_rpa_num_kv, tvb, offset, 2, ENC_LITTLE_ENDIAN, &num);
	offset += 2;
	for ( uint32_t i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
	{
		proto_tree *kv_tree;
		proto_item *kv_item;
		const char *text = NULL;
		int kv_start = offset, start;
		uint32_t keyword;

		kv_tree = proto_tree_add_subtree_format(rpa_tree, tvb, offset, -1, ett_tns_kv,
			&kv_item, "Key/Value Pair %u", i + 1);
		len = tvb_get_letohl(tvb, offset);
		offset += 4;
		if ( len > 0 )
		{
			start = offset;
			offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			proto_tree_add_item(kv_tree, hf_tns_data_kv_binary, tvb, start + 1, offset - start - 1, ENC_NA);
		}
		len = tvb_get_letohl(tvb, offset);
		offset += 4;
		if ( len > 0 )
		{
			start = offset;
			offset += get_dalc_custom(tvb, pinfo, offset, &text);
			proto_tree_add_string(kv_tree, hf_tns_data_kv_text, tvb, start, offset - start, text);
		}
		proto_tree_add_item_ret_uint(kv_tree, hf_tns_data_kv_keyword, tvb, offset, 2, ENC_LITTLE_ENDIAN, &keyword);
		offset += 2;
		proto_item_append_text(kv_item, ": %s", val_to_str(pinfo->pool, keyword, tns_kv_keywords, "keyword %u"));
		if ( text )
			proto_item_append_text(kv_item, " = %s", text);
		proto_item_set_len(kv_item, offset - kv_start);
	}
	/* the registration */
	offset += 4;
	proto_item_set_len(rpa_item, offset - rpa_start);
	return offset;
}

/* From field version 23.1 ext 1 a call or piggyback header carries a ub8
 * token after its sequence number, which the reply echoes in a TOKEN
 * message. Returns the new offset. */
static int dissect_tns_call_token(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset)
{
	uint64_t token = 0;
	int start = offset;

	if ( tns_field_version(pinfo) < TNS_FV_23_1_EXT_1 )
		return offset;
	offset += get_ub8_custom(tvb, offset, &token);
	proto_tree_add_uint64(tree, hf_tns_data_token, tvb, start, offset - start, token);
	return offset;
}

/* The message properties of an Advanced Queuing message, as the enqueue
 * request writes them and a dequeue reply returns them: the priority,
 * delay and expiration, the correlation, the number of delivery
 * attempts, the exception queue, the state, the enqueue time and
 * transaction id, extensions as key/value pairs, and flags. An OCI
 * client sends user properties - a count of 1, a string of 36 bytes and
 * 28 bytes no field is known for - in place of the change and dependency
 * SCNs and the flags. Returns the new offset. */
static int dissect_tns_aq_msg_props(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, bool reply,
		const tns_aq_form_t *form)
{
	proto_tree *props_tree;
	proto_item *props_item;
	const char *text = NULL;
	int start, props_start = offset, v = 0, num = 0;

	props_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_tns_aq_props, &props_item,
		"Message Properties");
	start = offset;
	v = tns_aq_int(tvb, &offset, form, 4);
	proto_tree_add_uint(props_tree, hf_tns_data_aq_priority, tvb, start, offset - start, v);
	start = offset;
	v = tns_aq_int(tvb, &offset, form, 4);
	proto_tree_add_uint(props_tree, hf_tns_data_aq_delay, tvb, start, offset - start, v);
	start = offset;
	v = tns_aq_int(tvb, &offset, form, 4);
	proto_tree_add_int(props_tree, hf_tns_data_aq_expiration, tvb, start, offset - start, v);
	start = offset;
	offset += tns_aq_string(tvb, pinfo, offset, form, &text);
	if ( text )
		proto_tree_add_string(props_tree, hf_tns_data_aq_correlation, tvb, start, offset - start, text);
	start = offset;
	v = tns_aq_int(tvb, &offset, form, 4);
	proto_tree_add_uint(props_tree, hf_tns_data_aq_attempts, tvb, start, offset - start, v);
	start = offset;
	offset += tns_aq_string(tvb, pinfo, offset, form, &text);
	if ( text )
		proto_tree_add_string(props_tree, hf_tns_data_aq_exception_queue, tvb, start, offset - start, text);
	start = offset;
	v = tns_aq_int(tvb, &offset, form, 4);
	proto_tree_add_uint(props_tree, hf_tns_data_aq_state, tvb, start, offset - start, v);
	/* the enqueue time: a length and, in a reply, a date */
	start = offset;
	v = tns_aq_int(tvb, &offset, form, 4);
	if ( reply && v > 0 )
	{
		int date_start = offset;
		offset += get_dalc_custom(tvb, pinfo, offset, NULL);
		if ( offset - date_start > 1 )
		{
			const uint8_t *d = tvb_get_ptr(tvb, date_start + 1, offset - date_start - 1);
			const char *when = tns_format_date(pinfo, d, offset - date_start - 1);
			if ( when )
				proto_tree_add_string(props_tree, hf_tns_data_aq_enq_time, tvb, start, offset - start, when);
		}
	}
	offset += tns_aq_string(tvb, pinfo, offset, form, NULL);     /* transaction id */
	num = tns_aq_int(tvb, &offset, form, 4);                     /* extensions */
	if ( num > 0 )
	{
		offset += 1;
		offset = dissect_tns_kv_pairs(tvb, pinfo, props_tree, offset, num, form->native);
	}
	v = tns_aq_int(tvb, &offset, form, 4);                       /* user properties */
	if ( form->native && v > 0 )
	{
		offset += tns_aq_string(tvb, pinfo, offset, form, NULL);
		offset += 28;
	}
	else
	{
		tns_aq_int(tvb, &offset, form, 4);                       /* change SCN */
		tns_aq_int(tvb, &offset, form, 4);                       /* dependency SCN */
		start = offset;
		v = tns_aq_int(tvb, &offset, form, 4);
		proto_tree_add_uint(props_tree, hf_tns_data_aq_delivery_flags, tvb, start, offset - start, v);
	}
	if ( tns_field_version(pinfo) >= TNS_FV_21_1 )
		tns_aq_int(tvb, &offset, form, 4);                       /* shard */
	proto_item_set_len(props_item, offset - props_start);
	return offset;
}

/* Add a string of an Advanced Queuing call's data section, whose length
 * the header gave. From 12.1 the string has a length byte of its own in
 * front; before 12.1 it stands alone, except in the native form, which
 * always has the length byte. Returns the new offset. */
static int dissect_tns_aq_text(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset,
		int len, int hf, const char **text, const tns_aq_form_t *form)
{
	int start = offset;

	*text = NULL;
	if ( !form->native && tns_field_version(pinfo) != 0 && tns_field_version(pinfo) < TNS_FV_12_1 )
	{
		*text = (const char *)tvb_get_string_enc(pinfo->pool, tvb, offset, len, ENC_UTF_8|ENC_NA);
		offset += len;
	}
	else
		offset += get_dalc_custom(tvb, pinfo, offset, text);
	if ( *text )
		proto_tree_add_string(tree, hf, tvb, start, offset - start, *text);
	return offset;
}

/* An AQ payload in the native form: the cell an OCI client's object
 * bind carries - the type's id, the object's id and its snapshot, each
 * a ub4 and the bytes behind a length byte, a ub2 version, a ub4 image
 * length, ub2 flags and the image behind its own length. A dequeued RAW
 * payload comes in it too, with no type id. Returns the new offset. */
static int dissect_tns_aq_oci_object(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset)
{
	const tns_aq_form_t form = { true, false };
	int start, len;

	for ( int i = 0; i < 3; i++ )                       /* type id, object id, snapshot */
		offset += tns_aq_string(tvb, pinfo, offset, &form, NULL);
	tns_aq_int(tvb, &offset, &form, 2);                 /* version */
	len = tns_aq_int(tvb, &offset, &form, 4);
	tns_aq_int(tvb, &offset, &form, 2);                 /* flags */
	if ( len > 0 )
	{
		start = offset;
		offset += get_dalc_custom(tvb, pinfo, offset, NULL);
		if ( tvb_get_uint8(tvb, start) != 0xfe && offset - start > 1 )
			proto_tree_add_item(tree, hf_tns_data_aq_payload, tvb, start + 1, offset - start - 1, ENC_NA);
		else
			proto_tree_add_item(tree, hf_tns_data_aq_payload, tvb, start, offset - start, ENC_NA);
	}
	return offset;
}

/* Decode an Advanced Queuing enqueue (121) or dequeue (122) call. Each
 * opens with a header of pointers and lengths - the queue name, the
 * options, the payload type's OID and, for an enqueue, the message
 * properties - and ends with the values those lengths describe. An OCI
 * client writes the same fields in the native form (tns_aq_form_t),
 * with the message version a ub2, 12 bytes no field is known for in
 * place of an enqueue's output acknowledgement length, and in a wide
 * dequeue 4 more bytes after the wait and 2 after the message version.
 * Returns the new offset. */
static int dissect_tns_aq_call(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, uint32_t func)
{
	const char *text = NULL;
	int start, v = 0, qname_len = 0, consumer_len = 0, correlation_len = 0;
	int condition_len = 0, toid_len = 0, raw_len = 0, num_recipients = 0;
	bool msgid_ptr = false, toid_ptr, raw_ptr = false;
	unsigned fv = tns_field_version(pinfo);
	tns_aq_form_t form = { tns_is_oci(pinfo), false };

	form.wide = form.native && func == TTI_AQ_DEQUEUE && fv >= TNS_FV_11_2;
	tns_aq_ptr(tvb, &offset, &form);                    /* queue name pointer */
	qname_len = tns_aq_len(tvb, &offset, &form);
	if ( func == TTI_AQ_ENQUEUE )
	{
		offset = dissect_tns_aq_msg_props(tvb, pinfo, tree, offset, false, &form);
		tns_aq_ptr(tvb, &offset, &form);                /* recipients pointer */
		num_recipients = tns_aq_int(tvb, &offset, &form, 4);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_aq_visibility, tvb, start, offset - start, v);
		tns_aq_ptr(tvb, &offset, &form);                /* relative message id */
		tns_aq_int(tvb, &offset, &form, 4);
		tns_aq_int(tvb, &offset, &form, 4);             /* sequence deviation */
		toid_ptr = tns_aq_ptr(tvb, &offset, &form);
		toid_len = tns_aq_int(tvb, &offset, &form, 4);
		tns_aq_int(tvb, &offset, &form, 2);             /* message version */
		tns_aq_ptr(tvb, &offset, &form);                /* payload pointer */
		raw_ptr = tns_aq_ptr(tvb, &offset, &form);
		raw_len = tns_aq_int(tvb, &offset, &form, 4);
		tns_aq_ptr(tvb, &offset, &form);                /* return message id */
		tns_aq_int(tvb, &offset, &form, 4);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_aq_flags, tvb, start, offset - start, v);
		for ( int i = 0; i < 4; i++ )                   /* two extension lists and */
		{                                               /* two sequence numbers */
			tns_aq_ptr(tvb, &offset, &form);
			tns_aq_int(tvb, &offset, &form, 4);
		}
		offset += form.native ? 12 : 1;                 /* output ack length; the native
								 * form has 12 bytes no field is
								 * known for */
		for ( int i = 0; i < 3; i++ )                   /* correlation, sender name and address */
		{
			tns_aq_ptr(tvb, &offset, &form);
			tns_aq_int(tvb, &offset, &form, 4);
		}
		tns_aq_ptr(tvb, &offset, &form);                /* sender charsets */
		tns_aq_ptr(tvb, &offset, &form);
		if ( fv >= TNS_FV_20_1 )
			tns_aq_ptr(tvb, &offset, &form);            /* JSON payload pointer */
	}
	else
	{
		for ( int i = 0; i < 4; i++ )                   /* message properties and */
			tns_aq_ptr(tvb, &offset, &form);            /* recipient list pointers */
		tns_aq_ptr(tvb, &offset, &form);                /* consumer name pointer */
		consumer_len = tns_aq_int(tvb, &offset, &form, 4);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_aq_deq_mode, tvb, start, offset - start, v);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_aq_navigation, tvb, start, offset - start, v);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_aq_visibility, tvb, start, offset - start, v);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_int(tree, hf_tns_data_aq_wait, tvb, start, offset - start, v);
		if ( form.wide )
			offset += 4;                                /* no field is known for these */
		msgid_ptr = tns_aq_ptr(tvb, &offset, &form);
		tns_aq_len(tvb, &offset, &form);
		tns_aq_ptr(tvb, &offset, &form);                /* correlation pointer */
		correlation_len = tns_aq_len(tvb, &offset, &form);
		toid_ptr = tns_aq_ptr(tvb, &offset, &form);
		toid_len = tns_aq_int(tvb, &offset, &form, 4);
		tns_aq_int(tvb, &offset, &form, 2);             /* message version */
		if ( form.wide )
			offset += 2;                                /* no field is known for these */
		tns_aq_ptr(tvb, &offset, &form);                /* payload */
		tns_aq_ptr(tvb, &offset, &form);                /* message id */
		tns_aq_int(tvb, &offset, &form, 4);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_aq_flags, tvb, start, offset - start, v);
		tns_aq_ptr(tvb, &offset, &form);                /* condition pointer */
		condition_len = tns_aq_len(tvb, &offset, &form);
		tns_aq_ptr(tvb, &offset, &form);                /* extensions pointer */
		tns_aq_len(tvb, &offset, &form);
		if ( fv >= TNS_FV_20_1 )
			tns_aq_ptr(tvb, &offset, &form);            /* JSON payload pointer */
		if ( fv >= TNS_FV_21_1 )
			tns_aq_int(tvb, &offset, &form, 4);         /* shard id */
	}

	/* the values the header's lengths describe */
	if ( qname_len > 0 )
	{
		offset = dissect_tns_aq_text(tvb, pinfo, tree, offset, qname_len, hf_tns_data_aq_queue, &text, &form);
		if ( text )
			col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", text);
	}
	if ( func == TTI_AQ_ENQUEUE && num_recipients > 0 )
		offset = dissect_tns_kv_pairs(tvb, pinfo, tree, offset, num_recipients, form.native);
	if ( consumer_len > 0 )
		offset = dissect_tns_aq_text(tvb, pinfo, tree, offset, consumer_len, hf_tns_data_aq_consumer, &text, &form);
	if ( msgid_ptr )
	{
		proto_tree_add_item(tree, hf_tns_data_aq_msgid, tvb, offset, TNS_AQ_MSGID_LEN, ENC_NA);
		offset += TNS_AQ_MSGID_LEN;
	}
	if ( correlation_len > 0 )
		offset = dissect_tns_aq_text(tvb, pinfo, tree, offset, correlation_len, hf_tns_data_aq_correlation, &text, &form);
	if ( toid_ptr && toid_len > 0 )
	{
		proto_tree_add_item(tree, hf_tns_data_aq_toid, tvb, offset, toid_len, ENC_NA);
		offset += toid_len;
	}
	if ( condition_len > 0 )
		offset = dissect_tns_aq_text(tvb, pinfo, tree, offset, condition_len, hf_tns_data_aq_condition, &text, &form);
	if ( func == TTI_AQ_ENQUEUE )
	{
		/* the payload: raw bytes of the length the header gave, else an
		 * object or a JSON image in the object framing */
		if ( raw_ptr && raw_len > 0 )
		{
			proto_tree_add_item(tree, hf_tns_data_aq_payload, tvb, offset, raw_len, ENC_NA);
			offset += raw_len;
		}
		else if ( form.native && tvb_reported_length_remaining(tvb, offset) > 0 )
			offset = dissect_tns_aq_oci_object(tvb, pinfo, tree, offset);
		else if ( tvb_reported_length_remaining(tvb, offset) > 0 )
			offset = dissect_tns_value(tvb, pinfo, tree, offset, TNS_DATATYPE_ADT, 0,
				TNS_VALUE_BIND, 1, hf_tns_data_aq_payload, "Payload");
	}
	return offset;
}

/* Decode an array Advanced Queuing call (145), which enqueues or
 * dequeues several messages at once. Its header says which operation and
 * how many messages; an array enqueue then carries a row header with the
 * queue name, the payload type's OID and the flags, and one row per
 * message, closing with a status byte, while an array dequeue repeats
 * the queue name and the dequeue options for each message it asks for.
 * Returns the new offset. */
static int dissect_tns_aq_array_call(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset)
{
	const char *text = NULL;
	int start, v = 0, op = 0, num_iters = 0;
	bool enqueue;

	offset += 1;                                        /* input parameters */
	offset += get_sb4_custom(tvb, offset, &num_iters);
	offset += get_sb4_custom(tvb, offset, &v);          /* array flags */
	offset += 2;                                        /* output parameters */
	start = offset;
	offset += get_sb4_custom(tvb, offset, &op);
	proto_tree_add_uint(tree, hf_tns_data_aq_array_op, tvb, start, offset - start, op);
	enqueue = op == TNS_AQ_ARRAY_ENQ;
	offset += 1;                                        /* iterations pointer */
	if ( tns_field_version(pinfo) >= TNS_FV_21_1 )
		offset += get_sb4_custom(tvb, offset, &v);      /* shard id */
	if ( enqueue )
		offset += get_sb4_custom(tvb, offset, &num_iters);
	proto_tree_add_uint(tree, hf_tns_data_aq_num_messages, tvb, offset, 0, num_iters);

	if ( enqueue )
	{
		offset += get_sb4_custom(tvb, offset, &v);      /* relative message id */
		offset += 1;                                    /* row header */
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &text);
		if ( text )
		{
			proto_tree_add_string(tree, hf_tns_data_aq_queue, tvb, start, offset - start, text);
			col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", text);
		}
		proto_tree_add_item(tree, hf_tns_data_aq_toid, tvb, offset, TNS_AQ_TOID_LEN, ENC_NA);
		offset += TNS_AQ_TOID_LEN;
		offset += get_sb4_custom(tvb, offset, &v);      /* message version */
		offset += get_sb4_custom(tvb, offset, &v);      /* flags */
		for ( int i = 0; i < num_iters && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
		{
			int num_recipients = 0, payload_len = 0;
			offset += 1;                                /* row data */
			offset += get_sb4_custom(tvb, offset, &v);  /* flags */
			offset = dissect_tns_aq_msg_props(tvb, pinfo, tree, offset, false, &tns_aq_thin);
			offset += get_sb4_custom(tvb, offset, &num_recipients);
			if ( num_recipients > 0 )
				offset = dissect_tns_kv_pairs(tvb, pinfo, tree, offset, num_recipients, false);
			offset += get_sb4_custom(tvb, offset, &v);  /* visibility */
			offset += get_sb4_custom(tvb, offset, &v);  /* relative message id */
			offset += get_sb4_custom(tvb, offset, &v);  /* sequence deviation */
			offset += get_sb4_custom(tvb, offset, &payload_len);
			if ( payload_len > 0 )
			{
				proto_tree_add_item(tree, hf_tns_data_aq_payload, tvb, offset, payload_len, ENC_NA);
				offset += payload_len;
			}
		}
		offset += 1;                                    /* the closing status */
		return offset;
	}

	for ( int i = 0; i < num_iters && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
	{
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &text);
		if ( text && i == 0 )
		{
			proto_tree_add_string(tree, hf_tns_data_aq_queue, tvb, start, offset - start, text);
			col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", text);
		}
		offset = dissect_tns_aq_msg_props(tvb, pinfo, tree, offset, false, &tns_aq_thin);
		offset += get_sb4_custom(tvb, offset, &v);      /* recipients */
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &text);
		if ( text )
			proto_tree_add_string(tree, hf_tns_data_aq_consumer, tvb, start, offset - start, text);
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_uint(tree, hf_tns_data_aq_deq_mode, tvb, start, offset - start, v);
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_uint(tree, hf_tns_data_aq_navigation, tvb, start, offset - start, v);
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_uint(tree, hf_tns_data_aq_visibility, tvb, start, offset - start, v);
		start = offset;
		offset += get_sb4_custom(tvb, offset, &v);
		proto_tree_add_int(tree, hf_tns_data_aq_wait, tvb, start, offset - start, v);
		offset += get_field_with_length(tvb, pinfo, offset, NULL);  /* message id */
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &text);
		if ( text )
			proto_tree_add_string(tree, hf_tns_data_aq_correlation, tvb, start, offset - start, text);
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, &text);
		if ( text )
			proto_tree_add_string(tree, hf_tns_data_aq_condition, tvb, start, offset - start, text);
		offset += get_sb4_custom(tvb, offset, &v);      /* extensions */
		offset += get_sb4_custom(tvb, offset, &v);      /* relative message id */
		offset += get_sb4_custom(tvb, offset, &v);      /* sequence deviation */
		start = offset;
		offset += get_field_with_length(tvb, pinfo, offset, NULL);
		if ( offset - start > 2 )
			proto_tree_add_item(tree, hf_tns_data_aq_toid, tvb, offset - TNS_AQ_TOID_LEN,
				TNS_AQ_TOID_LEN, ENC_NA);
	}
	return offset;
}

/* Decode a name of a transaction switch: its bytes as they are, len of
 * them, or behind their own length byte, as the native form and from
 * 12.1 the thin one write it. Returns the new offset. */
static int dissect_tns_tpc_name(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, int hf,
		int len, bool counted)
{
	const char *name = NULL;
	int start = offset;

	if ( !counted )
	{
		proto_tree_add_item(tree, hf, tvb, offset, len, ENC_UTF_8);
		return offset + len;
	}
	offset += get_dalc_custom(tvb, pinfo, offset, &name);
	proto_tree_add_string(tree, hf, tvb, start, offset - start, name);
	return offset;
}

/* Decode a two-phase commit call: a transaction switch (103) - start,
 * detach - or a state change (104) - prepare, commit, abort, forget. The
 * header gives an operation, the lengths of a transaction context and of
 * the XID's parts, and for a switch the names; the context, the XID and
 * the rest follow. The XID is padded to 128 bytes.
 *
 * An OCI client writes thin's fields at its own widths (tns_aq_form_t):
 * the operation a ub8 in the wide form, which its switch always has and
 * its state change from 11.2; 4 bytes no field is known for after the
 * switch's timeout and the wide state change's state; the state change's
 * flags as wide as the operation; and each name behind its own length,
 * the length in the header three times the name's. Returns the new
 * offset. */
static int dissect_tns_tpc_call(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, uint32_t func)
{
	int v = 0, ctx_len = 0, gtrid_len = 0, bqual_len = 0, xid_len = 0;
	int int_len = 0, ext_len = 0, start;
	bool ctx_ptr, xid_ptr, int_ptr = false, ext_ptr = false;
	unsigned fv = tns_field_version(pinfo);
	tns_aq_form_t form = { tns_is_oci(pinfo), false };

	form.wide = form.native && (func == TTI_TPC_TXN_SWITCH || fv == 0 || fv >= TNS_FV_11_2);
	start = offset;
	v = tns_aq_len(tvb, &offset, &form);
	proto_tree_add_uint(tree, func == TTI_TPC_TXN_SWITCH ? hf_tns_data_tpc_switch_op : hf_tns_data_tpc_change_op,
		tvb, start, offset - start, v);
	col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", val_to_str_const(v,
		func == TTI_TPC_TXN_SWITCH ? tns_tpc_switch_ops : tns_tpc_change_ops, "unknown"));
	ctx_ptr = tns_aq_ptr(tvb, &offset, &form);
	ctx_len = tns_aq_int(tvb, &offset, &form, 4);
	start = offset;
	v = tns_aq_int(tvb, &offset, &form, 4);
	proto_tree_add_uint(tree, hf_tns_data_tpc_format_id, tvb, start, offset - start, v);
	gtrid_len = tns_aq_int(tvb, &offset, &form, 4);
	bqual_len = tns_aq_int(tvb, &offset, &form, 4);
	xid_ptr = tns_aq_ptr(tvb, &offset, &form);
	xid_len = tns_aq_int(tvb, &offset, &form, 4);
	if ( func == TTI_TPC_TXN_SWITCH )
	{
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_tpc_flags, tvb, start, offset - start, v);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_tpc_timeout, tvb, start, offset - start, v);
		if ( form.native )
			offset += 4;
		/* application value, return context and its length pointers */
		tns_aq_ptr(tvb, &offset, &form);
		tns_aq_ptr(tvb, &offset, &form);
		tns_aq_ptr(tvb, &offset, &form);
		/* the names came with 11.1: a 10g switch has neither them nor
		 * their pointers and lengths */
		if ( fv == 0 || fv >= TNS_FV_11_1 )
		{
			int_ptr = tns_aq_ptr(tvb, &offset, &form);
			int_len = tns_aq_len(tvb, &offset, &form);
			ext_ptr = tns_aq_ptr(tvb, &offset, &form);
			ext_len = tns_aq_len(tvb, &offset, &form);
		}
	}
	else
	{
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_tpc_timeout, tvb, start, offset - start, v);
		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_tpc_state, tvb, start, offset - start, v);
		if ( form.wide )
			offset += 4;
		tns_aq_ptr(tvb, &offset, &form);    /* out state pointer */
		start = offset;
		v = tns_aq_len(tvb, &offset, &form);
		proto_tree_add_uint(tree, hf_tns_data_tpc_flags, tvb, start, offset - start, v);
	}
	if ( ctx_ptr && ctx_len > 0 )
	{
		proto_tree_add_item(tree, hf_tns_data_tpc_context, tvb, offset, ctx_len, ENC_NA);
		offset += ctx_len;
	}
	if ( xid_ptr && xid_len > 0 )
	{
		if ( gtrid_len >= 0 && bqual_len >= 0 && gtrid_len + bqual_len <= xid_len )
		{
			proto_tree_add_item(tree, hf_tns_data_tpc_gtrid, tvb, offset, gtrid_len, ENC_NA);
			proto_tree_add_item(tree, hf_tns_data_tpc_bqual, tvb, offset + gtrid_len, bqual_len, ENC_NA);
		}
		offset += xid_len;
	}
	if ( func == TTI_TPC_TXN_SWITCH )
	{
		bool counted = form.native;

		start = offset;
		v = tns_aq_int(tvb, &offset, &form, 4);
		proto_tree_add_uint(tree, hf_tns_data_tpc_app_value, tvb, start, offset - start, v);
		/* A thin client sends the names' bytes as they are to 11g. From
		 * 12.1 the server waits for each behind its length; python-oracledb
		 * still sends them as they are, and the switch stalls. Both are
		 * told by the bytes left: as they are, the names take their
		 * lengths and no more. */
		if ( !form.native && (fv == 0 || fv >= TNS_FV_12_1) )
		{
			int64_t raw = 0;

			if ( int_ptr && int_len > 0 )
				raw += int_len;
			if ( ext_ptr && ext_len > 0 )
				raw += ext_len;
			counted = tvb_reported_length_remaining(tvb, offset) > raw;
		}
		if ( int_ptr && int_len > 0 )
			offset = dissect_tns_tpc_name(tvb, pinfo, tree, offset, hf_tns_data_tpc_internal_name,
				int_len, counted);
		if ( ext_ptr && ext_len > 0 )
			offset = dissect_tns_tpc_name(tvb, pinfo, tree, offset, hf_tns_data_tpc_external_name,
				ext_len, counted);
	}
	return offset;
}

/* Decode the body of a piggyback other than close-cursors. Layouts
 * follow python-oracledb's _write_*_piggyback. Sets *walk when the body
 * was understood, so the call behind it can be decoded. Returns the new
 * offset. */
static int dissect_tns_piggyback_body(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, uint8_t piggyback_id, bool *walk)
{
	int v = 0, start;
	uint64_t u = 0;

	switch ( piggyback_id )
	{
		case TTI_LOBOPS:
		{
			/* close temporary LOBs: a FREE_TEMP | ARRAY LOB operation
			 * whose locators, each with its own ub2 length prefix, follow
			 * back to back - as many bytes as the total says. */
			int total = 0, op = 0;
			offset += 1;                                   /* pointer */
			start = offset;
			offset += get_sb4_custom(tvb, offset, &total);
			proto_tree_add_uint(tree, hf_tns_data_lob_total_size, tvb, start, offset - start, total);
			offset += 1;                                   /* dest locator pointer */
			offset += get_sb4_custom(tvb, offset, &v);     /* dest locator length */
			offset += get_sb4_custom(tvb, offset, &v);     /* source locator */
			offset += get_sb4_custom(tvb, offset, &v);
			offset += 3;                                   /* offsets, charset */
			start = offset;
			offset += get_sb4_custom(tvb, offset, &op);
			proto_tree_add_uint(tree, hf_tns_data_lob_op, tvb, start, offset - start, op);
			offset += 1;                                   /* scn */
			offset += get_sb4_custom(tvb, offset, &v);     /* losbscn */
			offset += get_ub8_custom(tvb, offset, &u);     /* lobscnl */
			offset += get_ub8_custom(tvb, offset, &u);
			offset += 1;
			for ( int i = 0; i < 3; i++ )                   /* array LOB fields */
			{
				offset += 1;
				offset += get_sb4_custom(tvb, offset, &v);
			}
			if ( total < 0 || (unsigned)total > tvb_reported_length_remaining(tvb, offset) )
			{
				proto_tree_add_expert(tree, pinfo, &ei_tns_data_count_too_large, tvb, offset, 0);
				return offset;
			}
			for ( int end = offset + total; offset + 2 <= end; )
			{
				int len = 2 + tvb_get_ntohs(tvb, offset);
				if ( offset + len > end )
					len = end - offset;
				proto_tree_add_item(tree, hf_tns_data_lob_locator, tvb, offset, len, ENC_NA);
				offset += len;
			}
			break;
		}

		case TTI_SET_SCHEMA:
		{
			const char *schema = NULL;
			offset += 1;                                   /* pointer */
			start = offset;
			offset += get_field_with_length(tvb, pinfo, offset, &schema);
			if ( schema )
				proto_tree_add_string(tree, hf_tns_data_pgy_schema, tvb, start, offset - start, schema);
			break;
		}

		case TTI_APP_CONTEXT:
		{
			/* Set or clear an application context namespace, as
			 * DBMS_SESSION.SET_CONTEXT or CLEAR_CONTEXT would, without a
			 * round trip of its own: a pointer and the namespace's ub4
			 * length, a pointer and the ub4 number of attributes, a ub2
			 * operation (1 set, 2 clear), a zero byte from field
			 * version 12.1 on, the namespace, and then each attribute
			 * and its value in the bytes_with_length form, followed by
			 * a ub4 0. */
			const char *ns = NULL;
			unsigned fv = tns_field_version(pinfo);
			int num = 0;
			uint32_t op;

			offset += 1;                                   /* pointer */
			offset += get_sb4_custom(tvb, offset, &v);     /* namespace length */
			offset += 1;                                   /* pointer */
			offset += get_sb4_custom(tvb, offset, &num);
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			op = (uint32_t)v;
			proto_tree_add_uint(tree, hf_tns_data_pgy_app_ctx_op, tvb, start, offset - start, op);
			/* Without a negotiated field version, the namespace's length
			 * byte, never zero, tells whether the zero byte is there. */
			if ( fv ? fv >= TNS_FV_12_1 : tvb_get_uint8(tvb, offset) == 0 )
				offset += 1;
			start = offset;
			offset += get_dalc_custom(tvb, pinfo, offset, &ns);
			if ( ns )
			{
				proto_tree_add_string(tree, hf_tns_data_pgy_app_ctx_namespace, tvb, start, offset - start, ns);
				col_append_fstr(pinfo->cinfo, COL_INFO, " [%s %s]",
					val_to_str_const(op, tns_app_ctx_ops, "Change"), ns);
			}
			for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				proto_tree *attr_tree;
				proto_item *attr_item;
				const char *attr = NULL, *value = NULL;
				int attr_start = offset;

				attr_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_tns_app_ctx, &attr_item, "Context Attribute");
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, &attr);
				if ( attr )
					proto_tree_add_string(attr_tree, hf_tns_data_pgy_app_ctx_attr, tvb, start, offset - start, attr);
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, &value);
				if ( value )
					proto_tree_add_string(attr_tree, hf_tns_data_pgy_app_ctx_value, tvb, start, offset - start, value);
				offset += get_sb4_custom(tvb, offset, &v);
				proto_item_append_text(attr_item, ": %s = %s", attr ? attr : "", value ? value : "");
				proto_item_set_len(attr_item, offset - attr_start);
			}
			break;
		}

		case TTI_ALTER_SESSION:
		{
			/* Change session parameters, as ALTER SESSION would, without
			 * a round trip of its own - a 23ai client sets its
			 * transaction priority (TXN_PRIORITY) this way: a ub4 of
			 * flags, a pointer and the ub4 number of parameters, then
			 * each parameter and its value in the bytes_with_length form
			 * and a ub4 flag, 1 when the value is empty to restore the
			 * database default. */
			int num = 0;

			offset += get_sb4_custom(tvb, offset, &v);     /* flags */
			offset += 1;                                   /* pointer */
			offset += get_sb4_custom(tvb, offset, &num);
			for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				proto_tree *par_tree;
				proto_item *par_item;
				const char *param = NULL, *value = NULL;
				int par_start = offset;

				par_tree = proto_tree_add_subtree(tree, tvb, offset, -1, ett_tns_alter_session, &par_item, "Session Parameter");
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, &param);
				if ( param )
					proto_tree_add_string(par_tree, hf_tns_data_pgy_alter_param, tvb, start, offset - start, param);
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, &value);
				proto_tree_add_string(par_tree, hf_tns_data_pgy_alter_value, tvb, start, offset - start, value ? value : "");
				offset += get_sb4_custom(tvb, offset, &v);
				proto_item_append_text(par_item, ": %s = %s", param ? param : "", value ? value : "(default)");
				proto_item_set_len(par_item, offset - par_start);
				if ( param )
					col_append_fstr(pinfo->cinfo, COL_INFO, " [%s=%s]", param, value ? value : "default");
			}
			break;
		}

		case TTI_SESSION_STATE:
			start = offset;
			offset += get_ub8_custom(tvb, offset, &u);
			proto_tree_add_uint64(tree, hf_tns_data_pgy_session_state, tvb, start, offset - start, u);
			break;

		case TTI_PIPELINE_BEGIN:
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(tree, hf_tns_data_pgy_error_set_id, tvb, start, offset - start, v);
			proto_tree_add_item(tree, hf_tns_data_pgy_error_set_mode, tvb, offset, 1, ENC_NA);
			offset += 1;
			proto_tree_add_item(tree, hf_tns_data_pgy_pipeline_mode, tvb, offset, 1, ENC_NA);
			offset += 1;
			break;

		case TTI_SET_END_TO_END_ATTR:
		{
			/* End-to-end attributes: a flags word saying which changed,
			 * then a (pointer, length) header for each attribute - some
			 * never used - and finally the strings of those that have a
			 * value, in the same order. Below 12.1 there is no dbop,
			 * and a string is its bytes alone, its length being in its
			 * header. */
			static int * const hfs[] = { &hf_tns_data_pgy_client_id, &hf_tns_data_pgy_module,
				&hf_tns_data_pgy_action, NULL, &hf_tns_data_pgy_client_info, NULL, NULL,
				&hf_tns_data_pgy_dbop };
			int lens[array_length(hfs)];
			unsigned fv = tns_field_version(pinfo);
			bool framed = fv == 0 || fv >= TNS_FV_12_1;
			unsigned num_attrs = framed ? array_length(hfs) : array_length(hfs) - 1;

			offset += 2;                                   /* cidnam, cidser pointers */
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(tree, hf_tns_data_pgy_e2e_flags, tvb, start, offset - start, v);
			for ( unsigned i = 0; i < num_attrs; i++ )
			{
				uint8_t ptr = tvb_get_uint8(tvb, offset);
				offset += 1;
				offset += get_sb4_custom(tvb, offset, &lens[i]);
				if ( !ptr || !hfs[i] )
					lens[i] = 0;
				if ( i == 3 )                                /* cideci is followed by cidcct, cidecs */
				{
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
				}
			}
			for ( unsigned i = 0; i < num_attrs; i++ )
			{
				const char *str = NULL;
				if ( lens[i] <= 0 )
					continue;
				if ( !framed )
				{
					proto_tree_add_item(tree, *hfs[i], tvb, offset, lens[i], ENC_UTF_8);
					offset += lens[i];
					continue;
				}
				start = offset;
				offset += get_dalc_custom(tvb, pinfo, offset, &str);
				if ( str )
					proto_tree_add_string(tree, *hfs[i], tvb, start, offset - start, str);
			}
			break;
		}

		case TTI_END_USER_SEC_CTX:
		{
			/* End-user security context: flags, then key/value pairs, each
			 * a flags word and a key, a text and a value in the
			 * bytes_with_length form. */
			int num = 0;
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(tree, hf_tns_data_pgy_sec_flags, tvb, start, offset - start, v);
			offset += 1;                                   /* pointer */
			offset += get_sb4_custom(tvb, offset, &num);
			for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				const char *key = NULL;
				offset += get_sb4_custom(tvb, offset, &v); /* flags */
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, &key);
				if ( key )
					proto_tree_add_string(tree, hf_tns_data_pgy_sec_key, tvb, start, offset - start, key);
				offset += get_field_with_length(tvb, pinfo, offset, NULL); /* text */
				start = offset;
				offset += get_field_with_length(tvb, pinfo, offset, NULL);
				proto_tree_add_item(tree, hf_tns_data_pgy_sec_value, tvb, start, offset - start, ENC_NA);
			}
			break;
		}

		default:
			/* An unknown body has an unknown length. */
			return offset;
	}
	*walk = true;
	return offset;
}

static void dissect_tns_data_descriptor(tvbuff_t *tvb, int offset, packet_info *pinfo, proto_tree *tns_tree, uint32_t length)
{
	/* This is used by Oracle 12c for at least sending LOB/FILE data. */
	proto_tree *dd_tree, *row_tree;
	proto_item *ti;
	uint32_t data_len, row_count, row_size, total_row_size = 0;
	int orig_offset = offset;

	/* For a Data Descriptor the header length is not validated by
	 * tcp_dissect_pdus(). */
	if (length < TNS_HDR_LEN) {
		proto_tree_add_expert_format(tns_tree, pinfo, &ei_tns_data_count_too_large, tvb, offset, 0,
			"Header length %u is below the minimum of %u", length, (unsigned)TNS_HDR_LEN);
		return;
	}

	dd_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1, ett_tns_data, NULL, "Data Descriptor");

	/* No idea what this is. Usually 0x0003. */
	offset += 4;
	proto_tree_add_item_ret_uint(dd_tree, hf_tns_data_length, tvb,
			offset, 4, ENC_BIG_ENDIAN, &data_len);
	offset += 4;

	/* This next parameter looks like: number of big endian shorts that follow,
	 * the sum of the shorts equals the file length above - each short maxes
	 * out at 0x1f7c = 8060, presumably related to the page size / max table
	 * row size in Microsoft SQL Server? Something about how many rows it
	 * would take to store this in-table?
	 */
	proto_tree_add_item_ret_uint(dd_tree, hf_tns_data_descriptor_row_count, tvb,
			offset, 4, ENC_BIG_ENDIAN, &row_count);
	offset += 4;
	row_tree = proto_tree_add_subtree(dd_tree, tvb, offset, row_count * 2,
		ett_tns_rows, &ti, "Rows");
	for (uint32_t i = 0; i < row_count; i++) {
		proto_tree_add_item_ret_uint(row_tree, hf_tns_data_descriptor_row_size, tvb,
				offset, 2, ENC_BIG_ENDIAN, &row_size);
		total_row_size += row_size;
		offset += 2;
	}
	proto_item_append_text(ti, " (%u bytes)", total_row_size);
	if (total_row_size != data_len) {
		expert_add_info(pinfo, ti, &ei_tns_data_descriptor_size_mismatch);
	}

	offset = orig_offset + (length - TNS_HDR_LEN);

	call_data_dissector(tvb_new_subset_length(tvb, offset, data_len), pinfo,
	    dd_tree);
}

/* State carried from one TTC message to the next within a packet. */
typedef struct _tns_msg_ctx_t {
	/* The decoder ended exactly on its message's last byte. */
	bool walk;
	/* Which columns the next row sends, from a row header or a TTI_BVC:
	 * a clear bit means the value repeats the previous row's. NULL when
	 * every column is sent. */
	const uint8_t *bit_vector;
	unsigned bit_vector_len;
	/* After a TTI_IOV: the call it answers and each bind's direction, so
	 * the TTI_RXD after it can be read as the OUT bind values. */
	const tns_call_t *out_call;
	const uint8_t *bind_dirs;
	/* The call inside a fast-authentication bundle carries no token,
	 * whatever field version the connection ends up with. */
	bool no_token;
	/* Items shown for columns that send no bytes, in the whole packet. */
	unsigned empty_items;
} tns_msg_ctx_t;

static int dissect_tns_message(tvbuff_t *tvb, int offset, packet_info *pinfo, proto_tree *data_tree, bool is_request, unsigned data_func_id, tns_msg_ctx_t *ctx);

/* Whether a message that follows another in the same packet is one we
 * step into. A response is a run of messages back to back - a describe,
 * a row header, the rows, a status - and a request may put piggybacks in
 * front of its call. */
static bool tns_is_next_message(packet_info *pinfo, unsigned data_func_id, bool is_request)
{
	if ( is_request )
		return data_func_id == SQLNET_USER_OCI_FUNC || data_func_id == SQLNET_PIGGYBACK_FUNC
			|| data_func_id == SQLNET_SET_DATATYPES;

	switch ( data_func_id )
	{
		case SQLNET_RETURN_STATUS:
		case SQLNET_SET_DATATYPES:
		case SQLNET_FLUSH_BIND_DATA:
		case SQLNET_FUNCCOMPLETE:
		case SQLNET_WARNING:
		case SQLNET_LOB_FILE_DF:
		case SQLNET_BIT_VECTOR:
		case SQLNET_SERVER_PIGGYBACK:
		case SQLNET_IMPLICIT_RESULTS:
		case SQLNET_TOKEN:
		case SQLNET_END_OF_RESPONSE:
		case SQLNET_ROW_TRANSF_HDR:
		case SQLNET_ROW_TRANSF_DATA:
		case SQLNET_RETURN_OPI_PARAM:
		case SQLNET_IOVEC_4FAST_UPI:
		case SQLNET_DESCRIBE_INFO:
			return true;
		case SQLNET_INVOKE_USER_CB:
			/* a record of an OCI client's TTI_KOD reply */
			return tns_is_oci(pinfo);
		default:
			return false;
	}
}

static void dissect_tns_data(tvbuff_t *tvb, int offset, packet_info *pinfo, proto_tree *tns_tree)
{
	proto_tree *data_tree;
	unsigned data_func_id;
	bool is_request;
	static int * const flags[] = {
		&hf_tns_data_flag_send,
		&hf_tns_data_flag_rc,
		&hf_tns_data_flag_c,
		&hf_tns_data_flag_reserved,
		&hf_tns_data_flag_more,
		&hf_tns_data_flag_eof,
		&hf_tns_data_flag_dic,
		&hf_tns_data_flag_rts,
		&hf_tns_data_flag_sntt,
		&hf_tns_data_flag_end_of_request,
		&hf_tns_data_flag_begin_pipeline,
		&hf_tns_data_flag_end_of_response,
		NULL
	};

	is_request = pinfo->match_uint == pinfo->destport;
	data_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1, ett_tns_data, NULL, "Data");

	proto_tree_add_bitmask(data_tree, tvb, offset, hf_tns_data_flag, ett_tns_data_flag, flags, ENC_BIG_ENDIAN);
	offset += 2;
	data_func_id = get_data_func_id(tvb, offset);

	/* Once native network encryption is on, a data packet is ciphertext
	 * followed by a padding and a key-fold byte; nothing in it can be
	 * decoded without the session key. */
	if ( tns_is_encrypted(pinfo) && data_func_id != SQLNET_SNS )
	{
		col_append_str(pinfo->cinfo, COL_INFO, ", Encrypted Data");
		proto_tree_add_expert(data_tree, pinfo, &ei_tns_data_encrypted, tvb, offset, tvb_reported_length_remaining(tvb, offset));
		call_data_dissector(tvb_new_subset_remaining(tvb, offset), pinfo, data_tree);
		return;
	}

	/* The field version the connection negotiated decides the shape of
	 * several messages; show the one in force. */
	unsigned fv = tns_field_version(pinfo);
	if ( fv )
		proto_item_set_generated(proto_tree_add_uint(data_tree, hf_tns_data_field_version, tvb, 0, 0, fv));

	/* Do this only if the Data message have a body. Otherwise, there are only Data flags. */
	int remaining = tvb_reported_length_remaining(tvb, offset);
	if ( remaining > 0 )
	{
		if (is_request) {
			if (!PINFO_FD_VISITED(pinfo)) {
				tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
				if ((uint32_t)remaining == tns_info->pending_connect_data) {
					col_append_str(pinfo->cinfo, COL_INFO, ", Connect Data");
					proto_tree_add_item(data_tree, hf_tns_connect_data, tvb,
						offset, -1, ENC_ASCII);
					p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, 0,
						GUINT_TO_POINTER(tns_info->pending_connect_data));
					tns_info->pending_connect_data = 0;
					return;
				}
			} else {
				if (p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, 0) != NULL) {
					col_append_str(pinfo->cinfo, COL_INFO, ", Connect Data");
					proto_tree_add_item(data_tree, hf_tns_connect_data, tvb,
						offset, -1, ENC_ASCII);
					return;
				}
			}
		}
		col_append_fstr(pinfo->cinfo, COL_INFO, ", %s", val_to_str_const(data_func_id, tns_data_funcs, "unknown"));

		if ( (data_func_id != SQLNET_SNS) && (try_val_to_str(data_func_id, tns_data_funcs) != NULL) )
		{
			proto_tree_add_item(data_tree, hf_tns_data_id, tvb, offset, 1, ENC_BIG_ENDIAN);
			offset += 1;
		}
	}

	/* Decode the first message, then step into each one after it for as
	 * long as the previous decoder ended exactly on its last byte. */
	tns_msg_ctx_t ctx = { 0 };
	offset = dissect_tns_message(tvb, offset, pinfo, data_tree, is_request, data_func_id, &ctx);
	while ( ctx.walk && tvb_reported_length_remaining(tvb, offset) > 0 )
	{
		data_func_id = tvb_get_uint8(tvb, offset);
		if ( !tns_is_next_message(pinfo, data_func_id, is_request) )
			break;
		col_append_fstr(pinfo->cinfo, COL_INFO, ", %s", val_to_str_const(data_func_id, tns_data_funcs, "unknown"));
		proto_tree_add_item(data_tree, hf_tns_data_id, tvb, offset, 1, ENC_BIG_ENDIAN);
		offset += 1;
		ctx.walk = false;
		offset = dissect_tns_message(tvb, offset, pinfo, data_tree, is_request, data_func_id, &ctx);
	}

	if ( tvb_reported_length_remaining(tvb, offset) > 0 )
		call_data_dissector(tvb_new_subset_remaining(tvb, offset), pinfo, data_tree);
}

/* Whether the length byte in front of an OCI execute's SQL agrees with
 * the SQL length its preamble declares. A client in AL32UTF8, the
 * database's own character set, declares the SQL's byte length; one in
 * any other set declares three times it, a conversion buffer's worth.
 * The length byte is the byte length either way, or 0xFE for chunked
 * text. */
static bool tns_oci_sql_length_matches(uint8_t prefix, uint32_t declared)
{
	return prefix == 0xfe || prefix == declared || (uint32_t)prefix * 3 == declared;
}

/* Whether a packet belongs to a conversation whose client speaks the OCI
 * dialect. Stored per packet on the first pass. */
static bool tns_is_oci(packet_info *pinfo)
{
	void *stored = p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_OCI);
	if ( stored || PINFO_FD_VISITED(pinfo) )
		return GPOINTER_TO_UINT(stored) == 2;

	bool oci = tns_get_conv_info(pinfo)->oci_dialect;
	p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_OCI, GUINT_TO_POINTER(oci ? 2 : 1));
	return oci;
}

/* Whether an OCI client's session has been seen at the 12c band. Stored
 * per packet on the first pass. */
static bool tns_is_oci_12c(packet_info *pinfo)
{
	void *stored = p_get_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_OCI_12C);
	if ( stored || PINFO_FD_VISITED(pinfo) )
		return GPOINTER_TO_UINT(stored) == 2;

	bool band = tns_get_conv_info(pinfo)->oci_band_12c;
	p_add_proto_data(wmem_file_scope(), pinfo, proto_tns, TNS_PROTO_DATA_OCI_12C, GUINT_TO_POINTER(band ? 2 : 1));
	return band;
}

/* A REF in a TTI_KOD message: a ub4 LE length, then the REF itself - a
 * ub2 LE length, three flag bytes, the 16-byte object id and 15 bytes
 * more. Adds the object id as hf. An id of 15 zero bytes and one more is
 * a system type's; *sys_type, when not NULL, gets that last byte, or 0.
 * Returns the offset past the REF. */
static int dissect_tns_kod_ref(tvbuff_t *tvb, proto_tree *tree, int offset, int hf, int *sys_type)
{
	uint32_t len = tvb_get_letohl(tvb, offset);

	if ( sys_type )
		*sys_type = 0;
	tvb_ensure_bytes_exist(tvb, offset + 4, (int)MIN(len, INT_MAX));
	if ( len < 21 )
		return offset + 4 + len;
	proto_tree_add_item(tree, hf, tvb, offset + 9, 16, ENC_NA);
	if ( sys_type && tvb_skip_uint8(tvb, offset + 9, 15, 0) == (unsigned)(offset + 24) )
	{
		*sys_type = tvb_get_uint8(tvb, offset + 24);
		proto_item_set_generated(proto_tree_add_uint(tree, hf_tns_data_kod_system_type, tvb, offset + 24, 1, *sys_type));
	}
	return offset + 4 + len;
}

/* A TEXT in a TTI_KOD reply: a ub4 LE count, then, unless it is zero, a
 * length byte and the text. Returns the offset past it. */
static int dissect_tns_kod_text(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, int hf, const char **out)
{
	uint8_t len;

	*out = NULL;
	if ( tvb_get_letohl(tvb, offset) == 0 )
		return offset + 4;
	len = tvb_get_uint8(tvb, offset + 4);
	proto_tree_add_item_ret_string(tree, hf, tvb, offset + 5, len, ENC_UTF_8, pinfo->pool, (const uint8_t **)out);
	return offset + 5 + len;
}

/* The image of a type descriptor in a TTI_KOD record: a DALC, chunked in
 * single-byte lengths when long. The image is a pickled object - 85 01
 * fe and a ub4 BE length, then one value per attribute: a length byte,
 * fe and a ub4 BE length, or ff for NULL. An instance of SYS.KOTTD
 * describes a type, and its attributes 1 to 4 are the type's schema,
 * name, version and a ub2 BE typecode. Returns the offset past the
 * image. */
static int dissect_tns_kod_image(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, int sys_type)
{
	wmem_array_t *buf = wmem_array_new(pinfo->pool, 1);
	uint8_t first = tvb_get_uint8(tvb, offset);
	const char *schema = NULL, *name = NULL;
	const uint8_t *img;
	int start = offset, base = -1, len, pos;

	if ( first == 0xfe )
	{
		offset += 1;
		for ( uint8_t n = tvb_get_uint8(tvb, offset++); n > 0; n = tvb_get_uint8(tvb, offset++) )
		{
			wmem_array_append(buf, tvb_get_ptr(tvb, offset, n), n);
			offset += n;
		}
	}
	else if ( first < TNS_DALC_ABSENT )
	{
		/* in place: an attribute's bytes can be pointed at */
		base = offset + 1;
		wmem_array_append(buf, tvb_get_ptr(tvb, base, first), first);
		offset = base + first;
	}
	else
		return offset + get_dalc_custom(tvb, pinfo, offset, NULL);

	img = (const uint8_t *)wmem_array_get_raw(buf);
	len = (int)wmem_array_get_count(buf);
	proto_tree_add_bytes_with_length(tree, hf_tns_data_kod_image, tvb, start, offset - start, img, len);
	if ( sys_type != TNS_KOD_KOTTD || len < 7 || img[0] != 0x85 || img[2] != 0xfe )
		return offset;

	pos = 7;
	for ( int attr = 0; attr <= 4 && pos < len; attr++ )
	{
		uint32_t alen = img[pos++];
		int item_start = start, item_len = offset - start;

		if ( alen == 0xff )
			continue;
		if ( alen == 0xfe )
		{
			if ( len - pos < 4 )
				break;
			alen = pntohu32(img + pos);
			pos += 4;
		}
		if ( alen > (uint32_t)(len - pos) )
			break;
		if ( base >= 0 )
		{
			item_start = base + pos;
			item_len = (int)alen;
		}
		switch ( attr )
		{
			case 1:
				schema = (const char *)get_utf_8_string(pinfo->pool, img + pos, (int)alen);
				proto_tree_add_string(tree, hf_tns_data_kod_schema, tvb, item_start, item_len, schema);
				break;
			case 2:
				name = (const char *)get_utf_8_string(pinfo->pool, img + pos, (int)alen);
				proto_tree_add_string(tree, hf_tns_data_kod_name, tvb, item_start, item_len, name);
				break;
			case 3:
				proto_tree_add_string(tree, hf_tns_data_kod_version, tvb, item_start, item_len,
					(const char *)get_utf_8_string(pinfo->pool, img + pos, (int)alen));
				break;
			case 4:
				if ( alen == 2 )
					proto_tree_add_uint(tree, hf_tns_data_kod_typecode, tvb, item_start, item_len, pntohu16(img + pos));
				break;
			default:
				break;
		}
		pos += (int)alen;
	}
	if ( name )
		col_append_fstr(pinfo->cinfo, COL_INFO, " [%s%s%s]", schema ? schema : "", schema ? "." : "", name);
	return offset;
}

/* A type table of big-endian 16-bit values, as an OCI client sends it to
 * 11.1: each entry a run of values ended by a 0 - the type, the
 * conversion type, any further types it converts from, and the
 * representation, or the type alone - and the table ended by a 0 of its
 * own. Returns the offset past it. */
static int dissect_tns_dty_ub2_runs(tvbuff_t *tvb, proto_tree *tree, int offset)
{
	proto_item *ov_item;
	proto_tree *ov_tree;
	int ov_start = offset;

	ov_item = proto_tree_add_item(tree, hf_tns_data_setdt_overrides, tvb, offset, -1, ENC_NA);
	ov_tree = proto_item_add_subtree(ov_item, ett_tns_setdt_overrides);
	while ( tvb_reported_length_remaining(tvb, offset) >= 2 )
	{
		proto_tree *e_tree;
		proto_item *e_item;
		uint16_t type = tvb_get_ntohs(tvb, offset);
		int e_start = offset, n = 0;

		if ( type == 0 )
		{
			offset += 2;
			break;
		}
		e_tree = proto_tree_add_subtree_format(ov_tree, tvb, offset, -1, ett_tns_setdt_override, &e_item,
			"Type %u (%s)", type, val_to_str_const(type, tns_data_types, "unknown"));
		proto_tree_add_item(e_tree, hf_tns_data_setdt_type, tvb, offset, 2, ENC_BIG_ENDIAN);
		offset += 2;
		/* the values after the type, up to the run's 0 */
		while ( tvb_reported_length_remaining(tvb, offset + 2 * n) >= 2 && tvb_get_ntohs(tvb, offset + 2 * n) != 0 )
			n++;
		if ( n > 0 )
			proto_tree_add_item(e_tree, hf_tns_data_setdt_conv_type, tvb, offset, 2, ENC_BIG_ENDIAN);
		for ( int i = 1; i < n - 1; i++ )
			proto_tree_add_item(e_tree, hf_tns_data_setdt_conv_source, tvb, offset + 2 * i, 2, ENC_BIG_ENDIAN);
		if ( n > 1 )
			proto_tree_add_item(e_tree, hf_tns_data_setdt_rep, tvb, offset + 2 * (n - 1), 2, ENC_BIG_ENDIAN);
		offset += 2 * n;
		if ( tvb_reported_length_remaining(tvb, offset) >= 2 )
			offset += 2;
		proto_item_set_len(e_item, offset - e_start);
	}
	proto_item_set_len(ov_item, offset - ov_start);
	return offset;
}

/* The 11-byte time zone block of an OCI client's data-type round, in the
 * request and the reply alike: the hours, minutes and seconds of the
 * offset from UTC at bytes 4 to 6, each biased by 60. Returns the offset
 * past it. */
static int dissect_tns_dty_tz(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset)
{
	int h, m, sec;
	bool negative;

	proto_tree_add_item(tree, hf_tns_data_setdt_tz, tvb, offset, 11, ENC_NA);
	h = tvb_get_uint8(tvb, offset + 4) - 60;
	m = tvb_get_uint8(tvb, offset + 5) - 60;
	sec = tvb_get_uint8(tvb, offset + 6) - 60;
	/* JDBC thin 11.2 sends a block whose seventh byte is 0x80, not an
	 * offset; how it is laid out is not known. */
	if ( abs(h) > 59 || abs(m) > 59 || abs(sec) > 59 )
		return offset + 11;
	negative = h < 0 || m < 0 || sec < 0;
	proto_item_set_generated(proto_tree_add_string(tree, hf_tns_data_setdt_tz_offset, tvb, offset + 4, 3,
		wmem_strdup_printf(pinfo->pool, "%c%02d:%02d:%02d", negative ? '-' : '+', abs(h), abs(m), abs(sec))));
	return offset + 11;
}

/* Read the error text after an OCI status block: a length byte for up to
 * 252 bytes, else 0xFE and chunks until a zero length. The chunk lengths
 * are single bytes from an 11g server and ub4 LE from an 18c one, and
 * which a server sends is not its field version but a capability not yet
 * identified. The text holds no zero bytes and a message never runs to
 * 64K, so the two zero high bytes of a ub4 LE length tell it from a ub1
 * length followed by text. Returns the bytes consumed; *out_str gets the
 * text, or NULL. */
static int tns_oci_error_text(tvbuff_t *tvb, packet_info *pinfo, int offset, const char **out_str)
{
	wmem_strbuf_t *strbuf;
	bool ub4_lengths;
	int o;

	if ( tvb_get_uint8(tvb, offset) != 0xfe )
		return get_dalc_custom(tvb, pinfo, offset, out_str);

	ub4_lengths = tvb_bytes_exist(tvb, offset + 1, 4) && tvb_get_letohs(tvb, offset + 3) == 0;
	strbuf = wmem_strbuf_new(pinfo->pool, "");
	o = offset + 1;
	while ( tvb_reported_length_remaining(tvb, o) > 0 )
	{
		int chunk_len;
		if ( ub4_lengths )
		{
			chunk_len = (int)MIN(tvb_get_letohl(tvb, o), INT_MAX);
			o += 4;
		}
		else
		{
			chunk_len = tvb_get_uint8(tvb, o);
			o += 1;
		}
		if ( chunk_len == 0 )
			break;
		wmem_strbuf_append(strbuf, (const char *)tvb_get_string_enc(pinfo->pool, tvb, o, chunk_len, ENC_UTF_8|ENC_NA));
		o += chunk_len;
	}
	*out_str = wmem_strbuf_get_str(strbuf);
	return o - offset;
}

/* Decode a REF CURSOR OUT value as a server sends it to an OCI client: a
 * lead byte (0x4c, from a 10g server 0x3c), the describe of the cursor's
 * result set and its trailer, the ub4 cursor id the client then executes
 * to fetch the rows, and the ub2 return code. The describe is read once to
 * size the item and again to show it. Returns the new offset. */
static int dissect_tns_oci_refcursor_out(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int offset, uint32_t idx)
{
	unsigned fv = tns_field_version(pinfo);
	bool band_12c = fv ? fv >= TNS_FV_12_1 : tns_is_oci_12c(pinfo);
	bool fv_11_2 = !fv || fv >= TNS_FV_11_2;
	proto_item *ci;
	proto_tree *ct;
	uint32_t cursor;
	int end;

	end = dissect_tns_oci_describe_body(tvb, pinfo, NULL, offset + 1, band_12c, fv_11_2);
	cursor = tvb_get_letohl(tvb, end);
	end += 4 + 2;
	/* a cursor the block left unopened, or closed, has no columns */
	if ( tvb_get_letohl(tvb, offset + 1 + 4) == 0 )
		ci = proto_tree_add_bytes_format(tree, hf_tns_data_bind_value, tvb, offset, end - offset, NULL,
			"Bind %u (REFCURSOR): not open", idx);
	else
		ci = proto_tree_add_bytes_format(tree, hf_tns_data_bind_value, tvb, offset, end - offset, NULL,
			"Bind %u (REFCURSOR): cursor %u", idx, cursor);
	ct = proto_item_add_subtree(ci, ett_tns_value);
	offset = dissect_tns_oci_describe_body(tvb, pinfo, ct, offset + 1, band_12c, fv_11_2);
	proto_tree_add_item(ct, hf_tns_cursor, tvb, offset, 4, ENC_LITTLE_ENDIAN);
	offset += 4;
	proto_tree_add_item(ct, hf_tns_data_bind_oci_return_code, tvb, offset, 2, ENC_LITTLE_ENDIAN);
	return offset + 2;
}

/* Decode a server message to an OCI client. Its integers are fixed-width
 * little-endian, so only the status messages, whose layout is known, are
 * decoded; the rest is left to the data dissector. Returns the new
 * offset. */
static int dissect_tns_oci_message(tvbuff_t *tvb, int offset, packet_info *pinfo, proto_tree *data_tree, unsigned data_func_id, tns_msg_ctx_t *ctx)
{
	switch ( data_func_id )
	{
		case SQLNET_SET_DATATYPES:
			/* The answer to an OCI client's data-type round: the
			 * database's time zone block and, when the client sent one,
			 * the timezone file version as a ub4 BE. */
			if ( !tvb_bytes_exist(tvb, offset, 11) )
				return offset;
			offset = dissect_tns_dty_tz(tvb, pinfo, data_tree, offset);
			if ( tvb_bytes_exist(tvb, offset, 4) )
			{
				proto_tree_add_item(data_tree, hf_tns_data_setdt_tzfile, tvb, offset, 4, ENC_BIG_ENDIAN);
				offset += 4;
			}
			return offset;

		case SQLNET_INVOKE_USER_CB:
		{
			/* A message of a TTI_KOD reply: a by-name reply's header,
			 * then a record per type descriptor, then the status. A
			 * TEXT is a ub4 count, a length byte and the text. The
			 * header: a ub4 2, the schema (the connected user's, even
			 * for a SYS type), a ub4 0, the name, a byte, the REF of the
			 * type and 01 00, with four zero bytes more at the 12c band.
			 * A record: the REF of the system type the descriptor is an
			 * instance of, a byte, the REF of the type described, a
			 * byte, a 24-byte descriptor behind a ub4 length (a bare 35
			 * bytes at the 12c band), 00 01 00, the image's ub4 length,
			 * 09 00, and the image. */
			tns_call_t *call = tns_answered_call(pinfo);
			proto_tree *kod_tree;
			proto_item *kod_item;
			const char *schema, *name;
			int start = offset - 1, sys_type;
			uint8_t kind;

			if ( !call || call->func != TTI_KOD )
				return offset;
			kind = tvb_get_uint8(tvb, offset);
			kod_tree = proto_tree_add_subtree(data_tree, tvb, start, -1, ett_tns_kod, &kod_item,
				kind == TNS_KOD_HEADER ? "Object Type Header" : "Object Type Record");
			proto_tree_add_item(kod_tree, hf_tns_data_kod_kind, tvb, offset, 1, ENC_NA);
			col_append_fstr(pinfo->cinfo, COL_INFO, " (%s)", val_to_str_const(kind, tns_kod_kinds, "unknown"));
			offset += 1;
			if ( kind == TNS_KOD_HEADER )
			{
				offset += 4;
				offset = dissect_tns_kod_text(tvb, pinfo, kod_tree, offset, hf_tns_data_kod_schema, &schema);
				offset += 4;
				offset = dissect_tns_kod_text(tvb, pinfo, kod_tree, offset, hf_tns_data_kod_name, &name);
				offset += 1;
				offset = dissect_tns_kod_ref(tvb, kod_tree, offset, hf_tns_data_kod_oid, NULL);
				offset += tvb_bytes_exist(tvb, offset + 2, 1) && tvb_get_uint8(tvb, offset + 2) == 0 ? 6 : 2;
				if ( name )
					col_append_fstr(pinfo->cinfo, COL_INFO, " [%s%s%s]", schema ? schema : "", schema ? "." : "", name);
			}
			else if ( kind == TNS_KOD_RECORD )
			{
				offset = dissect_tns_kod_ref(tvb, kod_tree, offset, hf_tns_data_kod_type_oid, &sys_type);
				offset += 1;
				offset = dissect_tns_kod_ref(tvb, kod_tree, offset, hf_tns_data_kod_oid, NULL);
				offset += 1;
				offset += tvb_get_letohl(tvb, offset) == 24 ? 4 + 24 : 35;
				offset += 3 + 4 + 2;
				offset = dissect_tns_kod_image(tvb, pinfo, kod_tree, offset, sys_type);
			}
			else
				return offset;
			proto_item_set_len(kod_item, offset - start);
			ctx->walk = true;
			return offset;
		}

		case SQLNET_IOVEC_4FAST_UPI:
		{
			/* TTI_IOV, answering a PL/SQL block with OUT binds: a
			 * 50-byte header, counting the message id, with the bind
			 * count in its fifth byte and the rest constants and the
			 * instance's state; one direction byte per bind, as thin
			 * has them; then a TTI_RXD row of the OUT and IN OUT values
			 * in bind order, typed by the execute this answers: an IN
			 * bind has none. A scalar is a value as
			 * the client binds it, then a ub2 return code; a REF CURSOR
			 * comes in its own form. A LOB's and an object's are not
			 * decoded, and the row stops there. */
			const tns_call_t *call = tns_answered_call(pinfo);
			proto_tree *dir_tree, *ob_tree;
			proto_item *ob_item;
			int dirs = offset - 1 + TNS_OCI_IOV_HEADER_LEN, start;
			uint32_t num_binds;
			bool stop = false;

			if ( !tvb_bytes_exist(tvb, offset - 1 + TNS_OCI_IOV_BIND_COUNT, 1) )
				return offset;
			proto_tree_add_item_ret_uint(data_tree, hf_tns_data_iov_num_binds, tvb,
				offset - 1 + TNS_OCI_IOV_BIND_COUNT, 1, ENC_NA, &num_binds);
			if ( !tvb_bytes_exist(tvb, dirs, num_binds + 1)
				|| tvb_get_uint8(tvb, dirs + num_binds) != SQLNET_ROW_TRANSF_DATA )
				return offset;
			offset = dirs;
			dir_tree = proto_tree_add_subtree(data_tree, tvb, offset, num_binds, ett_tns_iov, NULL, "Bind Directions");
			for ( uint32_t i = 0; i < num_binds; i++ )
				proto_tree_add_item(dir_tree, hf_tns_data_iov_bind_dir, tvb, offset + i, 1, ENC_NA);
			offset += num_binds;
			if ( !call || !call->binds || call->num_binds != num_binds )
				return offset;

			start = offset;
			offset += 1; /* TTI_RXD token */
			ob_tree = proto_tree_add_subtree(data_tree, tvb, start, -1, ett_tns_out_binds, &ob_item, "Out Binds");
			for ( uint32_t i = 0; i < num_binds && !stop; i++ )
			{
				const tns_column_t *col = &call->binds[i];
				int v_start = offset;

				if ( tvb_get_uint8(tvb, dirs + i) == TNS_BIND_DIR_INPUT )
					continue;
				if ( tvb_reported_length_remaining(tvb, offset) <= 0 )
					stop = true;
				else if ( col->type == TNS_DATATYPE_REFCURSOR )
					offset = dissect_tns_oci_refcursor_out(tvb, pinfo, ob_tree, offset, i + 1);
				else if ( tns_oci_bind_is_plain(col->type) && !col->is_array
					&& !(tvb_get_uint8(tvb, offset) == 0xfe && tns_field_version(pinfo) >= TNS_FV_12_1) )
				{
					offset = dissect_tns_value(tvb, pinfo, ob_tree, offset, col->type, col->csform,
						TNS_VALUE_OUT, i + 1, hf_tns_data_bind_value, "Bind");
					proto_tree_add_item(ob_tree, hf_tns_data_bind_oci_return_code, tvb, offset, 2, ENC_LITTLE_ENDIAN);
					offset += 2;
				}
				else
					stop = true;
				if ( offset <= v_start )
					stop = true;
			}
			proto_item_set_len(ob_item, offset - start);
			ctx->walk = !stop;
			return offset;
		}

		case SQLNET_IMPLICIT_RESULTS:
		{
			/* The result sets a PL/SQL block returned with
			 * DBMS_SQL.RETURN_RESULT, as an OCI client gets them: thin's
			 * block at fixed widths. A ub4 count, then per result a
			 * length-prefixed preamble, a zero byte where a REF CURSOR
			 * OUT value has its lead byte, the describe and the ub4
			 * cursor id, which sqlplus then executes by id to fetch the
			 * rows. Implicit results came with 12.1, so the describe is
			 * at the 12c band. */
			uint32_t num;

			proto_tree_add_item_ret_uint(data_tree, hf_tns_data_irs_num_results, tvb, offset, 4,
				ENC_LITTLE_ENDIAN, &num);
			offset += 4;
			for ( uint32_t i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				proto_tree *rs_tree;
				proto_item *rs_item;
				int rs_start = offset;
				uint32_t cursor;

				rs_tree = proto_tree_add_subtree_format(data_tree, tvb, offset, -1,
					ett_tns_irs, &rs_item, "Result Set %u", i + 1);
				offset += 1 + tvb_get_uint8(tvb, offset);
				offset += 1;
				offset = dissect_tns_oci_describe_body(tvb, pinfo, rs_tree, offset, true, true);
				proto_tree_add_item_ret_uint(rs_tree, hf_tns_cursor, tvb, offset, 4, ENC_LITTLE_ENDIAN, &cursor);
				offset += 4;
				proto_item_append_text(rs_item, ": cursor %u", cursor);
				proto_item_set_len(rs_item, offset - rs_start);
			}
			ctx->walk = true;
			return offset;
		}

		case SQLNET_DESCRIBE_INFO:
		{
			/* The describe of a query's columns, as an OCI client gets
			 * it: a cursor uuid and a time behind a ub4 LE length, a ub1
			 * from a 10g server, then the describe a REF CURSOR's value
			 * carries. The rows that follow are not decoded. */
			unsigned fv = tns_field_version(pinfo);
			bool band_12c = fv ? fv >= TNS_FV_12_1 : tns_is_oci_12c(pinfo);
			bool fv_11_2 = !fv || fv >= TNS_FV_11_2;

			if ( fv_11_2 )
			{
				if ( !tvb_bytes_exist(tvb, offset, 4) )
					return offset;
				offset += 4 + tvb_get_letohl(tvb, offset);
			}
			else
				offset += 1 + tvb_get_uint8(tvb, offset);
			return dissect_tns_oci_describe_body(tvb, pinfo, data_tree, offset, band_12c, fv_11_2);
		}

		case SQLNET_RETURN_STATUS:
		{
			/* The OCI status block: 136 bytes, or a compact 24 for a
			 * query's execute status, the end of a fetch and a no-row
			 * status. Offsets count from the message id byte; a field
			 * this decoder skips is a constant or not understood. The
			 * error message follows the full form. At the 12c band the
			 * full form is 144 bytes: the error number again at 132 and
			 * a ub8 row count, the one sqlplus reports for a DML. */
			proto_tree *oer_tree;
			proto_item *oer_item;
			int base = offset - 1, remaining = tvb_reported_length_remaining(tvb, base);
			bool full = remaining >= 136, wide = false;
			uint32_t err_code;

			if ( remaining < 24 )
				return offset;
			err_code = tvb_get_letohl(tvb, base + 12);
			if ( remaining >= 144 )
				wide = tns_is_oci_12c(pinfo)
					|| (err_code != 0 && tvb_get_letohl(tvb, base + 132) == err_code)
					|| (err_code == 0 && remaining == 144);
			oer_tree = proto_tree_add_subtree(data_tree, tvb, base, wide ? 144 : full ? 136 : 24, ett_tns_oer, &oer_item,
				wide ? "Oracle Error Return (OCI, 12c band)" : full ? "Oracle Error Return (OCI)"
				: "Oracle Error Return (OCI, compact)");
			/* the call status, with the transaction bit set after a
			 * DML */
			tns_add_call_status_flags(
				proto_tree_add_item(oer_tree, hf_tns_data_oci_oer_status, tvb, base + 1, 1, ENC_NA),
				tvb, base + 1, 1, tvb_get_uint8(tvb, base + 1));
			proto_tree_add_item(oer_tree, hf_tns_data_oci_oer_seq, tvb, base + 5, 2, ENC_LITTLE_ENDIAN);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_rowcount, tvb, base + 8, 4, (int32_t)tvb_get_letohl(tvb, base + 8));
			proto_tree_add_int(oer_tree, hf_tns_data_oer_err_code, tvb, base + 12, 4, (int32_t)err_code);
			/* the statement's cursor, which the return parameters
			 * ahead of the status carry too */
			proto_tree_add_item(oer_tree, hf_tns_cursor, tvb, base + 18, 2, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(oer_tree, hf_tns_data_oci_oer_error_pos, tvb, base + 20, 1, ENC_NA);
			proto_tree_add_item(oer_tree, hf_tns_data_oci_oer_command, tvb, base + 22, 1, ENC_NA);
			if ( !full )
				return base + 24;
			/* The warning flags of the thin error block, at 27 where a
			 * DML's status has the rowid of the row it touched instead:
			 * the DML command types are INSERT, UPDATE, DELETE and
			 * UPSERT. */
			switch ( tvb_get_uint8(tvb, base + 22) )
			{
				case 2: case 6: case 7: case 189:
					break;
				default:
					tns_add_warn_flags(tvb, pinfo, oer_tree, base + 27);
					break;
			}
			/* the sequence number of the call this answers - the client's
			 * own, not the counter at offset 5 */
			proto_tree_add_item(oer_tree, hf_tns_data_oci_oer_call_seq, tvb, base + 49, 2, ENC_LITTLE_ENDIAN);
			offset = base + 136;
			if ( wide )
			{
				proto_tree_add_item(oer_tree, hf_tns_data_oer_err_num_ext, tvb, base + 132, 4, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(oer_tree, hf_tns_data_oer_rowcount_ext, tvb, base + 136, 8, ENC_LITTLE_ENDIAN);
				offset = base + 144;
			}
			if ( err_code != 0 && tvb_reported_length_remaining(tvb, offset) > 0 )
			{
				const char *msg = NULL;
				int msg_start = offset;
				offset += tns_oci_error_text(tvb, pinfo, offset, &msg);
				msg = tns_trim_message(pinfo, msg);
				if ( msg )
				{
					proto_tree_add_string(oer_tree, hf_tns_data_oer_message, tvb, msg_start, offset - msg_start, msg);
					col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", msg);
				}
				proto_item_set_len(oer_item, offset - base);
			}
			return offset;
		}

		case SQLNET_FUNCCOMPLETE:
			/* TTI_STA, answering a commit, a rollback or a logoff: a
			 * ub4 LE call status and a ub2 LE end-to-end sequence */
			if ( !tvb_bytes_exist(tvb, offset, 6) )
				return offset;
			tns_add_call_status_flags(
				proto_tree_add_item(data_tree, hf_tns_data_sta_call_status, tvb, offset, 4, ENC_LITTLE_ENDIAN),
				tvb, offset, 4, tvb_get_letohl(tvb, offset));
			proto_tree_add_item(data_tree, hf_tns_data_sta_seq, tvb, offset + 4, 2, ENC_LITTLE_ENDIAN);
			return offset + 6;

		default:
			return offset;
	}
}

/* Decode the body of one TTC message, whose id byte has already been
 * consumed. Sets ctx->walk when the decoder ended exactly on the
 * message's last byte, so the caller can step into whatever follows it.
 * Returns the new offset. */
static int dissect_tns_message(tvbuff_t *tvb, int offset, packet_info *pinfo, proto_tree *data_tree, bool is_request, unsigned data_func_id, tns_msg_ctx_t *ctx)
{
	/* The thin decoders below would misread the fixed-width integers of
	 * a server talking to an OCI client. */
	if ( !is_request && data_func_id != SQLNET_SNS && data_func_id != SQLNET_RETURN_OPI_PARAM
		&& tns_is_oci(pinfo) )
		return dissect_tns_oci_message(tvb, offset, pinfo, data_tree, data_func_id, ctx);

	/* Handle data functions that have more than just ID */
	switch (data_func_id)
	{
		case SQLNET_SET_PROTOCOL:
		{
			proto_tree *versions_tree;
			proto_item *ti;
			char sep;
			if ( is_request )
			{
				versions_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1, ett_tns_acc_versions, &ti, "Accepted Versions");
				sep = ':';
				for (;;) {
					/*
					 * Add each accepted version as a
					 * separate item.
					 */
					uint8_t vers;

					vers = tvb_get_uint8(tvb, offset);
					if (vers == 0) {
						/*
						 * A version of 0 terminates
						 * the list.
						 */
						break;
					}
					proto_item_append_text(ti, "%c %u", sep, vers);
					sep = ',';
					proto_tree_add_uint(versions_tree, hf_tns_data_setp_acc_version, tvb, offset, 1, vers);
					offset += 1;
				}
				offset += 1; /* skip the 0 terminator */
				proto_item_set_end(ti, tvb, offset);
				proto_tree_add_item(data_tree, hf_tns_data_setp_cli_plat, tvb, offset, -1, ENC_ASCII);

				return tvb_reported_length(tvb); /* skip call_data_dissector */
			}
			else
			{
				unsigned len;
				versions_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1, ett_tns_acc_versions, &ti, "Versions");
				sep = ':';
				for (;;) {
					/*
					 * Add each version as a separate item.
					 */
					uint8_t vers;

					vers = tvb_get_uint8(tvb, offset);
					if (vers == 0) {
						/*
						 * A version of 0 terminates
						 * the list.
						 */
						break;
					}
					proto_item_append_text(ti, "%c %u", sep, vers);
					sep = ',';
					proto_tree_add_uint(versions_tree, hf_tns_data_setp_version, tvb, offset, 1, vers);
					offset += 1;
				}
				offset += 1; /* skip the 0 terminator */
				proto_item_set_end(ti, tvb, offset);
				proto_tree_add_item_ret_length(data_tree, hf_tns_data_setp_banner, tvb, offset, -1, ENC_ASCII|ENC_NA, &len);
				offset += len;

				/* After the banner: the server's charset (LE), flags, a
				 * count of 5-byte elements (LE), the "fdo" block (a BE
				 * length) whose tail names the national charset, and the
				 * server's compile and runtime capabilities, each behind a
				 * length byte. Capability 7 is the highest TTC field
				 * version the server offers. */
				if ( tvb_reported_length_remaining(tvb, offset) < 5 )
					break;
				proto_tree_add_item(data_tree, hf_tns_data_setp_charset, tvb, offset, 2, ENC_LITTLE_ENDIAN);
				offset += 2;
				proto_tree_add_item(data_tree, hf_tns_data_setp_flags, tvb, offset, 1, ENC_NA);
				offset += 1;
				unsigned num_elem = tvb_get_letohs(tvb, offset);
				offset += 2 + 5 * num_elem;
				unsigned fdo_len = tvb_get_ntohs(tvb, offset);
				offset += 2;
				if ( fdo_len >= 7 )
				{
					unsigned ix = 6 + tvb_get_uint8(tvb, offset + 5) + tvb_get_uint8(tvb, offset + 6);
					if ( ix + 5 <= fdo_len )
						proto_tree_add_item(data_tree, hf_tns_data_setp_ncharset, tvb, offset + ix + 3, 2, ENC_BIG_ENDIAN);
				}
				offset += fdo_len;
				uint8_t caps_len = tvb_get_uint8(tvb, offset);
				proto_tree_add_item(data_tree, hf_tns_data_setp_compile_caps, tvb, offset, 1 + caps_len, ENC_NA);
				if ( caps_len > TNS_CCAP_FIELD_VERSION )
				{
					proto_tree_add_item(data_tree, hf_tns_data_setp_field_version, tvb,
						offset + 1 + TNS_CCAP_FIELD_VERSION, 1, ENC_NA);
					if ( !PINFO_FD_VISITED(pinfo) )
						tns_get_conv_info(pinfo)->server_field_version =
							tvb_get_uint8(tvb, offset + 1 + TNS_CCAP_FIELD_VERSION);
				}
				offset += 1 + caps_len;
				caps_len = tvb_get_uint8(tvb, offset);
				proto_tree_add_item(data_tree, hf_tns_data_setp_runtime_caps, tvb, offset, 1 + caps_len, ENC_NA);
				offset += 1 + caps_len;
				ctx->walk = true;
			}
			break;
		}

		case SQLNET_SET_DATATYPES:
		{
			/* TTI_DTY: Data Type Negotiation, sent right after TTI_PRO
			 * during the TTC handshake. The client tells the server its
			 * capabilities and, for each native Oracle data type it
			 * understands, the wire representation it wants. Layout
			 * cross-referenced with python-oracledb.
			 *
			 *   charset_in        2 bytes LE   NLS_LANGUAGE charset id
			 *   charset_out       2 bytes LE   NLS_NCHAR   charset id
			 *   flag              1 byte       capability flag (1 = std)
			 *   compile caps      a length byte and the capabilities
			 *   runtime caps      a length byte and the capabilities
			 *   type entries      until a 0 type
			 *
			 * The entries are single bytes from an 11g client - (type,
			 * conversion type, representation, 0), or just (type, 0) - and
			 * big-endian 16-bit fields (type, conversion type,
			 * representation, 0) from a 12c+ one; a table of 16-bit
			 * entries opens with a zero byte. The single-byte table opens
			 * with an identity map - (N, N, 1, 0) for each type N - that
			 * is shown whole. */
			proto_tree *caphdr_tree, *ov_tree;
			proto_item *caphdr_item, *ov_item;
			uint32_t dty_flag;
			uint8_t caps_len;
			unsigned dty_fv = 0;

			if ( !is_request )
			{
				/* The server's reply: the database's time zone block
				 * and the timezone file version when the client asked
				 * for them, then, from 12.1 or when the client asked for
				 * it, 16-bit (type, conversion type) pairs - with four
				 * more bytes when the conversion type is not 0 - up to a
				 * 0 type. */
				tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
				if ( tns_info->dty_tz && tvb_bytes_exist(tvb, offset, 11) )
				{
					offset = dissect_tns_dty_tz(tvb, pinfo, data_tree, offset);
					if ( tns_info->dty_tz_file && tvb_bytes_exist(tvb, offset, 4) )
					{
						proto_tree_add_item(data_tree, hf_tns_data_setdt_tzfile, tvb, offset, 4, ENC_BIG_ENDIAN);
						offset += 4;
					}
				}
				if ( tns_field_version(pinfo) < TNS_FV_12_1 && !tns_info->dty_ub2 )
					break;
				while ( tvb_reported_length_remaining(tvb, offset) >= 2 )
				{
					uint16_t type = tvb_get_ntohs(tvb, offset);
					uint16_t conv;
					if ( type == 0 )
					{
						offset += 2;
						ctx->walk = true;
						break;
					}
					conv = tvb_get_ntohs(tvb, offset + 2);
					proto_tree *e_tree = proto_tree_add_subtree_format(data_tree, tvb, offset, conv ? 8 : 4,
						ett_tns_setdt_override, NULL, "Type %u (%s)",
						type, val_to_str_const(type, tns_data_types, "unknown"));
					proto_tree_add_item(e_tree, hf_tns_data_setdt_type, tvb, offset, 2, ENC_BIG_ENDIAN);
					proto_tree_add_item(e_tree, hf_tns_data_setdt_conv_type, tvb, offset + 2, 2, ENC_BIG_ENDIAN);
					if ( conv )
						proto_tree_add_item(e_tree, hf_tns_data_setdt_rep, tvb, offset + 4, 2, ENC_BIG_ENDIAN);
					offset += conv ? 8 : 4;
				}
				break;
			}

			proto_tree_add_item(data_tree, hf_tns_data_setdt_charset_in, tvb, offset, 2, ENC_LITTLE_ENDIAN);
			offset += 2;
			proto_tree_add_item(data_tree, hf_tns_data_setdt_charset_out, tvb, offset, 2, ENC_LITTLE_ENDIAN);
			offset += 2;
			proto_tree_add_item_ret_uint(data_tree, hf_tns_data_setdt_flag, tvb, offset, 1, ENC_BIG_ENDIAN, &dty_flag);
			offset += 1;

			caps_len = tvb_get_uint8(tvb, offset);
			caphdr_item = proto_tree_add_item(data_tree, hf_tns_data_setdt_caphdr, tvb, offset, 1 + caps_len, ENC_NA);
			caphdr_tree = proto_item_add_subtree(caphdr_item, ett_tns_setdt_caphdr);
			if ( caps_len >= 2 )
			{
				proto_tree_add_item(caphdr_tree, hf_tns_data_setdt_caphdr_version, tvb, offset, 3, ENC_BIG_ENDIAN);
				proto_tree_add_item(caphdr_tree, hf_tns_data_setdt_caphdr_flags, tvb, offset + 3, caps_len - 2, ENC_NA);
			}
			/* The header opens with the length of the client's compile
			 * capabilities, and capability 7 is the TTC field version.
			 * A thin client has already lowered it to the server's, but
			 * an OCI 11.2 client sends its own, 11.2, to a 10g server as
			 * well, and the connection then runs at the lower of the
			 * two. */
			if ( caps_len > TNS_CCAP_FIELD_VERSION )
			{
				unsigned server_fv = tns_server_field_version(pinfo);
				uint8_t fv = tvb_get_uint8(tvb, offset + 1 + TNS_CCAP_FIELD_VERSION);
				proto_tree_add_item(caphdr_tree, hf_tns_data_setdt_field_version, tvb,
					offset + 1 + TNS_CCAP_FIELD_VERSION, 1, ENC_NA);
				dty_fv = server_fv != 0 ? MIN(fv, server_fv) : fv;
				if ( !PINFO_FD_VISITED(pinfo) )
					tns_get_conv_info(pinfo)->field_version = (uint8_t)dty_fv;
			}
			if ( caps_len > TNS_CCAP_UB2_DTY && !PINFO_FD_VISITED(pinfo) )
				tns_get_conv_info(pinfo)->dty_ub2 = tvb_get_uint8(tvb, offset + 1 + TNS_CCAP_UB2_DTY) != 0;
			offset += 1 + caps_len;

			/* runtime capabilities */
			caps_len = tvb_get_uint8(tvb, offset);
			proto_tree_add_item(data_tree, hf_tns_data_setdt_tblhdr, tvb, offset, 1 + caps_len, ENC_NA);
			bool rcap_tz = caps_len > TNS_RCAP_TZ && tvb_get_uint8(tvb, offset + 1 + TNS_RCAP_TZ) != 0;
			bool rcap_tz_file = caps_len >= TNS_RCAP_LEN_TZ_FILE;
			offset += 1 + caps_len;

			if ( dty_flag & TNS_DTY_ENCODING_OCI )
			{
				/* An OCI client - sqlplus, thick python-oracledb - sends
				 * no type table: the server keeps its own representations,
				 * the fixed-width integers of the OCI dialect, which this
				 * flag is the first sign of. sqlplus sends it as 2, and an
				 * OCI 11.2 program as 0x83, whose other bits are not
				 * understood. In the table's place come the session's
				 * time zone block, from 11.2 on a ub4 BE timezone file
				 * version, and the national charset as a little-endian
				 * ub2. To 11.1, which does not offer to go without it,
				 * the type table follows them all the same. */
				if ( !PINFO_FD_VISITED(pinfo) )
					tns_get_conv_info(pinfo)->oci_dialect = true;
				offset = dissect_tns_dty_tz(tvb, pinfo, data_tree, offset);
				if ( (dty_fv == 0 || dty_fv >= TNS_FV_11_2) && tvb_reported_length_remaining(tvb, offset) >= 6 )
				{
					proto_tree_add_item(data_tree, hf_tns_data_setdt_tzfile, tvb, offset, 4, ENC_BIG_ENDIAN);
					offset += 4;
				}
				proto_tree_add_item(data_tree, hf_tns_data_setdt_ncharset, tvb, offset, 2, ENC_LITTLE_ENDIAN);
				offset += 2;
				if ( tvb_reported_length_remaining(tvb, offset) >= 2 )
					offset = dissect_tns_dty_ub2_runs(tvb, data_tree, offset);
				break;
			}

			/* A thin client that sets RCAP_TZ, JDBC thin 11.2, sends the
			 * time zone block and, with 7 runtime capabilities, the
			 * timezone file version ahead of its table. */
			if ( !PINFO_FD_VISITED(pinfo) )
			{
				tns_get_conv_info(pinfo)->dty_tz = rcap_tz;
				tns_get_conv_info(pinfo)->dty_tz_file = rcap_tz && rcap_tz_file;
			}
			if ( rcap_tz && tvb_bytes_exist(tvb, offset, 11) )
			{
				offset = dissect_tns_dty_tz(tvb, pinfo, data_tree, offset);
				if ( rcap_tz_file && tvb_bytes_exist(tvb, offset, 4) )
				{
					proto_tree_add_item(data_tree, hf_tns_data_setdt_tzfile, tvb, offset, 4, ENC_BIG_ENDIAN);
					offset += 4;
				}
			}

			ov_item = proto_tree_add_item(data_tree, hf_tns_data_setdt_overrides, tvb, offset, -1, ENC_NA);
			ov_tree = proto_item_add_subtree(ov_item, ett_tns_setdt_overrides);
			int ov_start = offset;
			if ( tvb_reported_length_remaining(tvb, offset) > 0 && tvb_get_uint8(tvb, offset) == 0 )
			{
				/* 16-bit entries */
				while ( tvb_reported_length_remaining(tvb, offset) >= 2 )
				{
					uint16_t type = tvb_get_ntohs(tvb, offset);
					if ( type == 0 )
					{
						offset += 2;
						break;
					}
					proto_tree *e_tree = proto_tree_add_subtree_format(ov_tree, tvb, offset, 8,
						ett_tns_setdt_override, NULL, "Type %u (%s)",
						type, val_to_str_const(type, tns_data_types, "unknown"));
					proto_tree_add_item(e_tree, hf_tns_data_setdt_type, tvb, offset, 2, ENC_BIG_ENDIAN);
					proto_tree_add_item(e_tree, hf_tns_data_setdt_conv_type, tvb, offset + 2, 2, ENC_BIG_ENDIAN);
					proto_tree_add_item(e_tree, hf_tns_data_setdt_rep, tvb, offset + 4, 2, ENC_BIG_ENDIAN);
					offset += 8;
				}
				proto_item_set_len(ov_item, offset - ov_start);
			/* in a fast-authentication bundle the session key request
			 * follows */
			ctx->walk = true;
				break;
			}

			/* the identity run of the single-byte table */
			int id_start = offset;
			while ( tvb_bytes_exist(tvb, offset, 4) && tvb_get_uint8(tvb, offset) != 0
				&& tvb_get_uint8(tvb, offset) == tvb_get_uint8(tvb, offset + 1)
				&& tvb_get_uint8(tvb, offset + 2) == 1 && tvb_get_uint8(tvb, offset + 3) == 0 )
				offset += 4;
			if ( offset > id_start )
				proto_tree_add_item(data_tree, hf_tns_data_setdt_idmap, tvb, id_start, offset - id_start, ENC_NA);
			ov_start = offset;

			/* Walk type-override entries until the 0 terminator. Each
			 * entry is (client_type, server_repr[, format]); a 0 in the
			 * server_repr slot marks a short "client knows the id but
			 * has no override" entry. */
			while ( tvb_reported_length_remaining(tvb, offset) > 0 )
			{
				uint8_t client_type = tvb_get_uint8(tvb, offset);
				if ( client_type == 0 )
				{
					proto_tree_add_item(ov_tree, hf_tns_data_setdt_override_client, tvb, offset, 1, ENC_BIG_ENDIAN);
					offset += 1;
					break;
				}
				uint8_t repr = tvb_get_uint8(tvb, offset + 1);
				int entry_len = (repr == 0) ? 2 : 4;
				proto_tree *e_tree = proto_tree_add_subtree_format(ov_tree, tvb, offset, entry_len,
					ett_tns_setdt_override, NULL, "Type %u (%s)",
					client_type, val_to_str_const(client_type, tns_data_types, "unknown"));
				proto_tree_add_item(e_tree, hf_tns_data_setdt_override_client, tvb, offset, 1, ENC_BIG_ENDIAN);
				if ( entry_len == 4 )
				{
					proto_tree_add_item(e_tree, hf_tns_data_setdt_override_repr, tvb, offset + 1, 1, ENC_BIG_ENDIAN);
					proto_tree_add_item(e_tree, hf_tns_data_setdt_override_format, tvb, offset + 2, 1, ENC_BIG_ENDIAN);
				}
				offset += entry_len;
			}
			proto_item_set_len(ov_item, offset - ov_start);
			break;
		}

		case SQLNET_RETURN_STATUS:
		{
			/* TTI_OER: server-side end-of-call status block. Emitted at
			 * the end of every response — success or failure. Layout
			 * cross-referenced with python-oracledb's
			 * _process_error_info, in the Oracle 11g shape (no extended
			 * ub4 error number / ub8 rowcount that 12c+ adds).
			 *
			 * All multi-byte integers are stored in the ub4 variable-
			 * length form (see get_sb4_custom): first byte holds the
			 * value's width (0..4), followed by that many big-endian
			 * data bytes. */
			proto_tree *oer_tree;
			proto_item *oer_item;
			int oer_start = offset;
			int v;

			oer_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1, ett_tns_oer, &oer_item, "Oracle Error Return");

			/* call_status */
			offset += get_sb4_custom(tvb, offset, &v);
			tns_add_call_status_flags(
				proto_tree_add_int(oer_tree, hf_tns_data_oer_call_status, tvb, oer_start, offset - oer_start, v),
				tvb, oer_start, offset - oer_start, (uint32_t)v);
			/* end-to-end seq# (skipped) */
			offset += get_sb4_custom(tvb, offset, &v);
			/* rowcount: the rows the call applied, whether it went on
			 * to fail or not */
			int rc_start = offset;
			uint64_t rows_done;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_rowcount, tvb, rc_start, offset - rc_start, v);
			rows_done = (uint64_t)(uint32_t)v;
			/* err_code (ORA-NNNNN, 0 on success) */
			int ec_start = offset;
			int err_code = 0;
			offset += get_sb4_custom(tvb, offset, &err_code);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_err_code, tvb, ec_start, offset - ec_start, err_code);
			/* array elem error #1, #2 (skipped) */
			offset += get_sb4_custom(tvb, offset, &v);
			offset += get_sb4_custom(tvb, offset, &v);
			/* cursor_id */
			int ci_start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_cursor_id, tvb, ci_start, offset - ci_start, v);
			/* The status of an execute that opened a new cursor names it:
			 * its bind types now belong to that cursor id. */
			if ( !PINFO_FD_VISITED(pinfo) && v != 0 )
			{
				tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
				if ( tns_info->pending_binds )
				{
					wmem_map_insert(tns_info->cursor_binds, GUINT_TO_POINTER(v), tns_info->pending_binds);
					tns_info->pending_binds = NULL;
				}
			}
			/* error position (skipped) */
			offset += get_sb4_custom(tvb, offset, &v);
			/* 6 fields: sql_type, fatal, flags, user_cursor_opts,
			 * upi_param, warn_flags. All are single bytes except flags
			 * below 12.1, a variable-length ub2: 00 when zero, but two
			 * bytes once a warning (an aggregate that skipped NULLs)
			 * sets it. With no field version known, a byte that cannot
			 * be a ub2's width is the single-byte form. Five are
			 * diagnostic; the last is not. Its bit 0x20 says the
			 * statement created a PL/SQL object that compiled with
			 * errors - the call succeeded, the error code is 0 and the
			 * reply is otherwise indistinguishable from a clean one, so
			 * this bit is the only sign the object is invalid. */
			offset += 2;
			if ( tns_field_version(pinfo) < TNS_FV_12_1 && tvb_get_uint8(tvb, offset) <= 2 )
				offset += get_sb4_custom(tvb, offset, &v);
			else
				offset += 1;
			offset += 2;
			tns_add_warn_flags(tvb, pinfo, oer_tree, offset);
			offset += 1;
			/* The rowid of the last row the statement touched: ub4
			 * data object, ub2 relative file, a reserved byte, ub4
			 * block, ub2 slot. A zero block means there is none - a
			 * query, DDL, or a DML that touched no row. In a bigfile
			 * tablespace the file is 1024 here where a fetched ROWID
			 * says 0; both name the same row. */
			{
				int rid_start = offset, rba = 0, part = 0, block = 0, slot = 0;
				offset += get_sb4_custom(tvb, offset, &rba);
				offset += get_sb4_custom(tvb, offset, &part);
				offset += 1;
				offset += get_sb4_custom(tvb, offset, &block);
				offset += get_sb4_custom(tvb, offset, &slot);
				if ( block != 0 )
					proto_tree_add_string(oer_tree, hf_tns_data_oer_rowid, tvb, rid_start, offset - rid_start,
						tns_format_rowid(pinfo, (uint32_t)rba, (uint32_t)part, (uint32_t)block, (uint32_t)slot));
			}
			/* os error (skipped) */
			offset += get_sb4_custom(tvb, offset, &v);
			/* statement #, call # (1 byte each) */
			offset += 2;
			/* padding ub2 + successful iterations ub4 */
			offset += get_sb4_custom(tvb, offset, &v);
			offset += get_sb4_custom(tvb, offset, &v);
			/* oerrdd (logical rowid), a bytes_with_length — skipped */
			offset += get_field_with_length(tvb, pinfo, offset, NULL);

			/* Batch error arrays (array DML). The code and offset arrays
			 * are each a ub4 count followed by one DALC packing that many
			 * ub4 values back to back; the message array is a ub4 count,
			 * an indicator byte, and then that many str_with_length
			 * entries each with a 2-byte trailer. All three counts are
			 * zero for an ordinary statement. */
			int n_codes = 0, n_offs = 0, n_msgs = 0;
			int nb_start = offset;
			offset += get_sb4_custom(tvb, offset, &n_codes);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_n_batch_errcodes, tvb, nb_start, offset - nb_start, n_codes);
			if ( n_codes > 0 )
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			nb_start = offset;
			offset += get_sb4_custom(tvb, offset, &n_offs);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_n_batch_offsets, tvb, nb_start, offset - nb_start, n_offs);
			if ( n_offs > 0 )
				offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			nb_start = offset;
			offset += get_sb4_custom(tvb, offset, &n_msgs);
			proto_tree_add_int(oer_tree, hf_tns_data_oer_n_batch_messages, tvb, nb_start, offset - nb_start, n_msgs);
			if ( n_msgs > 0 )
			{
				offset += 1;
				for ( int i = 0; i < n_msgs; i++ )
				{
					offset += get_field_with_length(tvb, pinfo, offset, NULL);
					offset += 2;
				}
			}

			/* From 12.1 the block goes on with the error number and row
			 * count at their full widths (a ub4 and a ub8), and from 20.1
			 * with the SQL type and a server checksum. The extended error
			 * number is the one that says whether a message follows.
			 * The first pair follows the negotiated field version, the
			 * second the server's own release: a 21c or later server
			 * sends it even to a session that settled on 12.1 or 19c. */
			unsigned fv = tns_field_version(pinfo);
			unsigned server_fv = tns_server_field_version(pinfo);
			if ( fv >= TNS_FV_12_1 )
			{
				uint64_t rows = 0;
				int start = offset;
				offset += get_sb4_custom(tvb, offset, &err_code);
				proto_tree_add_uint(oer_tree, hf_tns_data_oer_err_num_ext, tvb, start, offset - start, err_code);
				start = offset;
				offset += get_ub8_custom(tvb, offset, &rows);
				proto_tree_add_uint64(oer_tree, hf_tns_data_oer_rowcount_ext, tvb, start, offset - start, rows);
				rows_done = rows;
			}
			if ( fv >= TNS_FV_12_1 && (server_fv ? server_fv : fv) >= TNS_FV_20_1 )
			{
				int start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_uint(oer_tree, hf_tns_data_oer_sql_type, tvb, start, offset - start, v);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_uint(oer_tree, hf_tns_data_oer_checksum, tvb, start, offset - start, v);
			}

			/* Trailing message DALC — present (and meaningful) only when
			 * err_code is non-zero. */
			if ( err_code != 0 && tvb_reported_length_remaining(tvb, offset) > 0 )
			{
				const char *msg = NULL;
				int msg_start = offset;
				offset += get_dalc_custom(tvb, pinfo, offset, &msg);
				msg = tns_trim_message(pinfo, msg);
				if ( msg )
				{
					proto_tree_add_string(oer_tree, hf_tns_data_oer_message, tvb, msg_start, offset - msg_start, msg);
					col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", msg);
				}
			}
			/* A call that failed part-way through - an array DML whose
			 * later iteration raised - still applied the rows before the
			 * one that raised, and this is where it says how many. */
			if ( err_code != 0 && rows_done != 0 )
				col_append_fstr(pinfo->cinfo, COL_INFO, " [%" PRIu64 " rows applied]", rows_done);
			proto_item_set_len(oer_item, offset - oer_start);
			/* With the field version known the block ends where it
			 * should, so an end-of-response marker after it can be read. */
			ctx->walk = fv != 0;
			break;
		}

		case SQLNET_FUNCCOMPLETE:
		{
			/* TTI_STA: a bare status, with no error block. It answers a
			 * commit, a rollback or a logoff: a ub4 call status and the
			 * ub2 end-to-end sequence number. */
			int v = 0, start;

			if ( is_request )
				break;

			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			tns_add_call_status_flags(
				proto_tree_add_uint(data_tree, hf_tns_data_sta_call_status, tvb, start, offset - start, v),
				tvb, start, offset - start, (uint32_t)v);
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(data_tree, hf_tns_data_sta_seq, tvb, start, offset - start, v);
			ctx->walk = true;
			break;
		}

		case SQLNET_LOB_FILE_DF:
		{
			/* LOB content: what a TTI_LOBOPS READ returns, ahead of the
			 * return parameters. Raw bytes for a BLOB or BFILE, the LOB's
			 * character set (usually UTF-16BE) for a CLOB. */
			int start = offset;

			if ( is_request )
				break;

			offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			if ( tvb_get_uint8(tvb, start) == 0xfe ) /* chunked: shown whole */
				proto_tree_add_item(data_tree, hf_tns_data_lob_data, tvb, start, offset - start, ENC_NA);
			else if ( offset - start > 1 )
				proto_tree_add_item(data_tree, hf_tns_data_lob_data, tvb, start + 1, offset - start - 1, ENC_NA);

			/* A CLOB's content is text; the locator the read named says
			 * how it is encoded. */
			const tns_call_t *call = tns_answered_call(pinfo);
			if ( call && call->func == TTI_LOBOPS && call->lob_flags_known
				&& (call->lob_flags[0] & (TNS_LOB_LOC_FLAGS_CLOB | TNS_LOB_LOC_FLAGS_NCLOB)) )
			{
				int len = 0;
				const uint8_t *data = tns_dalc_bytes(tvb, pinfo, start, &len);
				const uint8_t *text = NULL;

				if ( data && (call->lob_flags[0] & TNS_LOB_LOC_FLAGS_NCLOB) )
					text = get_utf_16_string(pinfo->pool, data, len, ENC_BIG_ENDIAN);
				else if ( data && (call->lob_flags[2] & TNS_LOB_LOC_FLAGS_VAR_LENGTH_CHARSET) )
					text = get_utf_16_string(pinfo->pool, data, len,
						(call->lob_flags[3] & TNS_LOB_LOC_FLAGS_LITTLE_ENDIAN) ? ENC_LITTLE_ENDIAN : ENC_BIG_ENDIAN);
				else if ( data )
					text = get_utf_8_string(pinfo->pool, data, len);
				if ( text )
					proto_item_set_generated(proto_tree_add_string(data_tree, hf_tns_data_lob_text, tvb,
						start, offset - start, (const char *)text));
			}
			ctx->walk = true;
			break;
		}

		case SQLNET_WARNING:
		{
			/* TTI_WRN: a warning that does not fail the call - PL/SQL
			 * compiled with errors, say. A ub2 warning number, a ub2
			 * message length and ub2 flags, then the message itself when
			 * both are non-zero. */
			int code = 0, len = 0, v = 0, start;

			if ( is_request )
				break;

			start = offset;
			offset += get_sb4_custom(tvb, offset, &code);
			proto_tree_add_uint(data_tree, hf_tns_data_wrn_code, tvb, start, offset - start, code);
			start = offset;
			offset += get_sb4_custom(tvb, offset, &len);
			proto_tree_add_uint(data_tree, hf_tns_data_wrn_length, tvb, start, offset - start, len);
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(data_tree, hf_tns_data_wrn_flags, tvb, start, offset - start, v);
			if ( code != 0 && len > 0 )
			{
				const char *msg = NULL;
				start = offset;
				offset += get_dalc_custom(tvb, pinfo, offset, &msg);
				msg = tns_trim_message(pinfo, msg);
				if ( msg )
				{
					proto_tree_add_string(data_tree, hf_tns_data_wrn_message, tvb, start, offset - start, msg);
					col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", msg);
				}
			}
			ctx->walk = true;
			break;
		}

		case SQLNET_SERVER_PIGGYBACK:
		{
			/* A piggyback from the server: state it pushes to the client
			 * alongside a reply, selected by an opcode. Layouts follow
			 * python-oracledb's _process_server_side_piggyback. */
			int v = 0, num = 0, start;
			uint8_t opcode;

			if ( is_request )
				break;

			proto_tree_add_item_ret_uint8(data_tree, hf_tns_data_spb_opcode, tvb, offset, 1, ENC_BIG_ENDIAN, &opcode);
			col_append_fstr(pinfo->cinfo, COL_INFO, " (%s)",
				val_to_str_const(opcode, tns_spb_opcodes, "unknown"));
			offset += 1;
			switch ( opcode )
			{
				case TNS_SPB_QUERY_CACHE_INVALIDATION:
				case TNS_SPB_TRACE_EVENT:
					break;
				case TNS_SPB_LTXID:
					offset += get_sb4_custom(tvb, offset, &v);
					if ( v > 0 )
					{
						start = offset;
						offset += get_dalc_custom(tvb, pinfo, offset, NULL);
						proto_tree_add_item(data_tree, hf_tns_data_spb_ltxid, tvb, start + 1, offset - start - 1, ENC_NA);
					}
					break;
				case TNS_SPB_OS_PID_MTS:
				{
					const char *pid = NULL;
					offset += get_sb4_custom(tvb, offset, &v);
					start = offset;
					offset += get_dalc_custom(tvb, pinfo, offset, &pid);
					if ( pid )
						proto_tree_add_string(data_tree, hf_tns_data_spb_os_pid, tvb, start, offset - start, pid);
					break;
				}
				case TNS_SPB_SYNC:
					/* Session state the statement changed - a new current
					 * schema, edition or NLS setting - as key/value pairs. */
					offset += get_sb4_custom(tvb, offset, &v);  /* number of DTYs */
					offset += 1;                               /* length of DTYs */
					start = offset;
					offset += get_sb4_custom(tvb, offset, &num);
					proto_tree_add_uint(data_tree, hf_tns_data_spb_num_kv, tvb, start, offset - start, num);
					offset += 1;                               /* length */
					offset = dissect_tns_kv_pairs(tvb, pinfo, data_tree, offset, num, false);
					start = offset;
					offset += get_sb4_custom(tvb, offset, &v);
					proto_tree_add_uint(data_tree, hf_tns_data_spb_flags, tvb, start, offset - start, v);
					break;
				case TNS_SPB_EXT_SYNC:
					offset += get_sb4_custom(tvb, offset, &v);  /* number of DTYs */
					offset += 1;                               /* length of DTYs */
					break;
				case TNS_SPB_AC_REPLAY_CONTEXT:
					offset += get_sb4_custom(tvb, offset, &v);  /* number of DTYs */
					offset += 1;                               /* length of DTYs */
					offset += get_sb4_custom(tvb, offset, &v);  /* flags */
					offset += get_sb4_custom(tvb, offset, &v);  /* error code */
					offset += 1;                               /* queue */
					offset += get_field_with_length(tvb, pinfo, offset, NULL); /* replay context */
					break;
				case TNS_SPB_SESS_RET:
					offset += get_sb4_custom(tvb, offset, &v);  /* number of DTYs */
					offset += 1;                               /* length of DTYs */
					offset += get_sb4_custom(tvb, offset, &num);
					if ( num > 0 )
					{
						offset += 1;
						for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
						{
							offset += get_sb4_custom(tvb, offset, &v);   /* key */
							if ( v > 0 )
								offset += get_dalc_custom(tvb, pinfo, offset, NULL);
							offset += get_sb4_custom(tvb, offset, &v);   /* value */
							if ( v > 0 )
								offset += get_dalc_custom(tvb, pinfo, offset, NULL);
							offset += get_sb4_custom(tvb, offset, &v);   /* flags */
						}
					}
					start = offset;
					offset += get_sb4_custom(tvb, offset, &v);
					proto_tree_add_uint(data_tree, hf_tns_data_spb_flags, tvb, start, offset - start, v);
					start = offset;
					offset += get_sb4_custom(tvb, offset, &v);
					proto_tree_add_uint(data_tree, hf_tns_data_spb_session_id, tvb, start, offset - start, v);
					start = offset;
					offset += get_sb4_custom(tvb, offset, &v);
					proto_tree_add_uint(data_tree, hf_tns_data_spb_serial_num, tvb, start, offset - start, v);
					break;
				case TNS_SPB_SESS_SIGNATURE:
				{
					uint64_t u = 0;
					offset += get_sb4_custom(tvb, offset, &v);  /* number of DTYs */
					offset += 1;                               /* length of DTYs */
					offset += get_ub8_custom(tvb, offset, &u);  /* signature flags */
					offset += get_ub8_custom(tvb, offset, &u);  /* client signature */
					offset += get_ub8_custom(tvb, offset, &u);  /* server signature */
					break;
				}
				default:
					/* Unknown opcode: its length is unknown too. */
					return offset;
			}
			ctx->walk = true;
			break;
		}

		case SQLNET_IMPLICIT_RESULTS:
		{
			/* The result sets a PL/SQL block returned with
			 * DBMS_SQL.RETURN_RESULT: a ub4 count, then per result a
			 * length-prefixed opaque blob, the describe of its columns,
			 * and the ub2 cursor id the client fetches it with. */
			int num = 0, start;

			if ( is_request )
				break;

			start = offset;
			offset += get_sb4_custom(tvb, offset, &num);
			proto_tree_add_uint(data_tree, hf_tns_data_irs_num_results, tvb, start, offset - start, num);
			for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
			{
				proto_tree *rs_tree;
				proto_item *rs_item;
				int rs_start = offset, cursor = 0;

				rs_tree = proto_tree_add_subtree_format(data_tree, tvb, offset, -1,
					ett_tns_irs, &rs_item, "Result Set %d", i + 1);
				offset += 1 + tvb_get_uint8(tvb, offset);
				offset = dissect_tns_describe_body(tvb, pinfo, rs_tree, offset, NULL);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &cursor);
				proto_tree_add_uint(rs_tree, hf_tns_cursor, tvb, start, offset - start, cursor);
				proto_item_append_text(rs_item, ": cursor %d", cursor);
				proto_item_set_len(rs_item, offset - rs_start);
			}
			ctx->walk = true;
			break;
		}

		case SQLNET_TOKEN:
		{
			/* the token of the call this answers */
			uint64_t token = 0;
			int start = offset;

			if ( is_request )
				break;
			offset += get_ub8_custom(tvb, offset, &token);
			proto_tree_add_uint64(data_tree, hf_tns_data_token, tvb, start, offset - start, token);
			ctx->walk = true;
			break;
		}

		case SQLNET_FLUSH_BIND_DATA:
			/* Sent when a DML with a RETURNING clause fails: the client
			 * drops the out-bind data it was collecting. There is no
			 * body, and the error follows. */
			if ( !is_request )
				ctx->walk = true;
			break;

		case SQLNET_END_OF_RESPONSE:
			/* Marks the end of a response for a client that negotiated
			 * it; there is no body. */
			ctx->walk = true;
			break;

		case SQLNET_IOVEC_4FAST_UPI:
		{
			/* TTI_IOV: the server's I/O vector for an executed anonymous
			 * PL/SQL block that carried bind variables. It lists each
			 * bind's direction (IN / OUT / IN OUT); when any bind is
			 * OUT / IN OUT the returned values follow as a TTI_RXD row.
			 * Layout cross-referenced with python-oracledb's
			 * _process_io_vector, and
			 * verified against XE 11g.
			 *
			 * All the leading counters are stored in the ub4 variable-
			 * length form (see get_sb4_custom). The per-bind directions
			 * are one raw byte each. The trailing RXD values need each
			 * bind's declared type to decode, so they are read only when
			 * the execute this answers was seen. */
			int num_requests = 0, num_iters = 0, v = 0, bv_len = 0, rid_len = 0;

			if ( !is_request )
			{
				/* flag (ub1, skip) */
				offset += 1;
				offset += get_sb4_custom(tvb, offset, &num_requests);
				offset += get_sb4_custom(tvb, offset, &num_iters);
				int num_binds = (int)((uint32_t)num_iters * 256U + (uint32_t)num_requests);
				proto_tree_add_uint(data_tree, hf_tns_data_iov_num_binds, tvb, offset, 0, num_binds);
				/* num iters this time (skip) */
				offset += get_sb4_custom(tvb, offset, &v);
				/* uac buffer length (skip) */
				offset += get_sb4_custom(tvb, offset, &v);
				/* fast-fetch bit-vector: length + bytes (skip) */
				offset += get_sb4_custom(tvb, offset, &bv_len);
				if ( bv_len > 0 )
					offset += bv_len;
				/* rowid: length + bytes (skip) */
				offset += get_sb4_custom(tvb, offset, &rid_len);
				if ( rid_len > 0 )
					offset += rid_len;

				/* Per-bind direction bytes, in bind order. Bound by both
				 * the reported count and the bytes actually present so a
				 * malformed vector cannot run away. */
				proto_tree *iov_tree;
				proto_item *iov_item;
				int iov_start = offset;
				iov_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1, ett_tns_iov, &iov_item, "Bind Directions");
				for ( int i = 0; i < num_binds && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
				{
					proto_tree_add_item(iov_tree, hf_tns_data_iov_bind_dir, tvb, offset, 1, ENC_BIG_ENDIAN);
					offset += 1;
				}
				proto_item_set_len(iov_item, offset - iov_start);

				/* The OUT and IN OUT values follow as a TTI_RXD, typed by
				 * the binds of the execute this answers - readable only
				 * when that execute was seen and bound as many. */
				const tns_call_t *call = tns_answered_call(pinfo);
				if ( call && call->binds && call->num_binds == (uint32_t)num_binds
					&& offset - iov_start == num_binds )
				{
					ctx->out_call = call;
					ctx->bind_dirs = tvb_memdup(pinfo->pool, tvb, iov_start, num_binds);
					ctx->walk = true;
					/* Only this reply says which of a block's binds are
					 * OUT; its re-executes need to know. */
					if ( !PINFO_FD_VISITED(pinfo) && call->bind_rec && call->bind_rec->plsql
						&& !call->bind_rec->dirs )
					{
						call->bind_rec->dirs = (uint8_t *)tvb_memdup(wmem_file_scope(), tvb, iov_start, num_binds);
						call->bind_rec->dirs_frame = pinfo->num;
					}
				}
			}
			break;
		}

		case SQLNET_DESCRIBE_INFO:
		{
			/* TTI_DCB: describe (column metadata) for a SELECT result set,
			 * in the Oracle 11g shape: a preamble, then the describe body.
			 * The columns are remembered, once, so a later TTI_RXD can
			 * split its row values. */
			tns_describe_t *desc = NULL;

			if ( is_request )
				break;

			/* describe-info preamble (chunked bytes: cursor uuid + date) */
			offset += get_dalc_custom(tvb, pinfo, offset, NULL);
			offset = dissect_tns_describe_body(tvb, pinfo, data_tree, offset,
				PINFO_FD_VISITED(pinfo) ? NULL : &desc);
			if ( desc )
				tns_get_conv_info(pinfo)->last_describe = desc;
			ctx->walk = true;
			break;
		}

		case SQLNET_ROW_TRANSF_HDR:
		{
			/* TTI_RXH: row transfer header, precedes the row data in a
			 * SELECT response. All numeric fields use the ub4 variable-
			 * length form. Layout cross-referenced with
			 * python-oracledb's _process_row_header. */
			int v = 0, bv_len = 0, start;

			if ( is_request )
				break;

			/* flag (ub1, skip) */
			offset += 1;
			/* number of requests */
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(data_tree, hf_tns_data_rxh_num_requests, tvb, start, offset - start, v);
			/* iteration number */
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(data_tree, hf_tns_data_rxh_iter_num, tvb, start, offset - start, v);
			/* number of iterations */
			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(data_tree, hf_tns_data_rxh_num_iters, tvb, start, offset - start, v);
			/* buffer length (ub4, skip) */
			offset += get_sb4_custom(tvb, offset, &v);
			/* bit vector: length + [repeated length byte + vector bytes],
			 * saying which columns the first row sends */
			offset += get_sb4_custom(tvb, offset, &bv_len);
			if ( bv_len > 0 )
			{
				offset += 1;       /* repeated length byte */
				proto_tree_add_item(data_tree, hf_tns_data_bit_vector, tvb, offset, bv_len, ENC_NA);
				ctx->bit_vector = tvb_memdup(pinfo->pool, tvb, offset, bv_len);
				ctx->bit_vector_len = bv_len;
				offset += bv_len;  /* bit vector */
			}
			/* rxhrid (bytes_with_length, skip) */
			offset += get_field_with_length(tvb, pinfo, offset, NULL);
			ctx->walk = true;
			break;
		}

		case SQLNET_BIT_VECTOR:
		{
			/* TTI_BVC: which columns the next row sends. A row that
			 * repeats values from the row before sends only the ones that
			 * changed, and the clear bits name those it left out. A ub2
			 * count of columns sent, then one bit per described column. */
			tns_describe_t *desc;
			int v = 0, start;

			if ( is_request )
				break;

			start = offset;
			offset += get_sb4_custom(tvb, offset, &v);
			proto_tree_add_uint(data_tree, hf_tns_data_bvc_num_cols_sent, tvb, start, offset - start, v);
			desc = tns_current_describe(pinfo);
			if ( !desc )
				break;
			unsigned bv_len = (desc->num_cols + 7) / 8;
			proto_tree_add_item(data_tree, hf_tns_data_bit_vector, tvb, offset, bv_len, ENC_NA);
			ctx->bit_vector = tvb_memdup(pinfo->pool, tvb, offset, bv_len);
			ctx->bit_vector_len = bv_len;
			offset += bv_len;
			ctx->walk = true;
			break;
		}

		case SQLNET_ROW_TRANSF_DATA:
		{
			/* TTI_RXD: row data for a SELECT result set — typically a
			 * TTI_FETCH continuation, where the describe (TTI_DCB) arrived
			 * in an earlier packet. Split each row into columns using the
			 * types remembered from that describe (threaded through
			 * conversation state); ordinary values are shown raw.
			 *
			 * The leading RXD token was already consumed above, so offset
			 * sits on the first row's first value. A row that follows a
			 * bit vector sends only the columns whose bit is set. */
			tns_describe_t *desc;

			if ( is_request )
				break;

			if ( !ctx->bind_dirs )
			{
				/* A PL/SQL block's re-execute is answered with no IOV:
				 * each iteration's OUT values come as a TTI_RXD of their
				 * own, read by the directions its first execute got. */
				const tns_call_t *rc = tns_answered_call(pinfo);
				if ( rc && (rc->func == TTI_REEXECUTE || rc->func == TTI_REEXECUTE_AND_FETCH)
					&& rc->binds && tns_binds_dirs(rc->bind_rec, pinfo) )
				{
					ctx->out_call = rc;
					ctx->bind_dirs = tns_binds_dirs(rc->bind_rec, pinfo);
				}
			}

			if ( ctx->bind_dirs )
			{
				/* The OUT and IN OUT bind values of a PL/SQL execute, in
				 * bind order, each followed by its sb4 return code. Out of
				 * a fetch, ROWID and UROWID come as strings and a LONG has
				 * no trailing indicators. */
				proto_tree *ob_tree;
				proto_item *ob_item;
				int ob_start = offset;

				ob_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1,
					ett_tns_out_binds, &ob_item, "Out Binds");
				for ( uint32_t i = 0; i < ctx->out_call->num_binds
					&& tvb_reported_length_remaining(tvb, offset) > 0; i++ )
				{
					if ( ctx->bind_dirs[i] == TNS_BIND_DIR_INPUT )
						continue;
					offset = dissect_tns_bind_value(tvb, pinfo, ob_tree, offset,
						&ctx->out_call->binds[i], i + 1, true);
				}
				proto_item_set_len(ob_item, offset - ob_start);
				ctx->bind_dirs = NULL;
				ctx->walk = true;
				break;
			}

			const tns_call_t *rcall = tns_answered_call(pinfo);
			if ( rcall && rcall->num_return > 0 && rcall->binds )
			{
				/* The values a DML RETURNING ... INTO returned: for each
				 * return bind a ub4 row count - every row the statement
				 * touched - then that many values, each followed by its
				 * sb4 actual length. */
				proto_tree *rv_tree;
				proto_item *rv_item;
				int rv_start = offset, start;

				rv_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1,
					ett_tns_out_binds, &rv_item, "Returned Values");
				for ( uint32_t i = rcall->num_binds - rcall->num_return; i < rcall->num_binds
					&& tvb_reported_length_remaining(tvb, offset) > 0; i++ )
				{
					int rows = 0;
					offset += get_sb4_custom(tvb, offset, &rows);
					for ( int j = 0; j < rows && tvb_reported_length_remaining(tvb, offset) > 0; j++ )
					{
						start = offset;
						offset = dissect_tns_value(tvb, pinfo, rv_tree, offset, rcall->binds[i].type,
							rcall->binds[i].csform, TNS_VALUE_OUT, i + 1, hf_tns_data_bind_value, "Bind");
						offset = dissect_tns_actual_length(tvb, pinfo, rv_tree, offset, start,
							rcall->binds[i].type);
					}
				}
				proto_item_set_len(rv_item, offset - rv_start);
				ctx->walk = true;
				break;
			}

			desc = tns_current_describe(pinfo);

			if ( desc && desc->num_cols > 0 )
			{
				int rownum = 0, first_row = 1;
				bool budget_hit = false;
				while (!budget_hit &&  tvb_reported_length_remaining(tvb, offset) > 0 )
				{
					proto_tree *row_tree;
					proto_item *row_item;
					int r_start;

					if ( !first_row )
					{
						if ( tvb_get_uint8(tvb, offset) != SQLNET_ROW_TRANSF_DATA )
							break;
						offset += 1; /* RXD token for subsequent rows */
					}
					first_row = 0;

					r_start = offset;
					row_tree = proto_tree_add_subtree_format(data_tree, tvb, offset, -1,
						ett_tns_rxd_row, &row_item, "Row %d", ++rownum);
					for ( uint32_t c = 0; c < desc->num_cols
						&& tvb_reported_length_remaining(tvb, offset) > 0; c++ )
					{
						const tns_column_t *col = &desc->cols[c];
						if ( ctx->bit_vector && c / 8 < ctx->bit_vector_len
							&& !(ctx->bit_vector[c / 8] & (1 << (c % 8))) )
						{
							if ( ++ctx->empty_items > TNS_MAX_EMPTY_COLUMNS )
							{
								budget_hit = true;
								break;
							}
							proto_tree_add_bytes_format(row_tree, hf_tns_data_col_value,
								tvb, offset, 0, NULL, "Column %u (%s): same as previous row",
								c + 1, val_to_str_const(col->type, tns_data_types, "unknown"));
							continue;
						}
						/* A column the describe gives no data length is
						 * NULL by definition (SELECT NULL, SELECT '')
						 * and sends no bytes at all - not even an empty
						 * DALC. LONG, LONG RAW and UROWID are the
						 * exceptions: they always carry their value. */
						if ( col->data_len == 0 && col->type != TNS_DATATYPE_LONG
							&& col->type != TNS_DATATYPE_LONG_RAW
							&& col->type != TNS_DATATYPE_UROWID )
						{
							if ( ++ctx->empty_items > TNS_MAX_EMPTY_COLUMNS )
							{
								budget_hit = true;
								break;
							}
							proto_tree_add_bytes_format(row_tree, hf_tns_data_col_value,
								tvb, offset, 0, NULL, "Column %u (%s): NULL (no data length)",
								c + 1, val_to_str_const(col->type, tns_data_types, "unknown"));
							continue;
						}
						offset = dissect_tns_value(tvb, pinfo, row_tree, offset,
							col->type, col->csform, col->lob_prefetch ? TNS_VALUE_PREFETCH : TNS_VALUE_FETCH,
							c + 1, hf_tns_data_col_value, "Column");
					}
					proto_item_set_len(row_item, offset - r_start);
					if ( budget_hit )
						expert_add_info_format(pinfo, row_item, &ei_tns_data_count_too_large,
							"More than %u columns without data in one packet, stopping", TNS_MAX_EMPTY_COLUMNS);
					/* A bit vector covers one row only. */
					ctx->bit_vector = NULL;
					/* A row that took no bytes (every column empty) ends
					 * the rows: the next RXD byte starts a new message. */
					if ( offset == r_start )
						break;
				}
				ctx->walk = !budget_hit;
			}
			break;
		}

		case SQLNET_USER_OCI_FUNC:
		{
			guint32 oci_id = 0;
			tns_call_t *call;
			int fun_start = offset - 1; /* the TTI_FUN byte */
			proto_tree_add_item_ret_uint(data_tree, hf_tns_data_oci_id, tvb, offset, 1, ENC_BIG_ENDIAN, &oci_id);
			offset += 1;
			call = is_request ? tns_remember_call(pinfo, (uint8_t)oci_id) : NULL;
			/* Name the specific OCI call in the Info column — otherwise every
			 * function call reads only as the generic "User OCI Functions". */
			col_append_fstr(pinfo->cinfo, COL_INFO, " (%s)",
				val_to_str_ext_const(oci_id, &tns_data_oci_subfuncs_ext, "unknown"));
			proto_tree_add_item(data_tree, hf_tns_data_tseq, tvb, offset, 1, ENC_BIG_ENDIAN);
			offset += 1;
			if ( !ctx->no_token )
				offset = dissect_tns_call_token(tvb, pinfo, data_tree, offset);
			if((oci_id == 115) || (oci_id == 118)){
				/* The two authentication calls: the session key request
				 * (118) and the authentication itself (115). A pointer
				 * and a ub4 user name length, the ub4 mode, a pointer, the
				 * ub4 number of key/value pairs, two pointers, the user
				 * name, and the pairs - each a key and a value with two
				 * lengths and a ub4 flags word. The first call's pairs
				 * carry the client's identity (program, machine, terminal,
				 * process id, OS user), which is what the server records
				 * for the session; the second's the proof, the driver name
				 * and the session settings.
				 *
				 * An OCI client sends the same fields in the native form,
				 * the number of pairs as a ub8 whose high half it may
				 * leave unset. To 11.1 its pointers are single bytes, as
				 * thin's, and the number a ub4. Its lengths can be three
				 * times the text's; the text has its own length byte. */
				bool native = tns_is_oci(pinfo);
				bool fv_11_1 = tns_field_version(pinfo) == TNS_FV_11_1;
				const tns_aq_form_t form = { native, native && !fv_11_1 };
				const tns_aq_form_t *ptr_form = fv_11_1 ? &tns_aq_thin : &form;
				int user_len, mode, num, start;

				start = offset;
				tns_aq_ptr(tvb, &offset, ptr_form);
				proto_tree_add_item(data_tree, hf_tns_data_unused, tvb, start, offset - start, ENC_NA);
				user_len = tns_aq_int(tvb, &offset, &form, 4);
				start = offset;
				mode = tns_aq_int(tvb, &offset, &form, 4);
				proto_tree_add_bitmask_value(data_tree, tvb, start, hf_tns_data_auth_mode,
					ett_tns_auth_mode, tns_auth_modes, (uint64_t)(uint32_t)mode);
				tns_aq_ptr(tvb, &offset, ptr_form);
				start = offset;
				num = tns_aq_len(tvb, &offset, &form);
				proto_tree_add_uint(data_tree, hf_tns_data_opi_num_of_params, tvb, start, offset - start, num);
				tns_aq_ptr(tvb, &offset, ptr_form);
				tns_aq_ptr(tvb, &offset, ptr_form);
				if ( user_len > 0 )
				{
					const char *user = NULL;
					start = offset;
					offset += get_dalc_custom(tvb, pinfo, offset, &user);
					if ( user )
					{
						proto_tree_add_string(data_tree, hf_tns_data_auth_user, tvb, start, offset - start, user);
						col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", user);
					}
				}
				for ( int i = 0; i < num && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
				{
					proto_tree *par_tree;
					proto_item *par_ti;
					const char *key = NULL, *value = NULL;
					int par_start = offset;

					par_tree = proto_tree_add_subtree_format(data_tree, tvb, offset, -1,
						ett_tns_opi_par, &par_ti, "Parameter %d", i + 1);
					start = offset;
					offset += tns_aq_string(tvb, pinfo, offset, &form, &key);
					if ( key )
						proto_tree_add_string(par_tree, hf_tns_data_opi_param_name, tvb, start, offset - start, key);
					start = offset;
					offset += tns_aq_string(tvb, pinfo, offset, &form, &value);
					if ( value )
						proto_tree_add_string(par_tree, hf_tns_data_opi_param_value, tvb, start, offset - start, value);
					tns_aq_int(tvb, &offset, &form, 4); /* flags */
					if ( key )
						proto_item_append_text(par_ti, ": %s = %s", key, value ? value : "");
					proto_item_set_len(par_ti, offset - par_start);
				}
			}
			else if ( oci_id == TTI_KOD && tvb_bytes_exist(tvb, fun_start + TNS_KOD_FRAME, 4) )
			{
				/* An object-type describe, sent only by an OCI client: a
				 * ub4 LE opcode and a frame of zeros, then by name a ub4
				 * 2, the schema's buffer length (three times its
				 * characters, 0 for none) and, when there is one, the
				 * schema behind a length byte, a ub4 0, the name's buffer
				 * length and the name behind a length byte; by REF the
				 * REF of the type wanted. The bytes after them are not
				 * understood. */
				uint32_t opcode;
				int o = fun_start + TNS_KOD_FRAME, sys_type;

				if ( !PINFO_FD_VISITED(pinfo) )
					tns_get_conv_info(pinfo)->oci_dialect = true;
				proto_tree_add_item_ret_uint(data_tree, hf_tns_data_kod_opcode, tvb, fun_start + 3, 4, ENC_LITTLE_ENDIAN, &opcode);
				if ( opcode == TNS_KOD_BY_NAME && tvb_bytes_exist(tvb, o, 8) )
				{
					const char *schema = NULL, *name;
					int p = o + 8;
					uint8_t len;

					if ( tvb_get_letohl(tvb, o + 4) != 0 )
					{
						len = tvb_get_uint8(tvb, p);
						proto_tree_add_item_ret_string(data_tree, hf_tns_data_kod_schema, tvb, p + 1, len, ENC_UTF_8, pinfo->pool, (const uint8_t **)&schema);
						p += 1 + len;
					}
					len = tvb_get_uint8(tvb, p + 8);
					proto_tree_add_item_ret_string(data_tree, hf_tns_data_kod_name, tvb, p + 9, len, ENC_UTF_8, pinfo->pool, (const uint8_t **)&name);
					if ( schema )
						col_append_fstr(pinfo->cinfo, COL_INFO, " [%s.%s]", schema, name);
					else
						col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", name);
				}
				else if ( opcode == TNS_KOD_BY_REF )
					dissect_tns_kod_ref(tvb, data_tree, o, hf_tns_data_kod_oid, &sys_type);
				offset = tvb_reported_length(tvb);
			}
			else if ( oci_id == TTI_FETCH && tns_is_oci(pinfo) && tvb_bytes_exist(tvb, fun_start + 3, 8) )
			{
				/* An OCI client's fetch: the cursor id and the row count
				 * as fixed-width little-endian ub4s, right after the
				 * sequence number. The count is a hard limit - the
				 * client sizes its fetch buffer to it. */
				proto_tree_add_item(data_tree, hf_tns_cursor, tvb, fun_start + 3, 4, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(data_tree, hf_tns_data_fetch_rows, tvb, fun_start + 7, 4, ENC_LITTLE_ENDIAN);
				offset = fun_start + 11;
			}
			else if ( oci_id == TTI_FETCH )
			{
				/* TTI_FETCH: fetch more rows from an open cursor.
				 * [TTI_FUN, TTI_FETCH, seq] then cursor id and the row
				 * count, both ub4. */
				int v = 0, start;

				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_uint(data_tree, hf_tns_cursor, tvb, start, offset - start, v);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_uint(data_tree, hf_tns_data_fetch_rows, tvb, start, offset - start, v);
			}
			else if ( oci_id == TTI_PIPELINE_END )
			{
				/* ends a pipeline begun by the pipeline-begin piggyback: a
				 * ub4 id, unused */
				int v = 0;
				offset += get_sb4_custom(tvb, offset, &v);
			}
			else if ( oci_id == TTI_SESSION_RELEASE )
			{
				/* DRCP: hand the session back to the pool - a tag name
				 * (a pointer and a length byte) and the release mode */
				int v = 0, start;
				uint8_t tag_ptr = tvb_get_uint8(tvb, offset);
				uint8_t tag_len = tvb_get_uint8(tvb, offset + 1);
				offset += 2;
				if ( tag_ptr && tag_len > 0 )
				{
					proto_tree_add_item(data_tree, hf_tns_data_release_tag, tvb, offset, tag_len, ENC_UTF_8);
					offset += tag_len;
				}
				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_bitmask_value(data_tree, tvb, start, hf_tns_data_release_mode,
					ett_tns_release_mode, tns_release_modes, (uint64_t)(uint32_t)v);
			}
			else if ( oci_id == TTI_AQ_ARRAY )
				offset = dissect_tns_aq_array_call(tvb, pinfo, data_tree, offset);
			else if ( oci_id == TTI_AQ_ENQUEUE || oci_id == TTI_AQ_DEQUEUE )
				offset = dissect_tns_aq_call(tvb, pinfo, data_tree, offset, oci_id);
			else if ( oci_id == TTI_TPC_TXN_SWITCH || oci_id == TTI_TPC_TXN_CHANGE_STATE )
				offset = dissect_tns_tpc_call(tvb, pinfo, data_tree, offset, oci_id);
			else if ( oci_id == TTI_REEXECUTE && tns_is_oci(pinfo) && tvb_bytes_exist(tvb, fun_start + 3, 8) )
			{
				/* An OCI client's re-execute, as sqlplus runs a block
				 * again for each SERVEROUTPUT batch after the first: the
				 * cursor id and the execution count as fixed-width
				 * little-endian ub4s, eight zero bytes, then a TTI_RXD
				 * row of the values of the binds that send one. */
				proto_tree_add_item(data_tree, hf_tns_cursor, tvb, fun_start + 3, 4, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(data_tree, hf_tns_data_reexec_iterations, tvb, fun_start + 7, 4, ENC_LITTLE_ENDIAN);
				offset = fun_start + 11;
			}
			else if ( oci_id == TTI_ALL8 && tns_is_oci(pinfo) && tvb_bytes_exist(tvb, fun_start + TNS_OCI_ALL8_IND, 8)
				&& tvb_get_ntoh64(tvb, fun_start + TNS_OCI_ALL8_IND) == 0 )
			{
				/* An OCI client's execute of an open cursor by its id,
				 * as sqlplus prints a REF CURSOR variable: no SQL, so no
				 * pointer where the first indicator goes. The options and
				 * the cursor id sit where every other OCI execute has
				 * them, and the al8i4 array where the SQL's length byte
				 * would be. */
				bool wide = tvb_bytes_exist(tvb, fun_start + TNS_OCI_ALL8_IND2_WIDE, 8)
					&& tvb_get_ntoh64(tvb, fun_start + TNS_OCI_ALL8_IND2_WIDE) == TNS_OCI_INDICATOR;
				bool narrow = !wide && tvb_bytes_exist(tvb, fun_start + TNS_OCI_ALL8_IND2_NARROW, 8)
					&& tvb_get_ntoh64(tvb, fun_start + TNS_OCI_ALL8_IND2_NARROW) == TNS_OCI_INDICATOR;

				proto_tree_add_string(data_tree, hf_tns_data_all8_oci_preamble, tvb, fun_start, 0, "OCI, by cursor id");
				proto_tree_add_bitmask(data_tree, tvb, fun_start + TNS_OCI_ALL8_OPTIONS, hf_tns_data_all8_options,
					ett_tns_all8_options, tns_all8_options, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(data_tree, hf_tns_cursor, tvb, fun_start + TNS_OCI_ALL8_CURSOR, 4, ENC_LITTLE_ENDIAN);
				if ( wide )
					dissect_tns_oci_al8i4(tvb, data_tree, fun_start + 195,
						tvb_get_letohl(tvb, fun_start + TNS_OCI_ALL8_AL8I4_WIDE));
				else if ( narrow && tns_field_version(pinfo) != TNS_FV_10_2 )
					dissect_tns_oci_al8i4(tvb, data_tree, fun_start + (tns_is_oci_12c(pinfo) ? 239 : 175),
						tvb_get_letohl(tvb, fun_start + TNS_OCI_ALL8_AL8I4_NARROW));
				offset = fun_start + TNS_OCI_ALL8_IND;
			}
			else if ( oci_id == TTI_REEXECUTE || oci_id == TTI_REEXECUTE_AND_FETCH )
			{
				/* Re-execute of a cursor whose statement already ran and
				 * whose bind types did not change: the cursor id, the
				 * iteration count (the prefetch size for 78, the number
				 * of executions for 4) and two options words, then one
				 * TTI_RXD row of values per iteration with no bind
				 * descriptors - the values are typed by the execute that
				 * opened the cursor. */
				int v = 0, cursor = 0, start;

				start = offset;
				offset += get_sb4_custom(tvb, offset, &cursor);
				proto_tree_add_uint(data_tree, hf_tns_cursor, tvb, start, offset - start, cursor);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_uint(data_tree, oci_id == TTI_REEXECUTE_AND_FETCH ?
					hf_tns_data_all8_prefetch : hf_tns_data_reexec_iterations,
					tvb, start, offset - start, v);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_bitmask_value(data_tree, tvb, start, hf_tns_data_all8_options,
					ett_tns_all8_options, tns_all8_options, (uint64_t)(uint32_t)v);
				start = offset;
				offset += get_sb4_custom(tvb, offset, &v);
				proto_tree_add_bitmask_value(data_tree, tvb, start, hf_tns_data_reexec_options2,
					ett_tns_reexec_options2, tns_reexec_options2, (uint64_t)(uint32_t)v);

				tns_binds_t *binds = tns_lookup_cursor_binds(pinfo, cursor);
				if ( binds && tvb_reported_length_remaining(tvb, offset) > 0 )
				{
					proto_item *binds_item;
					proto_tree *binds_tree;
					int binds_start = offset;

					binds_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1,
						ett_tns_binds, &binds_item, "Binds");
					/* RETURNING ... INTO binds send no value, nor does a
					 * block's OUT bind */
					offset = dissect_tns_bind_rows(tvb, pinfo, binds_tree, offset, binds->cols,
						binds->count - binds->num_return, binds->plsql,
						tns_binds_dirs(binds, pinfo));
					proto_item_set_len(binds_item, offset - binds_start);
				}
				if ( call && binds )
				{
					call->num_binds = binds->count;
					call->num_return = binds->num_return;
					call->binds = binds->cols;
					call->bind_rec = binds;
				}
			}
			else if ( oci_id == TTI_ALL8 && ((tvb_bytes_exist(tvb, fun_start + TNS_OCI_ALL8_IND, 8)
				&& tvb_get_ntoh64(tvb, fun_start + TNS_OCI_ALL8_IND) == TNS_OCI_INDICATOR)
				|| (tns_is_oci(pinfo) && tns_field_version(pinfo) == TNS_FV_10_2)) )
			{
				/* An OCI client's execute (sqlplus and other thick
				 * clients): a fixed preamble of 8-byte pointer indicators
				 * FE FF FF FF FF FF FF FF with little-endian scalar slots
				 * between them, and the ub1-length-prefixed SQL at the
				 * end. Offsets count from the TTI_FUN byte. The scalar
				 * slots are 8 bytes wide or 4, fixed for a connection;
				 * the second indicator tells which - it sits at 27 in the
				 * wide form and 23 in the narrow one, and the two cannot
				 * both hold. The options, cursor id and SQL length
				 * precede every slot and do not move; the bind count and
				 * the SQL do. The options are the thin client's bits,
				 * little-endian: SET AUTOCOMMIT ON sets the commit bit on
				 * each statement rather than sending a commit of its own.
				 * A session at the 12c band inserts 64 zero bytes ahead
				 * of a narrow preamble's SQL, which moves from 176 to
				 * 240; the byte before the SQL is its length, never
				 * zero, so which one holds shows.
				 *
				 * sqlplus 10.2 sends a third form: narrow, but with the
				 * SQL at 148. Its pointer fields hold real addresses, not
				 * the indicator, so only the session's field version
				 * tells this form apart. */
				int base = fun_start, bind_count_off, sql_off;
				uint32_t cursor, sql_len_decl, bind_count;
				bool wide, band_12c = false, form_10_2 = false, sql_read = false;

				if ( tns_is_oci(pinfo) && tns_field_version(pinfo) == TNS_FV_10_2 )
				{
					wide = false;
					form_10_2 = true;
				}
				else if ( tvb_bytes_exist(tvb, base + TNS_OCI_ALL8_IND2_WIDE, 8)
					&& tvb_get_ntoh64(tvb, base + TNS_OCI_ALL8_IND2_WIDE) == TNS_OCI_INDICATOR )
					wide = true;
				else if ( tvb_bytes_exist(tvb, base + TNS_OCI_ALL8_IND2_NARROW, 8)
					&& tvb_get_ntoh64(tvb, base + TNS_OCI_ALL8_IND2_NARROW) == TNS_OCI_INDICATOR )
					wide = false;
				else
					break;
				if ( !PINFO_FD_VISITED(pinfo) )
					tns_get_conv_info(pinfo)->oci_dialect = true;

				cursor = tvb_get_letohl(tvb, base + TNS_OCI_ALL8_CURSOR);
				/* the SQL length, as the client's character set has it */
				sql_len_decl = tvb_get_letohl(tvb, base + TNS_OCI_ALL8_SQLLEN3);
				bind_count_off = base + (wide ? 83 : 71);
				sql_off = base + (form_10_2 ? 148 : wide ? 196 : 176);
				if ( !wide && !form_10_2 && sql_len_decl > 0 && tvb_bytes_exist(tvb, base + 239, 1)
					&& tvb_get_uint8(tvb, base + 175) == 0 )
				{
					uint8_t prefix = tvb_get_uint8(tvb, base + 239);
					if ( tns_oci_sql_length_matches(prefix, sql_len_decl) )
					{
						band_12c = true;
						sql_off = base + 240;
						if ( !PINFO_FD_VISITED(pinfo) )
							tns_get_conv_info(pinfo)->oci_band_12c = true;
					}
				}
				proto_tree_add_string(data_tree, hf_tns_data_all8_oci_preamble, tvb, base, 0,
					wide ? "OCI, wide (8-byte slots)" : band_12c ? "OCI, narrow (4-byte slots), 12c band"
					: form_10_2 ? "OCI, narrow (4-byte slots), 10.2" : "OCI, narrow (4-byte slots)");
				proto_tree_add_bitmask(data_tree, tvb, base + TNS_OCI_ALL8_OPTIONS, hf_tns_data_all8_options,
					ett_tns_all8_options, tns_all8_options, ENC_LITTLE_ENDIAN);
				proto_tree_add_uint(data_tree, hf_tns_cursor, tvb, base + TNS_OCI_ALL8_CURSOR, 4, cursor);
				bind_count = tvb_get_letohl(tvb, bind_count_off);
				proto_tree_add_uint(data_tree, hf_tns_data_all8_bind_count, tvb, bind_count_off, 4, bind_count);
				if ( sql_len_decl > 0 && tvb_bytes_exist(tvb, sql_off - 1, 1) )
				{
					const char *sql = NULL;
					int start = sql_off - 1;
					uint8_t prefix = tvb_get_uint8(tvb, start);

					if ( tns_oci_sql_length_matches(prefix, sql_len_decl) )
					{
						offset = start + get_dalc_custom(tvb, pinfo, start, &sql);
						if ( sql )
						{
							/* sqlplus NUL-terminates its own queries; the
							 * string ends there */
							proto_tree_add_string(data_tree, hf_tns_data_all8_sql, tvb, start, offset - start, sql);
							col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", sql);
						}
						sql_read = true;
					}
				}
				/* Behind the SQL: the al8i4 array of ub4s, one descriptor
				 * per bind, then the TTI_RXD row of values. */
				uint32_t al8i4_len = tvb_get_letohl(tvb, base + (wide ? TNS_OCI_ALL8_AL8I4_WIDE : TNS_OCI_ALL8_AL8I4_NARROW));
				int remaining = tvb_reported_length_remaining(tvb, offset);
				if ( sql_read )
					dissect_tns_oci_al8i4(tvb, data_tree, offset, al8i4_len);
				if ( sql_read && bind_count > 0 && remaining > 0 && al8i4_len <= (uint32_t)remaining / 4
					&& bind_count <= (uint32_t)(remaining - 4 * al8i4_len) / TNS_OCI_OAC_MIN_LEN )
				{
					proto_tree *binds_tree, *bind_tree;
					proto_item *binds_item, *bind_item;
					int binds_start = offset;
					bool desc_12c = band_12c || tns_field_version(pinfo) >= TNS_FV_12_1 || tns_is_oci_12c(pinfo);
					bool plain = true;
					tns_column_t *bcols = wmem_alloc0_array(pinfo->pool, tns_column_t, bind_count);
					bool *repeat = wmem_alloc0_array(pinfo->pool, bool, bind_count);

					offset += 4 * al8i4_len;
					binds_tree = proto_tree_add_subtree(data_tree, tvb, binds_start, -1,
						ett_tns_binds, &binds_item, "Binds");
					for ( uint32_t i = 0; i < bind_count; i++ )
					{
						int b_start = offset;
						bind_tree = proto_tree_add_subtree_format(binds_tree, tvb, offset, -1,
							ett_tns_bind, &bind_item, "Bind %u: %s", i + 1,
							val_to_str_const(tvb_get_uint8(tvb, offset + 1), tns_data_types, "unknown"));
						offset = dissect_tns_oci_oac(tvb, bind_tree, offset, desc_12c, &bcols[i], &repeat[i]);
						proto_item_set_len(bind_item, offset - b_start);
						if ( !repeat[i] && !tns_oci_bind_is_plain(bcols[i].type)
							&& bcols[i].type != TNS_DATATYPE_REFCURSOR )
							plain = false;
					}
					/* The reply to a block with OUT binds is typed by them. */
					if ( call )
					{
						call->num_binds = bind_count;
						call->binds = (tns_column_t *)wmem_memdup(wmem_file_scope(), bcols,
							bind_count * sizeof(tns_column_t));
					}
					if ( plain && tvb_reported_length_remaining(tvb, offset) > 0
						&& tvb_get_uint8(tvb, offset) == SQLNET_ROW_TRANSF_DATA )
						offset = dissect_tns_oci_bind_row(tvb, pinfo, binds_tree, offset, bcols, repeat, bind_count);
					proto_item_set_len(binds_item, offset - binds_start);
				}
			}
			else if ( oci_id == TTI_ALL8 )
			{
				/* TTI_ALL8: the generic SQL execute — SELECT, DML and
				 * PL/SQL all ride this call, in the Oracle 11g shape of a
				 * thin client, whose integers use the ub4 variable-length
				 * form. The bind (or define) descriptors and the value
				 * rows follow the al8 array. */
				int v = 0, options = 0, cursor = 0, query_len = 0, all8_len = 0;
				int fetch = 0, bind_count = 0, define_count = 0, start;
				const uint8_t *sql = NULL;
				uint8_t query_flag;

				/* options (ub4) + flag breakdown */
				start = offset;
				offset += get_sb4_custom(tvb, offset, &options);
				proto_tree_add_bitmask_value(data_tree, tvb, start, hf_tns_data_all8_options,
					ett_tns_all8_options, tns_all8_options, (uint64_t)(uint32_t)options);
				/* An execute that asks for no work is a parse: the client
				 * wants the statement checked, not run. The PARSE bit does
				 * not say so - it rides along with EXECUTE on the first
				 * execute of any statement, and a parse of a statement the
				 * client already has cached sets no bit at all. */
				if ( !(options & (TNS_EXEC_OPTION_EXECUTE | TNS_EXEC_OPTION_DEFINE
					| TNS_EXEC_OPTION_FETCH)) )
				{
					proto_item_set_generated(proto_tree_add_boolean(data_tree,
						hf_tns_data_all8_parse_only, tvb, start, offset - start, true));
					col_append_str(pinfo->cinfo, COL_INFO, " [parse only]");
				}
				/* cursor id (ub4) */
				start = offset;
				offset += get_sb4_custom(tvb, offset, &cursor);
				proto_tree_add_uint(data_tree, hf_tns_cursor, tvb, start, offset - start, cursor);
				/* query present flag (ub1) */
				query_flag = tvb_get_uint8(tvb, offset);
				offset += 1;
				/* query length (ub4) */
				offset += get_sb4_custom(tvb, offset, &query_len);
				/* all8 present flag (ub1) */
				offset += 1;
				/* all8 length (ub4) */
				offset += get_sb4_custom(tvb, offset, &all8_len);
				/* two reserved bytes */
				offset += 2;
				/* long max value (ub4, skip) */
				offset += get_sb4_custom(tvb, offset, &v);
				/* fetch rows (ub4) */
				start = offset;
				offset += get_sb4_custom(tvb, offset, &fetch);
				proto_tree_add_uint(data_tree, hf_tns_data_all8_fetch_rows, tvb, start, offset - start, fetch);
				/* max value (ub4, skip) */
				offset += get_sb4_custom(tvb, offset, &v);
				/* bind indicator (ub1) */
				offset += 1;
				/* bind count (ub4) */
				start = offset;
				offset += get_sb4_custom(tvb, offset, &bind_count);
				proto_tree_add_uint(data_tree, hf_tns_data_all8_bind_count, tvb, start, offset - start, bind_count);
				/* The count comes off the wire and sizes an allocation
				 * further down, so a count larger than the data left
				 * cannot be real - report it and decode no binds. */
				if ( bind_count < 0 ||
				     (unsigned)bind_count > tvb_reported_length_remaining(tvb, offset) )
				{
					proto_tree_add_expert(data_tree, pinfo, &ei_tns_data_count_too_large,
						tvb, start, offset - start);
					bind_count = 0;
				}
				/* five reserved bytes */
				offset += 5;
				/* define-columns present flag (ub1) */
				offset += 1;
				/* define-columns count (ub4) */
				start = offset;
				offset += get_sb4_custom(tvb, offset, &define_count);
				proto_tree_add_uint(data_tree, hf_tns_data_all8_define_count, tvb, start, offset - start, define_count);
				if ( define_count < 0 ||
				     (unsigned)define_count > tvb_reported_length_remaining(tvb, offset) )
				{
					proto_tree_add_expert(data_tree, pinfo, &ei_tns_data_count_too_large,
						tvb, start, offset - start);
					define_count = 0;
				}
				/* registration id (low half), the al8objlist and
				 * al8objlen pointers */
				offset += get_sb4_custom(tvb, offset, &v);
				offset += 2;
				/* 11g adds the al8blv pointer, al8blvl, the al8dnam
				 * pointer, al8dnaml and the registration id's high
				 * half; a session with a 10.2 server has none of them.
				 * 12.1 adds the per-row DML count block (a pointer, the
				 * execution count, a pointer), 12.2 the SQL signature and
				 * SQL id fields, 12.2 ext 1 the chunk ids */
				unsigned fv = tns_field_version(pinfo);
				if ( fv == 0 || fv > TNS_FV_10_2 )
				{
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
					offset += get_sb4_custom(tvb, offset, &v);
				}
				if ( fv >= TNS_FV_12_1 )
				{
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
					offset += 1;
				}
				if ( fv >= TNS_FV_12_2 )
				{
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
					offset += 1;
				}
				if ( fv >= TNS_FV_12_2_EXT1 )
				{
					offset += 1;
					offset += get_sb4_custom(tvb, offset, &v);
				}
				/* SQL text: a flat run of query_len bytes on 11g, length
				 * prefixed (and chunked when long) from 12.1 */
				if ( query_flag && query_len > 0 && fv >= TNS_FV_12_1 )
				{
					const char *text = NULL;
					start = offset;
					offset += get_dalc_custom(tvb, pinfo, offset, &text);
					if ( text )
					{
						sql = (const uint8_t *)text;
						proto_tree_add_string(data_tree, hf_tns_data_all8_sql, tvb, start, offset - start, text);
						col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", text);
					}
				}
				else if ( query_flag && query_len > 0 )
				{
					proto_tree_add_item_ret_string(data_tree, hf_tns_data_all8_sql, tvb,
						offset, query_len, ENC_UTF_8|ENC_NA, pinfo->pool, &sql);
					col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]", sql);
					offset += query_len;
				}
				/* al8i4 option array: all8_len ub4 elements. Slot 1 is
				 * the execution count for DML but the number of rows to
				 * prefetch for a query, and slot 7 says which - so read
				 * the array before showing any of it. */
				{
					int al8i4[13] = {0}, al8i4_start[13] = {0}, al8i4_len[13] = {0};
					int i4_start = offset;
					proto_tree *i4_tree;
					proto_item *i4_item;

					for ( int i = 0; i < all8_len && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
					{
						start = offset;
						offset += get_sb4_custom(tvb, offset, &v);
						if ( i < (int)array_length(al8i4) )
						{
							al8i4[i] = v;
							al8i4_start[i] = start;
							al8i4_len[i] = offset - start;
						}
					}
					if ( all8_len >= (int)array_length(al8i4) )
					{
						i4_tree = proto_tree_add_subtree(data_tree, tvb, i4_start, offset - i4_start,
							ett_tns_all8_i4, &i4_item, "Execute Arguments (al8i4)");
						proto_tree_add_uint(i4_tree, al8i4[7] ? hf_tns_data_all8_prefetch : hf_tns_data_all8_iterations,
							tvb, al8i4_start[1], al8i4_len[1], al8i4[1]);
						proto_tree_add_boolean(i4_tree, hf_tns_data_all8_is_query,
							tvb, al8i4_start[7], al8i4_len[7], al8i4[7]);
						proto_tree_add_bitmask_value(i4_tree, tvb, al8i4_start[9], hf_tns_data_all8_exec_flags,
							ett_tns_all8_exec_flags, tns_all8_exec_flags, (uint64_t)(uint32_t)al8i4[9]);
						proto_tree_add_uint(i4_tree, hf_tns_data_all8_fetch_orientation,
							tvb, al8i4_start[10], al8i4_len[10], al8i4[10]);
						proto_tree_add_uint(i4_tree, hf_tns_data_all8_fetch_pos,
							tvb, al8i4_start[11], al8i4_len[11], al8i4[11]);
						if ( call )
							call->exec_flags = (uint32_t)al8i4[9];
					}
				}

				/* Bind section: one bare OAC descriptor per bind column,
				 * then one TTI_RXD row of values per iteration. A cached
				 * re-execute may leave the descriptors out and rely on
				 * the ones the cursor was opened with. Whether they are
				 * there is decided by the wire, not by the SQL text: an
				 * execute with no SQL often still carries them (every
				 * executemany after the first), and they are absent
				 * exactly when the bind area starts on a TTI_RXD, in
				 * which case the types remembered for the cursor apply.
				 *
				 * An execute that opens a new cursor (cursor id 0) learns
				 * its id only from the status that answers it, so its
				 * bind types wait for that. */
				tns_conv_info_t *tns_info = NULL;
				if ( !PINFO_FD_VISITED(pinfo) )
				{
					tns_info = tns_get_conv_info(pinfo);
					if ( cursor == 0 )
						tns_info->pending_binds = NULL;
				}
				if ( bind_count > 0 && tvb_reported_length_remaining(tvb, offset) > 0
					&& tvb_get_uint8(tvb, offset) == SQLNET_ROW_TRANSF_DATA )
				{
					tns_binds_t *binds = cursor ? tns_lookup_cursor_binds(pinfo, cursor) : NULL;
					if ( binds && binds->count == (uint32_t)bind_count )
					{
						if ( call )
						{
							call->num_binds = binds->count;
							call->num_return = binds->num_return;
							call->binds = binds->cols;
							call->bind_rec = binds;
						}
						proto_item *binds_item;
						proto_tree *binds_tree;
						int binds_start = offset;

						binds_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1,
							ett_tns_binds, &binds_item, "Binds");
						offset = dissect_tns_bind_rows(tvb, pinfo, binds_tree, offset, binds->cols,
							binds->count - binds->num_return, binds->plsql, NULL);
						proto_item_set_len(binds_item, offset - binds_start);
					}
				}
				else if ( bind_count > 0 && tvb_reported_length_remaining(tvb, offset) > 0 )
				{
					proto_tree *binds_tree, *bind_tree;
					proto_item *binds_item, *bind_item;
					int binds_start = offset;
					tns_column_t *bcols;

					bcols = wmem_alloc0_array(tns_info ? wmem_file_scope() : pinfo->pool, tns_column_t, bind_count);
					binds_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1,
						ett_tns_binds, &binds_item, "Binds");

					for ( int i = 0; i < bind_count && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
					{
						int b_start = offset;
						uint8_t btype = tvb_get_uint8(tvb, offset);
						bind_tree = proto_tree_add_subtree_format(binds_tree, tvb, offset, -1,
							ett_tns_bind, &bind_item, "Bind %d: %s", i + 1,
							val_to_str_const(btype, tns_data_types, "unknown"));
						offset = dissect_tns_oac(tvb, pinfo, bind_tree, offset, &bcols[i]);
						/* A JSON or VECTOR bind comes from a 21c or later
						 * client, so with the field version unknown its
						 * descriptor has the oaccolid 12.2 adds. */
						if ( (btype == TNS_DATATYPE_JSON || btype == TNS_DATATYPE_VECTOR)
							&& tns_field_version(pinfo) == 0 )
						{
							int colid = 0;
							offset += get_sb4_custom(tvb, offset, &colid);
						}
						proto_item_set_len(bind_item, offset - b_start);
					}

					/* A DML RETURNING ... INTO statement sends no values for
					 * its return binds, the last ones. */
					unsigned num_return = sql ? tns_count_return_binds((const char *)sql) : 0;
					if ( num_return > (unsigned)bind_count )
						num_return = 0;

					if ( call )
					{
						call->num_binds = bind_count;
						call->num_return = num_return;
						call->binds = bcols;
					}

					/* Remember the types for later executes of the cursor
					 * that leave the descriptors out. */
					if ( tns_info )
					{
						tns_binds_t *binds = wmem_new0(wmem_file_scope(), tns_binds_t);
						binds->count = bind_count;
						binds->num_return = num_return;
						binds->plsql = !(options & TNS_EXEC_OPTION_NOT_PLSQL);
						binds->cols = bcols;
						if ( call )
							call->bind_rec = binds;
						if ( cursor != 0 )
							wmem_map_insert(tns_info->cursor_binds, GUINT_TO_POINTER(cursor), binds);
						else
							tns_info->pending_binds = binds;
					}

					/* Value rows: a TTI_RXD token then one DALC value per bind
					 * column (an ordinary execute sends one row, executemany
					 * sends N), decoded and rendered by the bind's type. */
					offset = dissect_tns_bind_rows(tvb, pinfo, binds_tree, offset, bcols, bind_count - num_return,
						!(options & TNS_EXEC_OPTION_NOT_PLSQL), NULL);
					proto_item_set_len(binds_item, offset - binds_start);
				}

				/* Define section: a client that wants a column in some
				 * other form than the describe gave - a CLOB as a string,
				 * say - re-executes the cursor with the DEFINE option and
				 * one OAC per column, in the bind OAC layout. It carries
				 * no binds. */
				if ( define_count > 0 )
				{
					proto_tree *defs_tree, *def_tree;
					proto_item *defs_item, *def_item;
					int defs_start = offset;
					tns_column_t *dcols = NULL;

					if ( !PINFO_FD_VISITED(pinfo) )
						dcols = wmem_alloc0_array(pinfo->pool, tns_column_t, define_count);
					defs_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1,
						ett_tns_defines, &defs_item, "Defines");
					for ( int i = 0; i < define_count && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
					{
						int d_start = offset;
						uint8_t dtype = tvb_get_uint8(tvb, offset);
						def_tree = proto_tree_add_subtree_format(defs_tree, tvb, offset, -1,
							ett_tns_bind, &def_item, "Define %d: %s", i + 1,
							val_to_str_const(dtype, tns_data_types, "unknown"));
						offset = dissect_tns_oac(tvb, pinfo, def_tree, offset, dcols ? &dcols[i] : NULL);
						proto_item_set_len(def_item, offset - d_start);
					}
					proto_item_set_len(defs_item, offset - defs_start);

					/* The rows that answer a define come framed the way
					 * it asked - a CLOB defined as LONG arrives inline,
					 * with no locator - and so do the rows of every later
					 * execute of the cursor. Rows are still split by the
					 * describe's columns, so replace each column's type
					 * with the one its define gives. */
					if ( tns_info && dcols && tns_info->last_describe
						&& tns_info->last_describe->num_cols == (uint32_t)define_count )
					{
						tns_describe_t *desc = wmem_new0(wmem_file_scope(), tns_describe_t);
						desc->num_cols = define_count;
						desc->cols = (tns_column_t *)wmem_memdup(wmem_file_scope(),
							tns_info->last_describe->cols, define_count * sizeof(tns_column_t));
						for ( int i = 0; i < define_count; i++ )
						{
							desc->cols[i].type = dcols[i].type;
							desc->cols[i].csform = dcols[i].csform;
							desc->cols[i].lob_prefetch = dcols[i].lob_prefetch;
						}
						tns_info->last_describe = desc;
					}
				}
			}
			else if ( oci_id == TTI_LOBOPS )
			{
				/* TTI_LOBOPS: the LOB operation family (read, write, get
				 * length, create/free temp, open/close, BFILE ops). One
				 * common request layout selects behaviour by the operation
				 * opcode:
				 *   ub1 source pointer | ub4 source locator length |
				 *   ub1 dest pointer | ub4 dest length |
				 *   ub4 short source offset | ub4 short dest offset |
				 *   ub1 charset pointer | ub1 short amount pointer |
				 *   ub1 null-LOB pointer | ub4 operation |
				 *   ub1 SCN array pointer | ub4 SCN array length |
				 *   ub8 source offset | ub8 dest offset |
				 *   ub1 amount pointer | 3 x ub2 array-LOB slots (fixed) |
				 *   [locator] | [ub4 charset, CREATE_TEMP] |
				 *   [ub4 SCN slots] | [ub8 amount] |
				 *   [0x0E and the data, WRITE]
				 * The locator is as long as the source locator length says;
				 * a temporary LOB's carries its own ub2 length prefix, which
				 * that length counts. */
				int v = 0, op = 0, loc_len = 0, scn_len = 0, start;
				uint8_t src_ptr, charset_ptr, amount_ptr, scn_ptr;
				uint64_t u = 0;

				src_ptr = tvb_get_uint8(tvb, offset);
				offset += 1;                              /* source pointer flag */
				offset += get_sb4_custom(tvb, offset, &loc_len); /* source locator length */
				offset += 1;                              /* dest pointer flag */
				offset += get_sb4_custom(tvb, offset, &v); /* dest length */
				offset += get_sb4_custom(tvb, offset, &v); /* short source offset */
				offset += get_sb4_custom(tvb, offset, &v); /* short dest offset */
				charset_ptr = tvb_get_uint8(tvb, offset);
				offset += 3;                              /* charset / amount / null-lob flags */
				/* operation opcode */
				start = offset;
				offset += get_sb4_custom(tvb, offset, &op);
				proto_tree_add_uint(data_tree, hf_tns_data_lob_op, tvb, start, offset - start, op);
				col_append_fstr(pinfo->cinfo, COL_INFO, " [%s]",
					val_to_str_const(op, tns_lob_ops, "unknown"));
				/* SCN array pointer flag (ub1) and length (ub4) */
				scn_ptr = tvb_get_uint8(tvb, offset);
				offset += 1;
				offset += get_sb4_custom(tvb, offset, &scn_len);
				if ( !scn_ptr || scn_len < 0 )
					scn_len = 0;
				if ( op == TNS_LOB_OP_CREATE_TEMP )
				{
					/* A CREATE_TEMP has no source and no destination
					 * to offset into: the two offsets carry the charset
					 * form of the LOB to create and its type. An NCLOB
					 * is a CLOB told apart only by the form. */
					uint64_t csform = 0, type = 0;
					start = offset;
					offset += get_ub8_custom(tvb, offset, &csform);
					proto_tree_add_uint64(data_tree, hf_tns_data_lob_csform, tvb, start, offset - start, csform);
					start = offset;
					offset += get_ub8_custom(tvb, offset, &type);
					proto_tree_add_uint64(data_tree, hf_tns_data_lob_type, tvb, start, offset - start, type);
					if ( type == TNS_DATATYPE_BLOB )
						col_append_str(pinfo->cinfo, COL_INFO, " [BLOB]");
					else if ( type == TNS_DATATYPE_CLOB )
						col_append_str(pinfo->cinfo, COL_INFO, csform == 2 ? " [NCLOB]" : " [CLOB]");
				}
				else
				{
					/* source offset (ub8, 1-based into the LOB) */
					start = offset;
					offset += get_ub8_custom(tvb, offset, &u);
					proto_tree_add_uint64(data_tree, hf_tns_data_lob_offset, tvb, start, offset - start, u);
					/* dest offset (ub8, skip) */
					offset += get_ub8_custom(tvb, offset, &u);
				}
				amount_ptr = tvb_get_uint8(tvb, offset);
				offset += 1;                              /* amount pointer flag */
				offset += 6;                              /* array-LOB slots */
				int locator_start = offset;
				if ( src_ptr && loc_len > 0 )
				{
					int dir_off, dir_len, file_off, file_len;

					proto_tree_add_item(data_tree, hf_tns_data_lob_locator, tvb, offset, loc_len, ENC_NA);
					if ( tns_bfile_names(tvb, offset, loc_len, &dir_off, &dir_len, &file_off, &file_len) )
					{
						const char *dir, *file;
						proto_tree_add_item_ret_string(data_tree, hf_tns_data_lob_directory, tvb,
							dir_off, dir_len, ENC_UTF_8, pinfo->pool, (const uint8_t **)&dir);
						proto_tree_add_item_ret_string(data_tree, hf_tns_data_lob_file_name, tvb,
							file_off, file_len, ENC_UTF_8, pinfo->pool, (const uint8_t **)&file);
						col_append_fstr(pinfo->cinfo, COL_INFO, " [BFILENAME('%s', '%s')]", dir, file);
					}
					offset += loc_len;
				}
				if ( charset_ptr )
				{
					start = offset;
					offset += get_sb4_custom(tvb, offset, &v);
					proto_tree_add_uint(data_tree, hf_tns_data_lob_charset, tvb, start, offset - start, v);
				}
				/* the SCN slots (ub4 each, skip): below 12.1 a
				 * CREATE_TEMP sends one */
				for ( int i = 0; i < scn_len && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
					offset += get_sb4_custom(tvb, offset, &v);
				/* the amount: what a READ asks for, and below 12.1
				 * what a WRITE writes, ahead of its data */
				if ( amount_ptr )
				{
					start = offset;
					offset += get_ub8_custom(tvb, offset, &u);
					proto_tree_add_uint64(data_tree, hf_tns_data_lob_amount, tvb, start, offset - start, u);
				}
				if ( tvb_reported_length_remaining(tvb, offset) > 0
					&& tvb_get_uint8(tvb, offset) == SQLNET_LOB_FILE_DF )
				{
					/* WRITE: a LOB_DATA marker, then the data */
					offset += 1;
					start = offset;
					offset += get_dalc_custom(tvb, pinfo, offset, NULL);
					if ( tvb_get_uint8(tvb, start) == 0xfe ) /* chunked: shown whole */
						proto_tree_add_item(data_tree, hf_tns_data_lob_data, tvb, start, offset - start, ENC_NA);
					else if ( offset - start > 1 )
						proto_tree_add_item(data_tree, hf_tns_data_lob_data, tvb, start + 1, offset - start - 1, ENC_NA);
				}
				if ( call )
				{
					call->lob_op = (uint32_t)op;
					call->lob_locator_len = src_ptr ? (uint32_t)loc_len : 0;
					call->lob_amount = amount_ptr != 0;
					call->lob_scn_len = (uint32_t)scn_len;
					if ( src_ptr && loc_len >= TNS_LOB_LOC_FLAG_4 + 1 )
					{
						tvb_memcpy(tvb, call->lob_flags, locator_start + TNS_LOB_LOC_FLAG_1, 4);
						call->lob_flags_known = true;
					}
				}
			}
			break;
		}
		case SQLNET_RETURN_OPI_PARAM:
		{
			uint8_t skip = 0, opi = 0;

			if ( tvb_bytes_exist(tvb, offset, 11) )
			{
				/*
				 * OPI_VERSION2 response has a following pattern:
				 *
				 *                _ banner      _ vsnum
				 *               /             /
				 *    ..(.?)(Orac[le.+])(.?)(....).+$
				 *     |
				 *     \ banner length (if equal to 0 then next byte indicates the length).
				 *
				 * These differences (to skip 1 or 2 bytes) due to differences in the drivers.
				 */
				                                  /* Orac[le.+] */
				if ( tvb_get_ntohl(tvb, offset+2) == 0x4f726163 )
				{
					opi = OPI_VERSION2;
					skip = 1;
				}

				else if ( tvb_get_ntohl(tvb, offset+3) == 0x4f726163 )
				{
					opi = OPI_VERSION2;
					skip = 2;
				}

				/*
				 * OPI_OSESSKEY response has a following pattern:
				 *
				 *               _ pattern (v1|v2)
				 *              /        _ params
				 *             /        /
				 *    (....)(........)(.+).+$
				 *       ||
				 *        \ if these two bytes are equal to 0x0c00 then first byte is <Param Counts> (v1),
				 *          else next byte indicate it (v2).
				 */
				                                          /*  ....AUTH (v1) */
				else if ( tvb_get_ntoh64(tvb, offset+3) == 0x0000000c41555448 )
				{
					opi = OPI_OSESSKEY;
					skip = 1;
				}
				                                          /*  ..AUTH_V (v2) */
				else if ( tvb_get_ntoh64(tvb, offset+3) == 0x0c0c415554485f53 )
				{
					opi = OPI_OSESSKEY;
					skip = 2;
				}

				/*
				 * OPI_OAUTH response has a following pattern:
				 *
				 *               _ pattern (v1|v2)
				 *              /        _ params
				 *             /        /
				 *    (....)(........)(.+).+$
				 *       ||
				 *        \ if these two bytes are equal to 0x1300 then first byte is <Param Counts> (v1),
				 *          else next byte indicate it (v2).
				 */

				                                          /*  ....AUTH (v1) */
				else if ( tvb_get_ntoh64(tvb, offset+3) == 0x0000001341555448 )
				{
					opi = OPI_OAUTH;
					skip = 1;
				}
			                                                  /*  ..AUTH_V (v2) */
				else if ( tvb_get_ntoh64(tvb, offset+3) == 0x1313415554485f56 )
				{
					opi = OPI_OAUTH;
					skip = 2;
				}
			}

			if ( opi == OPI_VERSION2 )
			{
				proto_tree_add_item(data_tree, hf_tns_data_unused, tvb, offset, skip, ENC_NA);
				offset += skip;

				uint8_t len = tvb_get_uint8(tvb, offset);

				proto_tree_add_item(data_tree, hf_tns_data_opi_version2_banner_len, tvb, offset, 1, ENC_BIG_ENDIAN);
				offset += 1;

				proto_tree_add_item(data_tree, hf_tns_data_opi_version2_banner, tvb, offset, len, ENC_ASCII);
				offset += len + (skip == 1 ? 1 : 0);

				proto_tree_add_item(data_tree, hf_tns_data_opi_version2_vsnum, tvb, offset, 4, (skip == 1) ? ENC_BIG_ENDIAN : ENC_LITTLE_ENDIAN);
				offset += 4;
				/* the status follows */
				ctx->walk = true;
			}
			else if ( opi == OPI_OSESSKEY || opi == OPI_OAUTH )
			{
				proto_tree *params_tree;
				proto_item *params_ti;
				unsigned par, params;

				if ( skip == 1 )
				{
					proto_tree_add_item_ret_uint(data_tree, hf_tns_data_opi_num_of_params, tvb, offset, 1, ENC_NA, &params);
					offset += 1;

					proto_tree_add_item(data_tree, hf_tns_data_unused, tvb, offset, 5, ENC_NA);
					offset += 5;
				}
				else
				{
					proto_tree_add_item(data_tree, hf_tns_data_unused, tvb, offset, 1, ENC_NA);
					offset += 1;

					proto_tree_add_item_ret_uint(data_tree, hf_tns_data_opi_num_of_params, tvb, offset, 1, ENC_NA, &params);
					offset += 1;

					proto_tree_add_item(data_tree, hf_tns_data_unused, tvb, offset, 2, ENC_NA);
					offset += 2;
				}

				params_tree = proto_tree_add_subtree(data_tree, tvb, offset, -1, ett_tns_opi_params, &params_ti, "Parameters");

				for ( par = 1; par <= params; par++ )
				{
					proto_tree *par_tree;
					proto_item *par_ti;
					unsigned len, offset_prev;
					const char *name = NULL, *value = NULL;
					uint32_t vsnum;

					par_tree = proto_tree_add_subtree(params_tree, tvb, offset, -1, ett_tns_opi_par, &par_ti, "Parameter");
					proto_item_append_text(par_ti, " %u", par);

					/* Name length */
					proto_tree_add_item_ret_uint(par_tree, hf_tns_data_opi_param_length, tvb, offset, 1, ENC_NA, &len);
					offset += 1;

					/* Name */
					if ( !(len == 0 || len == 2) ) /* Not empty (2 - SQLDeveloper specific sign). */
					{
						proto_tree_add_item_ret_string(par_tree, hf_tns_data_opi_param_name, tvb, offset, len, ENC_ASCII, pinfo->pool, (const uint8_t **)&name);
						offset += len;
					}

					/* Value can be NULL. So, save offset to calculate unused data. */
					offset_prev = offset;
					offset += skip == 1 ? 4 : 2;

					/* Value length */
					if ( opi == OPI_OSESSKEY )
					{
						len = get_strtype_custom(tvb, pinfo, par_tree, offset, &value);
					}
					else /* OPI_OAUTH */
					{
						len = tvb_get_uint8(tvb, offset_prev) == 0 ? 0 : get_strtype_custom(tvb, pinfo, par_tree, offset, &value);
					}

					/* The server's release, packed into one number as a
					 * decimal string. */
					if ( name && value && strcmp(name, "AUTH_VERSION_NO") == 0 && ws_strtou32(value, NULL, &vsnum) )
					{
						proto_item *rel_ti = proto_tree_add_uint(par_tree, hf_tns_data_auth_version_no, tvb, offset + 1, len - 1, vsnum);
						proto_item_set_generated(rel_ti);
					}

					/*
					 * Value
					 *   OPI_OSESSKEY: AUTH_VFR_DATA with length 0, 9, 0x39 comes without data.
					 *   OPI_OAUTH: AUTH_VFR_DATA with length 0, 0x39 comes without data.
					 */
					if ( ((opi == OPI_OSESSKEY) && !(len == 0 || len == 9 || len == 0x39))
					  || ((opi == OPI_OAUTH) && !(len == 0 || len == 0x39)) )
					{
						proto_tree_add_item(par_tree, hf_tns_data_unused, tvb, offset_prev, offset - offset_prev, ENC_NA);
						offset += len;

						offset_prev = offset; /* Save offset to calculate rest of unused data */
					}
					else
					{
						offset += 1;
					}

					if ( opi == OPI_OSESSKEY )
					{
						/* SQL Developer specific fix */
						offset += tvb_get_uint8(tvb, offset) == 2 ? 5 : 3;
					}
					else /* OPI_OAUTH */
					{
						offset += len == 0 ? 1 : 3;
					}

					if ( skip == 1 )
					{
						offset += 1 + ((len == 0 || len == 0x39) ? 3 : 4);

						if ( opi == OPI_OAUTH )
						{
							offset += len == 0 ? 2 : 0;
						}
					}

					proto_tree_add_item(par_tree, hf_tns_data_unused, tvb, offset_prev, offset - offset_prev, ENC_NA);
					proto_item_set_end(par_ti, tvb, offset);
				}
				proto_item_set_end(params_ti, tvb, offset);
			}
			else if ( !is_request )
			{
				/* Not an authentication reply: an execute answers with
				 * its return parameters. */
				tns_call_t *call = tns_answered_call(pinfo);
				if ( call && (call->func == TTI_ALL8 || call->func == TTI_REEXECUTE
					|| call->func == TTI_REEXECUTE_AND_FETCH) && tns_is_oci(pinfo) )
				{
					int end = dissect_tns_oci_return_params(tvb, pinfo, data_tree, offset);
					if ( end > 0 )
					{
						offset = end;
						ctx->walk = true;
					}
				}
				else if ( call && (call->func == TTI_ALL8 || call->func == TTI_REEXECUTE
					|| call->func == TTI_REEXECUTE_AND_FETCH) )
				{
					offset = dissect_tns_return_params(tvb, pinfo, data_tree, offset,
						(call->exec_flags & TNS_EXEC_FLAGS_DML_ROWCOUNTS) != 0);
					ctx->walk = true;
				}
				else if ( call && call->func == TTI_AQ_ENQUEUE )
				{
					/* the id the queue gave the message */
					int ext_len = 0;
					proto_tree_add_item(data_tree, hf_tns_data_aq_msgid, tvb, offset, TNS_AQ_MSGID_LEN, ENC_NA);
					offset += TNS_AQ_MSGID_LEN;
					offset += get_sb4_custom(tvb, offset, &ext_len); /* extensions */
					ctx->walk = true;
				}
				else if ( call && call->func == TTI_AQ_ARRAY )
				{
					/* one message per iteration: its properties when the
					 * length before them is not zero, the recipients, the
					 * payload, the message ids and the extensions */
					int num_iters = 0, len = 0, v = 0, msg_start;

					offset += get_sb4_custom(tvb, offset, &num_iters);
					for ( int i = 0; i < num_iters && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
					{
						offset += get_sb4_custom(tvb, offset, &len);
						if ( len > 0 )
						{
							offset += 1;
							offset = dissect_tns_aq_msg_props(tvb, pinfo, data_tree, offset, true, &tns_aq_thin);
						}
						offset += get_sb4_custom(tvb, offset, &v);      /* recipients */
						offset += get_sb4_custom(tvb, offset, &len);
						if ( len > 0 )
							offset = dissect_tns_value(tvb, pinfo, data_tree, offset, TNS_DATATYPE_ADT,
								0, TNS_VALUE_OUT, i + 1, hf_tns_data_aq_payload, "Payload");
						/* the ids of this iteration's messages, one after
						 * another */
						offset += get_sb4_custom(tvb, offset, &len);
						if ( len > 0 )
						{
							msg_start = offset;
							offset += get_dalc_custom(tvb, pinfo, offset, NULL);
							if ( offset - msg_start > 1 )
								proto_tree_add_item(data_tree, hf_tns_data_aq_msgid, tvb,
									msg_start + 1, offset - msg_start - 1, ENC_NA);
						}
						offset += get_sb4_custom(tvb, offset, &v);      /* extensions */
						offset += get_sb4_custom(tvb, offset, &v);      /* output ack */
					}
					ctx->walk = true;
				}
				else if ( call && call->func == TTI_AQ_DEQUEUE )
				{
					/* a length, and when it is not zero the message: its
					 * properties, recipients, payload and id. The native
					 * form writes the length and the recipients' count as
					 * ub2s, and the payload as an object cell. */
					tns_aq_form_t form = { tns_is_oci(pinfo), false };
					int len = tns_aq_int(tvb, &offset, &form, 2);
					if ( len > 0 )
					{
						offset = dissect_tns_aq_msg_props(tvb, pinfo, data_tree, offset, true, &form);
						tns_aq_int(tvb, &offset, &form, 2);         /* recipients */
						if ( form.native )
							offset = dissect_tns_aq_oci_object(tvb, pinfo, data_tree, offset);
						else
							offset = dissect_tns_value(tvb, pinfo, data_tree, offset, TNS_DATATYPE_ADT, 0,
								TNS_VALUE_OUT, 1, hf_tns_data_aq_payload, "Payload");
						proto_tree_add_item(data_tree, hf_tns_data_aq_msgid, tvb, offset, TNS_AQ_MSGID_LEN, ENC_NA);
						offset += TNS_AQ_MSGID_LEN;
					}
					ctx->walk = true;
				}
				else if ( call && call->func == TTI_TPC_TXN_SWITCH )
				{
					/* the application value and the transaction context
					 * (a ub2 length and the bytes), at fixed widths in
					 * the native form */
					tns_aq_form_t form = { tns_is_oci(pinfo), false };
					int v, len, start = offset;
					v = tns_aq_int(tvb, &offset, &form, 4);
					proto_tree_add_uint(data_tree, hf_tns_data_tpc_app_value, tvb, start, offset - start, v);
					len = tns_aq_int(tvb, &offset, &form, 2);
					if ( len > 0 )
					{
						proto_tree_add_item(data_tree, hf_tns_data_tpc_context, tvb, offset, len, ENC_NA);
						offset += len;
					}
					ctx->walk = true;
				}
				else if ( call && call->func == TTI_TPC_TXN_CHANGE_STATE )
				{
					tns_aq_form_t form = { tns_is_oci(pinfo), false };
					int v, start = offset;
					v = tns_aq_int(tvb, &offset, &form, 4);
					proto_tree_add_uint(data_tree, hf_tns_data_tpc_state, tvb, start, offset - start, v);
					ctx->walk = true;
				}
				else if ( call && call->func == TTI_LOBOPS )
				{
					/* A LOB operation's reply: the locator as the server
					 * now sees it - as long as the one sent, and changed
					 * by a mutating call - then per operation the new
					 * temporary LOB's charset, the SCN slots and the
					 * amount the call sent, or a boolean. */
					uint64_t u = 0;
					int start, v = 0;
					unsigned fv = tns_field_version(pinfo);

					if ( call->lob_locator_len > 0 )
					{
						proto_tree_add_item(data_tree, hf_tns_data_lob_locator, tvb, offset,
							call->lob_locator_len, ENC_NA);
						offset += call->lob_locator_len;
					}
					if ( call->lob_op == TNS_LOB_OP_CREATE_TEMP )
					{
						start = offset;
						offset += get_sb4_custom(tvb, offset, &v);
						proto_tree_add_uint(data_tree, hf_tns_data_lob_charset, tvb, start, offset - start, v);
					}
					for ( uint32_t i = 0; i < call->lob_scn_len && tvb_reported_length_remaining(tvb, offset) > 0; i++ )
						offset += get_sb4_custom(tvb, offset, &v);
					if ( call->lob_amount )
					{
						start = offset;
						offset += get_ub8_custom(tvb, offset, &u);
						proto_tree_add_uint64(data_tree, hf_tns_data_lob_amount, tvb, start, offset - start, u);
					}
					/* from 12.1 a new temporary LOB has a flag byte
					 * after its charset */
					if ( call->lob_op == TNS_LOB_OP_CREATE_TEMP && (fv == 0 || fv >= TNS_FV_12_1) )
						offset += 1;
					if ( call->lob_op == TNS_LOB_OP_IS_OPEN || call->lob_op == TNS_LOB_OP_FILE_EXISTS
						|| call->lob_op == TNS_LOB_OP_FILE_ISOPEN )
					{
						proto_tree_add_item(data_tree, hf_tns_data_lob_flag, tvb, offset, 1, ENC_NA);
						offset += 1;
					}
					ctx->walk = true;
				}
			}
			break;
		}

		case SQLNET_PIGGYBACK_FUNC:
		{
			int cursors_start;
			uint64_t cursors_len;
			uint8_t piggyback_id = tvb_get_uint8(tvb, offset);
			proto_tree_add_item(data_tree, hf_tns_data_piggyback_id, tvb, offset, 1, ENC_BIG_ENDIAN);
			offset += 1;
			proto_tree_add_item(data_tree, hf_tns_data_tseq, tvb, offset, 1, ENC_BIG_ENDIAN);
			offset += 1;
			offset = dissect_tns_call_token(tvb, pinfo, data_tree, offset);
			/* Only the close-cursors piggyback carries a cursor list:
			 * a pointer, a count, then that many ub4 cursor ids. The
			 * other piggybacks have bodies of their own. */
			if ( piggyback_id != TTI_CLOSE_CURSORS )
			{
				offset = dissect_tns_piggyback_body(tvb, pinfo, data_tree, offset, piggyback_id, &ctx->walk);
				break;
			}
			/* An OCI client writes the list in the native form: an
			 * 8-byte pointer, a ub8 count and the ids little-endian;
			 * to 11.1 the pointer is a byte and the count a ub4. */
			bool native = tns_is_oci(pinfo);
			bool fv_11_1 = tns_field_version(pinfo) == TNS_FV_11_1;
			const tns_aq_form_t form = { native, native && !fv_11_1 };
			tns_aq_ptr(tvb, &offset, fv_11_1 ? &tns_aq_thin : &form);
			cursors_start = offset;
			if ( form.wide )
			{
				cursors_len = tvb_get_letoh64(tvb, offset);
				offset += 8;
			}
			else
				cursors_len = (uint32_t)tns_aq_int(tvb, &offset, &form, 4);
			/* The count comes off the wire and every cursor takes at
			 * least one byte, or four in the native form, so a count
			 * larger than that cannot be real. Say so and stop, rather
			 * than looping on a number somebody else chose. */
			if ( cursors_len > (uint64_t)tvb_reported_length_remaining(tvb, offset) / (native ? 4 : 1) )
			{
				proto_tree_add_expert(data_tree, pinfo, &ei_tns_data_piggyback_cursors,
					tvb, cursors_start, offset - cursors_start);
				break;
			}
			for ( uint64_t i = 0; i < cursors_len; i++ )
			{
				int start = offset;
				int cursor = tns_aq_int(tvb, &offset, &form, 4);
				proto_tree_add_uint(data_tree, hf_tns_cursor, tvb, start, offset - start, cursor);
			}
			/* The call this piggyback rides in front of follows it. */
			ctx->walk = true;
			break;
		}
		case SQLNET_FAST_AUTH:
		{
			/* A 23ai client cannot open a session with the three separate
			 * handshake messages: from field version 23.1 ext 1 it sends
			 * them in one packet behind this header - a version and two
			 * flags - with the protocol message, three unused character
			 * set fields, the field version the bundle is written at, the
			 * data types message and the session key request following
			 * one after another. The server answers with its three
			 * replies in one packet too. */
			unsigned len;

			if ( !is_request )
				break;

			proto_tree_add_item(data_tree, hf_tns_data_fastauth_version, tvb, offset, 1, ENC_NA);
			offset += 3; /* version and two flags */
			if ( tvb_get_uint8(tvb, offset) != SQLNET_SET_PROTOCOL )
				break;
			proto_tree_add_item(data_tree, hf_tns_data_id, tvb, offset, 1, ENC_BIG_ENDIAN);
			offset += 1;
			proto_tree_add_item(data_tree, hf_tns_data_setp_acc_version, tvb, offset, 1, ENC_BIG_ENDIAN);
			offset += 2; /* the version and the list's 0 terminator */
			proto_tree_add_item_ret_length(data_tree, hf_tns_data_setp_cli_plat, tvb, offset, -1,
				ENC_ASCII|ENC_NA, &len);
			offset += len;
			offset += 5; /* unused charset, charset flag and ncharset */
			proto_tree_add_item(data_tree, hf_tns_data_setdt_field_version, tvb, offset, 1, ENC_NA);
			offset += 1;
			/* The data types message and the session key request follow,
			 * and the walker steps into them. The call in the bundle
			 * carries no token, whatever field version its data types
			 * message negotiates. */
			ctx->no_token = true;
			ctx->walk = true;
			break;
		}

		case SQLNET_SNS:
		{
			proto_tree_add_item(data_tree, hf_tns_data_id, tvb, offset, 4, ENC_BIG_ENDIAN);
			offset += 4;
			proto_tree_add_item(data_tree, hf_tns_data_length, tvb, offset, 2, ENC_BIG_ENDIAN);
			offset += 2;

			if ( is_request )
			{
				proto_tree_add_item(data_tree, hf_tns_data_sns_cli_vers, tvb, offset, 4, ENC_BIG_ENDIAN);
			}
			else
			{
				proto_tree_add_item(data_tree, hf_tns_data_sns_srv_vers, tvb, offset, 4, ENC_BIG_ENDIAN);
			}
			offset += 4;

			uint16_t num_services = tvb_get_ntohs(tvb, offset);
			proto_tree_add_item(data_tree, hf_tns_data_sns_srvcnt, tvb, offset, 2, ENC_BIG_ENDIAN);
			/* With encryption picked, the client's next negotiation packet
			 * - its Diffie-Hellman public key - is the last in the clear. */
			if ( is_request && !PINFO_FD_VISITED(pinfo) )
			{
				tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
				if ( tns_info->ano_encryption && !tns_info->ano_active_after )
					tns_info->ano_active_after = pinfo->num;
			}
			offset += 2;
			proto_tree_add_item(data_tree, hf_tns_data_sns_error, tvb, offset, 1, ENC_NA);
			offset += 1;

			/* Each service: a type, a sub-packet count and an error, then
			 * the sub-packets, each a length, a type and that many bytes
			 * of payload - all big-endian. A service opens with its
			 * version; in the encryption and integrity services the
			 * sub-packet after it lists the algorithms a client offers,
			 * or holds the one the server picked. */
			for ( unsigned i = 0; i < num_services && tvb_bytes_exist(tvb, offset, 8); i++ )
			{
				proto_tree *svc_tree;
				proto_item *svc_item;
				int svc_start = offset;
				uint16_t svc_type = tvb_get_ntohs(tvb, offset);
				uint16_t num_sub = tvb_get_ntohs(tvb, offset + 2);

				svc_tree = proto_tree_add_subtree_format(data_tree, tvb, offset, -1, ett_tns_sns_service,
					&svc_item, "Service: %s", val_to_str_const(svc_type, tns_sns_services, "unknown"));
				proto_tree_add_item(svc_tree, hf_tns_data_sns_service, tvb, offset, 2, ENC_BIG_ENDIAN);
				proto_tree_add_item(svc_tree, hf_tns_data_sns_subpackets, tvb, offset + 2, 2, ENC_BIG_ENDIAN);
				proto_tree_add_item(svc_tree, hf_tns_data_sns_svc_error, tvb, offset + 4, 4, ENC_BIG_ENDIAN);
				offset += 8;
				for ( unsigned j = 0; j < num_sub && tvb_bytes_exist(tvb, offset, 4); j++ )
				{
					uint16_t len = tvb_get_ntohs(tvb, offset);
					uint16_t sub_type = tvb_get_ntohs(tvb, offset + 2);
					proto_tree *sub_tree = proto_tree_add_subtree_format(svc_tree, tvb, offset, 4 + len,
						ett_tns_sns_subpacket, NULL, "Sub-packet %u: %s, %u bytes", j + 1,
						val_to_str_const(sub_type, tns_sns_subpacket_types, "unknown"), len);
					proto_tree_add_item(sub_tree, hf_tns_data_sns_sub_type, tvb, offset + 2, 2, ENC_BIG_ENDIAN);
					offset += 4;
					bool algs = j == 1 && (sub_type == TNS_ANO_SP_BYTES || sub_type == TNS_ANO_SP_UB1);
					if ( sub_type == TNS_ANO_SP_VERSION && len == 4 )
						proto_tree_add_item(sub_tree, hf_tns_data_sns_version, tvb, offset, 4, ENC_BIG_ENDIAN);
					else if ( algs && svc_type == TNS_ANO_ENCRYPTION )
					{
						for ( unsigned k = 0; k < len; k++ )
							proto_tree_add_item(sub_tree, hf_tns_data_sns_encryption, tvb, offset + k, 1, ENC_NA);
						/* the server's pick: anything but none turns
						 * encryption on once the client has answered */
						if ( !is_request && !PINFO_FD_VISITED(pinfo) && len == 1 && tvb_get_uint8(tvb, offset) != 0 )
							tns_get_conv_info(pinfo)->ano_encryption = true;
					}
					else if ( algs && svc_type == TNS_ANO_DATA_INTEGRITY )
						for ( unsigned k = 0; k < len; k++ )
							proto_tree_add_item(sub_tree, hf_tns_data_sns_integrity, tvb, offset + k, 1, ENC_NA);
					else if ( len > 0 )
						proto_tree_add_item(sub_tree, hf_tns_data_sns_sub_data, tvb, offset, len, ENC_NA);
					offset += len;
				}
				proto_item_set_len(svc_item, offset - svc_start);
			}
			break;
		}
	}

	return offset;
}

static void dissect_tns_connect(tvbuff_t *tvb, int offset, packet_info *pinfo _U_, proto_tree *tns_tree)
{
	proto_tree *connect_tree;
	uint32_t cd_offset, cd_len;
	int tns_offset = offset-8;
	static int * const flags[] = {
		&hf_tns_ntp_flag_hangon,
		&hf_tns_ntp_flag_crel,
		&hf_tns_ntp_flag_tduio,
		&hf_tns_ntp_flag_srun,
		&hf_tns_ntp_flag_dtest,
		&hf_tns_ntp_flag_cbio,
		&hf_tns_ntp_flag_asio,
		&hf_tns_ntp_flag_pio,
		&hf_tns_ntp_flag_grant,
		&hf_tns_ntp_flag_handoff,
		&hf_tns_ntp_flag_sigio,
		&hf_tns_ntp_flag_sigpipe,
		&hf_tns_ntp_flag_sigurg,
		&hf_tns_ntp_flag_urgentio,
		&hf_tns_ntp_flag_fdio,
		&hf_tns_ntp_flag_testop,
		NULL
	};

	connect_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		ett_tns_connect, NULL, "Connect");

	proto_tree_add_item(connect_tree, hf_tns_version, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(connect_tree, hf_tns_compat_version, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_bitmask(connect_tree, tvb, offset, hf_tns_service_options, ett_tns_sopt_flag, tns_service_options, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(connect_tree, hf_tns_sdu_size, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(connect_tree, hf_tns_max_tdu_size, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_bitmask(connect_tree, tvb, offset, hf_tns_nt_proto_characteristics, ett_tns_ntp_flag, flags, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(connect_tree, hf_tns_line_turnaround, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(connect_tree, hf_tns_value_of_one, tvb,
			offset, 2, ENC_NA);
	offset += 2;

	proto_tree_add_item_ret_uint(connect_tree, hf_tns_connect_data_length, tvb,
			offset, 2, ENC_BIG_ENDIAN, &cd_len);
	offset += 2;

	proto_tree_add_item_ret_uint(connect_tree, hf_tns_connect_data_offset, tvb,
			offset, 2, ENC_BIG_ENDIAN, &cd_offset);
	offset += 2;

	proto_tree_add_item(connect_tree, hf_tns_connect_data_max, tvb,
			offset, 4, ENC_BIG_ENDIAN);
	offset += 4;

	proto_tree_add_bitmask(connect_tree, tvb, offset, hf_tns_connect_flags0, ett_tns_conn_flag, tns_connect_flags, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_bitmask(connect_tree, tvb, offset, hf_tns_connect_flags1, ett_tns_conn_flag, tns_connect_flags, ENC_BIG_ENDIAN);
	offset += 1;

	/*
	 * XXX - sometimes it appears that this stuff isn't present
	 * in the packet.
	 */
	if ((uint32_t)(offset + 16) <= tns_offset+cd_offset)
	{
		proto_tree_add_item(connect_tree, hf_tns_trace_cf1, tvb,
				offset, 4, ENC_BIG_ENDIAN);
		offset += 4;

		proto_tree_add_item(connect_tree, hf_tns_trace_cf2, tvb,
				offset, 4, ENC_BIG_ENDIAN);
		offset += 4;

		proto_tree_add_item(connect_tree, hf_tns_trace_cid, tvb,
				offset, 8, ENC_BIG_ENDIAN);
		/* offset += 8;*/
	}

	if ( cd_len > 0)
	{
		/* A server reads at most 230 bytes of connect data from the
		 * CONNECT, so a longer descriptor is not in it: the CONNECT
		 * ends at the data offset, and the descriptor follows in a
		 * Data packet of its own.
		 */
		if (tvb_reported_length_remaining(tvb, tns_offset + cd_offset)) {
			proto_tree_add_item(connect_tree, hf_tns_connect_data, tvb,
				tns_offset+cd_offset, -1, ENC_ASCII);
		} else {
			proto_tree_add_expert(connect_tree, pinfo, &ei_tns_connect_data_next_packet, tvb, 0, 0);
			if (!PINFO_FD_VISITED(pinfo)) {
				tns_conv_info_t *tns_info = tns_get_conv_info(pinfo);
				tns_info->pending_connect_data = cd_len;
			}
		}
	}
}

static void dissect_tns_accept(tvbuff_t *tvb, int offset, packet_info *pinfo _U_, proto_tree *tns_tree)
{
	proto_tree *accept_tree;
	uint32_t accept_offset, accept_len;
	uint16_t version;
	int tns_offset = offset-8;

	accept_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		    ett_tns_accept, NULL, "Accept");

	proto_tree_add_item(accept_tree, hf_tns_version, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_bitmask(accept_tree, tvb, offset, hf_tns_service_options, ett_tns_sopt_flag, tns_service_options, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(accept_tree, hf_tns_sdu_size, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(accept_tree, hf_tns_max_tdu_size, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(accept_tree, hf_tns_value_of_one, tvb,
			offset, 2, ENC_NA);
	offset += 2;

	proto_tree_add_item_ret_uint(accept_tree, hf_tns_accept_data_length, tvb,
			offset, 2, ENC_BIG_ENDIAN, &accept_len);
	offset += 2;

	proto_tree_add_item_ret_uint(accept_tree, hf_tns_accept_data_offset, tvb,
			offset, 2, ENC_BIG_ENDIAN, &accept_offset);
	offset += 2;

	proto_tree_add_bitmask(accept_tree, tvb, offset, hf_tns_connect_flags0, ett_tns_conn_flag, tns_connect_flags, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_bitmask(accept_tree, tvb, offset, hf_tns_connect_flags1, ett_tns_conn_flag, tns_connect_flags, ENC_BIG_ENDIAN);

	/* From version 315 the session data unit is offered again as 32
	 * bits, 24 bytes into the ACCEPT, and from 318 a flags2 word follows
	 * at 33 - both ahead of any connect data. */
	version = tvb_get_ntohs(tvb, tns_offset + 8);
	if ( version >= 315 && accept_offset >= 8 + 24 + 4 && tvb_bytes_exist(tvb, tns_offset + 8 + 24, 4) )
		proto_tree_add_item(accept_tree, hf_tns_accept_sdu, tvb, tns_offset + 8 + 24, 4, ENC_BIG_ENDIAN);
	if ( version >= 318 && accept_offset >= 8 + 33 + 4 && tvb_bytes_exist(tvb, tns_offset + 8 + 33, 4) )
		proto_tree_add_bitmask(accept_tree, tvb, tns_offset + 8 + 33, hf_tns_accept_flags2,
			ett_tns_accept_flags2, tns_accept_flags2, ENC_BIG_ENDIAN);

	if ( accept_len > 0)
	{
		proto_tree_add_item(accept_tree, hf_tns_accept_data, tvb,
			tns_offset+accept_offset, -1, ENC_ASCII);
	}
	return;
}


static void dissect_tns_refuse(tvbuff_t *tvb, int offset, packet_info *pinfo _U_, proto_tree *tns_tree)
{
	/* TODO
	 * According to some reverse engineers, the refuse packet is also sent when the login fails.
	 * Byte 54 shows if this is due to invalid ID (0x02) or password (0x03).
	 * At now we do not have pcaps with such messages to check this statement.
	 */
	proto_tree *refuse_tree;

	refuse_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		    ett_tns_refuse, NULL, "Refuse");

	proto_tree_add_item(refuse_tree, hf_tns_refuse_reason_user, tvb,
			offset, 1, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_item(refuse_tree, hf_tns_refuse_reason_system, tvb,
			offset, 1, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_item(refuse_tree, hf_tns_refuse_data_length, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(refuse_tree, hf_tns_refuse_data, tvb,
			offset, -1, ENC_ASCII);
}


static void dissect_tns_abort(tvbuff_t *tvb, int offset, packet_info *pinfo _U_, proto_tree *tns_tree)
{
	proto_tree *abort_tree;

	abort_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		    ett_tns_abort, NULL, "Abort");

	proto_tree_add_item(abort_tree, hf_tns_abort_reason_user, tvb,
			offset, 1, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_item(abort_tree, hf_tns_abort_reason_system, tvb,
			offset, 1, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_item(abort_tree, hf_tns_abort_data, tvb,
			offset, -1, ENC_ASCII);
}


static void dissect_tns_marker(tvbuff_t *tvb, int offset, packet_info *pinfo, proto_tree *tns_tree, int is_attention)
{
	proto_tree *marker_tree;

	marker_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		    ett_tns_marker, NULL, is_attention ? "Attention" : "Marker");

	proto_tree_add_item(marker_tree, hf_tns_marker_type, tvb,
			offset, 1, ENC_BIG_ENDIAN);
	offset += 1;

	proto_tree_add_item(marker_tree, hf_tns_marker_data_byte, tvb,
			offset, 1, ENC_BIG_ENDIAN);
	offset += 1;

	/* The last byte selects break vs reset for a data marker. */
	if ( tvb_reported_length_remaining(tvb, offset) > 0 )
	{
		uint32_t func = tvb_get_uint8(tvb, offset);
		proto_tree_add_item(marker_tree, hf_tns_marker_function, tvb,
				offset, 1, ENC_BIG_ENDIAN);
		col_append_fstr(pinfo->cinfo, COL_INFO, ", %s",
				val_to_str_const(func, tns_marker_functions, "Unknown"));
	}
}

static void dissect_tns_redirect(tvbuff_t *tvb, int offset, packet_info *pinfo _U_, proto_tree *tns_tree)
{
	proto_tree *redirect_tree;

	redirect_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		    ett_tns_redirect, NULL, "Redirect");

	proto_tree_add_item(redirect_tree, hf_tns_redirect_data_length, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(redirect_tree, hf_tns_redirect_data, tvb,
			offset, -1, ENC_ASCII);
}

static void dissect_tns_control(tvbuff_t *tvb, int offset, packet_info *pinfo _U_, proto_tree *tns_tree)
{
	proto_tree *control_tree;

	control_tree = proto_tree_add_subtree(tns_tree, tvb, offset, -1,
		    ett_tns_control, NULL, "Control");

	proto_tree_add_item(control_tree, hf_tns_control_cmd, tvb,
			offset, 2, ENC_BIG_ENDIAN);
	offset += 2;

	proto_tree_add_item(control_tree, hf_tns_control_data, tvb,
			offset, -1, ENC_NA);
}

static unsigned
get_tns_pdu_len(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
	/*
	 * Get the 16-bit length of the TNS message, including header
	 */
	unsigned length = tvb_get_ntohs(tvb, offset);
	offset += 4;
	uint8_t type = tvb_get_uint8(tvb, offset);
	/* Type 0xf (data descriptor, LOB/FILE data) has data which follows
	 * immediately (no new PDU header) but is not counted in the PDU
	 * length field either.
	 */
	if (type == TNS_TYPE_DD) {
		offset += 8;
		if (!tvb_bytes_exist(tvb, offset, 4)) {
			/* return 0 makes tcp_dissect_pdus() report
			 * DESEGMENT_ONE_MORE_SEGMENT to the TCP dissector.
			 */
			return 0;
		}
		unsigned dd_len = tvb_get_ntohl(tvb, offset);
		return length + dd_len;
	}
	return length;
}

static unsigned
get_tns_pdu_len_nochksum(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
	/*
	 * Get the 32-bit length of the TNS message, including header
	 */
	unsigned length = tvb_get_ntohl(tvb, offset);
	offset += 4;
	uint8_t type = tvb_get_uint8(tvb, offset);
	/* Type 0xf (data descriptor, LOB/FILE data) has data which follows
	 * immediately (no new PDU header) but is not counted in the PDU
	 * length field either.
	 */
	if (type == TNS_TYPE_DD) {
		offset += 8;
		if (!tvb_bytes_exist(tvb, offset, 4)) {
			/* return 0 makes tcp_dissect_pdus() report
			 * DESEGMENT_ONE_MORE_SEGMENT to the TCP dissector.
			 */
			return 0;
		}
		unsigned dd_len = tvb_get_ntohl(tvb, offset);
		return length + dd_len;
	}

	return length;
}

static int
dissect_tns(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
	uint32_t length;
	uint16_t chksum;
	uint8_t type;

	/*
	 * First, do a sanity check to make sure what we have
	 * starts with a TNS PDU.
	 */
	if (tvb_bytes_exist(tvb, 4, 1)) {
		/*
		 * Well, we have the packet type; let's make sure
		 * it's a known type.
		 */
		type = tvb_get_uint8(tvb, 4);
		if (type < TNS_TYPE_CONNECT || type > TNS_TYPE_MAX)
			return 0;	/* it's not a known type */
	}

	/*
	 * In some messages (observed in Oracle12c) packet length has 4 bytes
	 * instead of 2.
	 *
	 * If packet length has 2 bytes, length and checksum equals two unsigned
	 * 16-bit numbers. Packet checksum is generally unused (equal zero),
	 * but 10g client may set 2nd byte to 4.
	 *
	 * Else, Oracle 12c combine these two 16-bit numbers into one 32-bit.
	 * This number represents the packet length. Checksum is omitted.
	 */
	chksum = tvb_get_ntohs(tvb, 2);

	length = (chksum == 0 || chksum == 4) ? 2 : 4;

	tcp_dissect_pdus(tvb, pinfo, tree, tns_desegment, TNS_HDR_LEN,
			(length == 2 ? get_tns_pdu_len : get_tns_pdu_len_nochksum),
			dissect_tns_pdu, data);

	return tvb_captured_length(tvb);
}

static int
dissect_tns_pdu(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
	proto_tree *tns_tree, *ti;
	proto_item *hidden_item;
	unsigned offset = 0;
	uint32_t length;
	uint16_t chksum;
	uint8_t type;

	col_set_str(pinfo->cinfo, COL_PROTOCOL, "TNS");

	col_set_str(pinfo->cinfo, COL_INFO,
			(pinfo->match_uint == pinfo->destport) ? "Request" : "Response");

	ti = proto_tree_add_item(tree, proto_tns, tvb, 0, -1, ENC_NA);
	tns_tree = proto_item_add_subtree(ti, ett_tns);

	if (pinfo->match_uint == pinfo->destport)
	{
		hidden_item = proto_tree_add_boolean(tns_tree, hf_tns_request,
					tvb, offset, 0, true);
	}
	else
	{
		hidden_item = proto_tree_add_boolean(tns_tree, hf_tns_response,
					tvb, offset, 0, true);
	}
	proto_item_set_hidden(hidden_item);

	chksum = tvb_get_ntohs(tvb, offset+2);
	if (chksum == 0 || chksum == 4)
	{
		proto_tree_add_item_ret_uint(tns_tree, hf_tns_length, tvb, offset,
					2, ENC_BIG_ENDIAN, &length);
		offset += 2;
		proto_tree_add_checksum(tns_tree, tvb, offset, hf_tns_packet_checksum,
					-1, NULL, pinfo, 0, ENC_BIG_ENDIAN, PROTO_CHECKSUM_NO_FLAGS);
		offset += 2;
	}
	else
	{
		/* Oracle 12c uses checksum bytes as part of the packet length. */
		proto_tree_add_item_ret_uint(tns_tree, hf_tns_length, tvb, offset,
					4, ENC_BIG_ENDIAN, &length);
		offset += 4;
	}

	type = tvb_get_uint8(tvb, offset);
	proto_tree_add_uint(tns_tree, hf_tns_packet_type, tvb,
			offset, 1, type);
	offset += 1;

	col_append_fstr(pinfo->cinfo, COL_INFO, ", %s (%u)",
			val_to_str_const(type, tns_type_vals, "Unknown"), type);

	/* A listener handing a TLS connection to a dedicated server sets
	 * 0x08 in its RESEND: the server runs a TLS handshake of its own on
	 * the connection, and the client sends the CONNECT again over it. */
	static int * const packet_flags[] = {
		&hf_tns_packet_flags_tls_reneg,
		NULL
	};
	proto_tree_add_bitmask(tns_tree, tvb, offset, hf_tns_packet_flags,
			ett_tns_packet_flags, packet_flags, ENC_NA);
	offset += 1;

	proto_tree_add_checksum(tns_tree, tvb, offset, hf_tns_header_checksum, -1, NULL, pinfo, 0, ENC_BIG_ENDIAN, PROTO_CHECKSUM_NO_FLAGS);
	offset += 2;

	switch (type)
	{
		case TNS_TYPE_CONNECT:
			dissect_tns_connect(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_ACCEPT:
			dissect_tns_accept(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_REFUSE:
			dissect_tns_refuse(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_REDIRECT:
			dissect_tns_redirect(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_ABORT:
			dissect_tns_abort(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_MARKER:
			dissect_tns_marker(tvb,offset,pinfo,tns_tree, 0);
			break;
		case TNS_TYPE_ATTENTION:
			dissect_tns_marker(tvb,offset,pinfo,tns_tree, 1);
			break;
		case TNS_TYPE_CONTROL:
			dissect_tns_control(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_DATA:
			dissect_tns_data(tvb,offset,pinfo,tns_tree);
			break;
		case TNS_TYPE_DD:
			dissect_tns_data_descriptor(tvb,offset,pinfo,tns_tree, length);
			break;
		default:
			call_data_dissector(tvb_new_subset_remaining(tvb, offset), pinfo,
			    tns_tree);
			break;
	}

	return tvb_captured_length(tvb);
}

void proto_register_tns(void)
{
	static hf_register_info hf[] = {
		{ &hf_tns_response, {
			"Response", "tns.response", FT_BOOLEAN, BASE_NONE,
			NULL, 0x0, "true if TNS response", HFILL }},
		{ &hf_tns_request, {
			"Request", "tns.request", FT_BOOLEAN, BASE_NONE,
			NULL, 0x0, "true if TNS request", HFILL }},
		{ &hf_tns_length, {
			"Packet Length", "tns.length", FT_UINT32, BASE_DEC,
			NULL, 0x0, "Length of TNS packet", HFILL }},
		{ &hf_tns_packet_checksum, {
			"Packet Checksum", "tns.packet_checksum", FT_UINT16, BASE_HEX,
			NULL, 0x0, "Checksum of Packet Data", HFILL }},
		{ &hf_tns_header_checksum, {
			"Header Checksum", "tns.header_checksum", FT_UINT16, BASE_HEX,
			NULL, 0x0, "Checksum of Header Data", HFILL }},

		{ &hf_tns_version, {
			"Version", "tns.version", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_compat_version, {
			"Version (Compatible)", "tns.compat_version", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_service_options, {
			"Service Options", "tns.service_options", FT_UINT16, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_sopt_flag_bconn, {
			"Broken Connect Notify", "tns.so_flag.bconn", FT_BOOLEAN, 16,
			NULL, 0x2000, NULL, HFILL }},
		{ &hf_tns_sopt_flag_pc, {
			"Packet Checksum", "tns.so_flag.pc", FT_BOOLEAN, 16,
			NULL, 0x1000, NULL, HFILL }},
		{ &hf_tns_sopt_flag_hc, {
			"Header Checksum", "tns.so_flag.hc", FT_BOOLEAN, 16,
			NULL, 0x0800, NULL, HFILL }},
		{ &hf_tns_sopt_flag_fd, {
			"Full Duplex", "tns.so_flag.fd", FT_BOOLEAN, 16,
			NULL, 0x0400, NULL, HFILL }},
		{ &hf_tns_sopt_flag_hd, {
			"Half Duplex", "tns.so_flag.hd", FT_BOOLEAN, 16,
			NULL, 0x0200, NULL, HFILL }},
		{ &hf_tns_sopt_flag_dc1, {
			"Don't Care", "tns.so_flag.dc1", FT_BOOLEAN, 16,
			NULL, 0x0100, NULL, HFILL }},
		{ &hf_tns_sopt_flag_dc2, {
			"Don't Care", "tns.so_flag.dc2", FT_BOOLEAN, 16,
			NULL, 0x0080, NULL, HFILL }},
		{ &hf_tns_sopt_flag_dio, {
			"Direct IO to Transport", "tns.so_flag.dio", FT_BOOLEAN, 16,
			NULL, 0x0010, NULL, HFILL }},
		{ &hf_tns_sopt_flag_ap, {
			"Attention Processing", "tns.so_flag.ap", FT_BOOLEAN, 16,
			NULL, 0x0008, NULL, HFILL }},
		{ &hf_tns_sopt_flag_ra, {
			"Can Receive Attention", "tns.so_flag.ra", FT_BOOLEAN, 16,
			NULL, 0x0004, NULL, HFILL }},
		{ &hf_tns_sopt_flag_sa, {
			"Can Send Attention", "tns.so_flag.sa", FT_BOOLEAN, 16,
			NULL, 0x0002, NULL, HFILL }},


		{ &hf_tns_sdu_size, {
			"Session Data Unit Size", "tns.sdu_size", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_max_tdu_size, {
			"Maximum Transmission Data Unit Size", "tns.max_tdu_size", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_nt_proto_characteristics, {
			"NT Protocol Characteristics", "tns.nt_proto_characteristics", FT_UINT16, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_ntp_flag_hangon, {
			"Hangon to listener connect", "tns.ntp_flag.hangon", FT_BOOLEAN, 16,
			NULL, 0x8000, NULL, HFILL }},
		{ &hf_tns_ntp_flag_crel, {
			"Confirmed release", "tns.ntp_flag.crel", FT_BOOLEAN, 16,
			NULL, 0x4000, NULL, HFILL }},
		{ &hf_tns_ntp_flag_tduio, {
			"TDU based IO", "tns.ntp_flag.tduio", FT_BOOLEAN, 16,
			NULL, 0x2000, NULL, HFILL }},
		{ &hf_tns_ntp_flag_srun, {
			"Spawner running", "tns.ntp_flag.srun", FT_BOOLEAN, 16,
			NULL, 0x1000, NULL, HFILL }},
		{ &hf_tns_ntp_flag_dtest, {
			"Data test", "tns.ntp_flag.dtest", FT_BOOLEAN, 16,
			NULL, 0x0800, NULL, HFILL }},
		{ &hf_tns_ntp_flag_cbio, {
			"Callback IO supported", "tns.ntp_flag.cbio", FT_BOOLEAN, 16,
			NULL, 0x0400, NULL, HFILL }},
		{ &hf_tns_ntp_flag_asio, {
			"ASync IO Supported", "tns.ntp_flag.asio", FT_BOOLEAN, 16,
			NULL, 0x0200, NULL, HFILL }},
		{ &hf_tns_ntp_flag_pio, {
			"Packet oriented IO", "tns.ntp_flag.pio", FT_BOOLEAN, 16,
			NULL, 0x0100, NULL, HFILL }},
		{ &hf_tns_ntp_flag_grant, {
			"Can grant connection to another", "tns.ntp_flag.grant", FT_BOOLEAN, 16,
			NULL, 0x0080, NULL, HFILL }},
		{ &hf_tns_ntp_flag_handoff, {
			"Can handoff connection to another", "tns.ntp_flag.handoff", FT_BOOLEAN, 16,
			NULL, 0x0040, NULL, HFILL }},
		{ &hf_tns_ntp_flag_sigio, {
			"Generate SIGIO signal", "tns.ntp_flag.sigio", FT_BOOLEAN, 16,
			NULL, 0x0020, NULL, HFILL }},
		{ &hf_tns_ntp_flag_sigpipe, {
			"Generate SIGPIPE signal", "tns.ntp_flag.sigpipe", FT_BOOLEAN, 16,
			NULL, 0x0010, NULL, HFILL }},
		{ &hf_tns_ntp_flag_sigurg, {
			"Generate SIGURG signal", "tns.ntp_flag.sigurg", FT_BOOLEAN, 16,
			NULL, 0x0008, NULL, HFILL }},
		{ &hf_tns_ntp_flag_urgentio, {
			"Urgent IO supported", "tns.ntp_flag.urgentio", FT_BOOLEAN, 16,
			NULL, 0x0004, NULL, HFILL }},
		{ &hf_tns_ntp_flag_fdio, {
			"Full duplex IO supported", "tns.ntp_flag.dfio", FT_BOOLEAN, 16,
			NULL, 0x0002, NULL, HFILL }},
		{ &hf_tns_ntp_flag_testop, {
			"Test operation", "tns.ntp_flag.testop", FT_BOOLEAN, 16,
			NULL, 0x0001, NULL, HFILL }},




		{ &hf_tns_line_turnaround, {
			"Line Turnaround Value", "tns.line_turnaround", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_value_of_one, {
			"Value of 1 in Hardware", "tns.value_of_one", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_connect_data_length, {
			"Length of Connect Data", "tns.connect_data_length", FT_UINT16,
			BASE_DEC|BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL }},
		{ &hf_tns_connect_data_offset, {
			"Offset to Connect Data", "tns.connect_data_offset", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_connect_data_max, {
			"Maximum Receivable Connect Data", "tns.connect_data_max", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_connect_flags0, {
			"Connect Flags 0", "tns.connect_flags0", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_connect_flags1, {
			"Connect Flags 1", "tns.connect_flags1", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_conn_flag_security_reneg, {
			"Security renegotiation supported", "tns.connect_flags.security_renegotiation", FT_BOOLEAN, 8,
			NULL, 0x80, NULL, HFILL }},
		{ &hf_tns_conn_flag_nareq, {
			"NA services required", "tns.connect_flags.nareq", FT_BOOLEAN, 8,
			NULL, 0x10, NULL, HFILL }},
		{ &hf_tns_conn_flag_no_na_services, {
			"No NA services", "tns.connect_flags.no_na_services", FT_BOOLEAN, 8,
			NULL, 0x08, "A client does not negotiate native network encryption and integrity", HFILL }},
		{ &hf_tns_conn_flag_na_disabled, {
			"NA services disabled", "tns.connect_flags.na_disabled", FT_BOOLEAN, 8,
			NULL, 0x04, "A client does not negotiate native network encryption and integrity", HFILL }},
		{ &hf_tns_conn_flag_ichg, {
			"Interchange is involved", "tns.connect_flags.ichg", FT_BOOLEAN, 8,
			NULL, 0x02, NULL, HFILL }},
		{ &hf_tns_conn_flag_wantna, {
			"NA services wanted", "tns.connect_flags.wantna", FT_BOOLEAN, 8,
			NULL, 0x01, NULL, HFILL }},


		{ &hf_tns_trace_cf1, {
			"Trace Cross Facility Item 1", "tns.trace_cf1", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_trace_cf2, {
			"Trace Cross Facility Item 2", "tns.trace_cf2", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_trace_cid, {
			"Trace Unique Connection ID", "tns.trace_cid", FT_UINT64, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_connect_data, {
			"Connect Data", "tns.connect_data", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_accept_data_length, {
			"Accept Data Length", "tns.accept_data_length", FT_UINT16,
			BASE_DEC|BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL }},
		{ &hf_tns_accept_data, {
			"Accept Data", "tns.accept_data", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_accept_sdu, {
			"Session Data Unit Size (32-bit)", "tns.accept_sdu", FT_UINT32, BASE_DEC,
			NULL, 0x0, "The session data unit a version 315 or later ACCEPT offers, past the 16-bit field's reach", HFILL }},
		{ &hf_tns_accept_flags2, {
			"Flags 2", "tns.accept_flags2", FT_UINT32, BASE_HEX,
			NULL, 0x0, "What a version 318 or later server offers the client", HFILL }},
		{ &hf_tns_accept_flags2_check_oob, {
			"Check Out-of-Band", "tns.accept_flags2.check_oob", FT_BOOLEAN, 32,
			NULL, 0x00000001, NULL, HFILL }},
		{ &hf_tns_accept_flags2_end_of_response, {
			"End of Response", "tns.accept_flags2.end_of_response", FT_BOOLEAN, 32,
			NULL, 0x02000000, "Replies end with an end-of-response marker, so the client can pipeline calls", HFILL }},
		{ &hf_tns_accept_flags2_fast_auth, {
			"Fast Authentication", "tns.accept_flags2.fast_auth", FT_BOOLEAN, 32,
			NULL, 0x10000000, "The client may send its protocol, data types and session key in one bundle", HFILL }},
		{ &hf_tns_accept_data_offset, {
			"Offset to Accept Data", "tns.accept_data_offset", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_refuse_reason_user, {
			"Refuse Reason (User)", "tns.refuse_reason_user", FT_UINT8, BASE_HEX,
			NULL, 0x0, "Refuse Reason from Application", HFILL }},
		{ &hf_tns_refuse_reason_system, {
			"Refuse Reason (System)", "tns.refuse_reason_system", FT_UINT8, BASE_HEX,
			NULL, 0x0, "Refuse Reason from System", HFILL }},
		{ &hf_tns_refuse_data_length, {
			"Refuse Data Length", "tns.refuse_data_length", FT_UINT16,
			BASE_DEC|BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL }},
		{ &hf_tns_refuse_data, {
			"Refuse Data", "tns.refuse_data", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_abort_reason_user, {
			"Abort Reason (User)", "tns.abort_reason_user", FT_UINT8, BASE_HEX,
			NULL, 0x0, "Abort Reason from Application", HFILL }},
		{ &hf_tns_abort_reason_system, {
			"Abort Reason (User)", "tns.abort_reason_system", FT_UINT8, BASE_HEX,
			NULL, 0x0, "Abort Reason from System", HFILL }},
		{ &hf_tns_abort_data, {
			"Abort Data", "tns.abort_data", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_marker_type, {
			"Marker Type", "tns.marker.type", FT_UINT8, BASE_HEX,
			VALS(tns_marker_types), 0x0, NULL, HFILL }},
		{ &hf_tns_marker_data_byte, {
			"Marker Data Byte", "tns.marker.databyte", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_marker_function, {
			"Marker Function", "tns.marker.function", FT_UINT8, BASE_DEC,
			VALS(tns_marker_functions), 0x0, NULL, HFILL }},
#if 0
		{ &hf_tns_marker_data, {
			"Marker Data", "tns.marker.data", FT_UINT16, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
#endif

		{ &hf_tns_control_cmd, {
			"Control Command", "tns.control.cmd", FT_UINT16, BASE_HEX,
			VALS(tns_control_cmds), 0x0, NULL, HFILL }},
		{ &hf_tns_control_data, {
			"Control Data", "tns.control.data", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_redirect_data_length, {
			"Redirect Data Length", "tns.redirect_data_length", FT_UINT16,
			BASE_DEC|BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL }},
		{ &hf_tns_redirect_data, {
			"Redirect Data", "tns.redirect_data", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_flag, {
			"Data Flag", "tns.data_flag", FT_UINT16, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_flag_send, {
			"Send Token", "tns.data_flag.send", FT_BOOLEAN, 16,
			NULL, 0x1, NULL, HFILL }},
		{ &hf_tns_data_flag_rc, {
			"Request Confirmation", "tns.data_flag.rc", FT_BOOLEAN, 16,
			NULL, 0x2, NULL, HFILL }},
		{ &hf_tns_data_flag_c, {
			"Confirmation", "tns.data_flag.c", FT_BOOLEAN, 16,
			NULL, 0x4, NULL, HFILL }},
		{ &hf_tns_data_flag_reserved, {
			"Reserved", "tns.data_flag.reserved", FT_BOOLEAN, 16,
			NULL, 0x8, NULL, HFILL }},
		{ &hf_tns_data_flag_more, {
			"More Data to Come", "tns.data_flag.more", FT_BOOLEAN, 16,
			NULL, 0x0020, NULL, HFILL }},
		{ &hf_tns_data_flag_eof, {
			"End of File", "tns.data_flag.eof", FT_BOOLEAN, 16,
			NULL, 0x0040, NULL, HFILL }},
		{ &hf_tns_data_flag_dic, {
			"Do Immediate Confirmation", "tns.data_flag.dic", FT_BOOLEAN, 16,
			NULL, 0x0080, NULL, HFILL }},
		{ &hf_tns_data_flag_rts, {
			"Request To Send", "tns.data_flag.rts", FT_BOOLEAN, 16,
			NULL, 0x0100, NULL, HFILL }},
		{ &hf_tns_data_flag_sntt, {
			"Send NT Trailer", "tns.data_flag.sntt", FT_BOOLEAN, 16,
			NULL, 0x0200, NULL, HFILL }},
		{ &hf_tns_data_flag_end_of_request, {
			"End of Request", "tns.data_flag.end_of_request", FT_BOOLEAN, 16,
			NULL, 0x0800, "The packet ends one of a pipeline's calls", HFILL }},
		{ &hf_tns_data_flag_begin_pipeline, {
			"Begin Pipeline", "tns.data_flag.begin_pipeline", FT_BOOLEAN, 16,
			NULL, 0x1000, "The packet carries the first call of a pipeline", HFILL }},
		{ &hf_tns_data_flag_end_of_response, {
			"End of Response", "tns.data_flag.end_of_response", FT_BOOLEAN, 16,
			NULL, 0x2000, "The packet ends a reply, which closes with an end-of-response marker", HFILL }},

		{ &hf_tns_data_id, {
			"Data ID", "tns.data_id", FT_UINT32, BASE_HEX,
			VALS(tns_data_funcs), 0x0, NULL, HFILL }},
		{ &hf_tns_data_length, {
			"Data Length", "tns.data_length", FT_UINT32,
			BASE_DEC|BASE_UNIT_STRING, UNS(&units_byte_bytes), 0x0, NULL, HFILL }},

		{ &hf_tns_data_oci_id, {
			"Call ID", "tns.data_oci.id", FT_UINT8, BASE_HEX|BASE_EXT_STRING,
			&tns_data_oci_subfuncs_ext, 0x00, NULL, HFILL }},

		{ &hf_tns_data_tseq, {
			"TSeq", "tns.data_tseq", FT_UINT8, BASE_HEX,
			NULL, 0x00, NULL, HFILL }},

		{ &hf_tns_data_token, {
			"Token", "tns.data.token", FT_UINT64, BASE_DEC,
			NULL, 0x0, "Call token (23ai); the reply echoes it", HFILL }},
		{ &hf_tns_data_piggyback_id, {
			/* Also Call ID.
			   Piggyback is a message what calls a small subset of functions
			   declared in tns_data_oci_subfuncs. */
			"Call ID", "tns.data_piggyback.id", FT_UINT8, BASE_HEX|BASE_EXT_STRING,
			&tns_data_oci_subfuncs_ext, 0x00, NULL, HFILL }},

		{ &hf_tns_data_unused, {
			"Unused", "tns.data.unused", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_cursor, {
			"Cursor", "tns.data.cursor", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_setp_acc_version, {
			"Accepted Version", "tns.data_setp_req.acc_vers", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_fastauth_version, {
			"Fast Authentication Version", "tns.data_fastauth.version", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_cli_plat, {
			"Client Platform", "tns.data_setp_req.cli_plat", FT_STRINGZ, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_version, {
			"Version", "tns.data_setp_resp.version", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_charset, {
			"Charset", "tns.data_setp_resp.charset", FT_UINT16, BASE_DEC,
			VALS(tns_charsets), 0x0, "The database character set", HFILL }},
		{ &hf_tns_data_setp_flags, {
			"Server Flags", "tns.data_setp_resp.flags", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_ncharset, {
			"National Charset", "tns.data_setp_resp.ncharset", FT_UINT16, BASE_DEC,
			VALS(tns_charsets), 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_compile_caps, {
			"Compile Capabilities", "tns.data_setp_resp.compile_caps", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_runtime_caps, {
			"Runtime Capabilities", "tns.data_setp_resp.runtime_caps", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setp_field_version, {
			"Field Version", "tns.data_setp_resp.field_version", FT_UINT8, BASE_DEC,
			VALS(tns_field_versions), 0x0, "The highest TTC field version the server offers", HFILL }},
		{ &hf_tns_data_setp_banner, {
			"Server Banner", "tns.data_setp_resp.banner", FT_STRINGZ, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_sns_cli_vers, {
			"Client Version", "tns.data_sns.cli_vers", FT_UINT32, BASE_CUSTOM,
			CF_FUNC(vsnum_to_vstext_basecustom), 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_srv_vers, {
			"Server Version", "tns.data_sns.srv_vers", FT_UINT32, BASE_CUSTOM,
			CF_FUNC(vsnum_to_vstext_basecustom), 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_srvcnt, {
			"Services", "tns.data_sns.srvcnt", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_error, {
			"Error", "tns.data_sns.error", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_service, {
			"Service", "tns.data_sns.service", FT_UINT16, BASE_DEC,
			VALS(tns_sns_services), 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_subpackets, {
			"Sub-packets", "tns.data_sns.subpackets", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_svc_error, {
			"Service Error", "tns.data_sns.service_error", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_sub_type, {
			"Sub-packet Type", "tns.data_sns.sub_type", FT_UINT16, BASE_DEC,
			VALS(tns_sns_subpacket_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_version, {
			"Version", "tns.data_sns.version", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_sub_data, {
			"Sub-packet Data", "tns.data_sns.sub_data", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_encryption, {
			"Encryption Algorithm", "tns.data_sns.encryption", FT_UINT8, BASE_DEC,
			VALS(tns_sns_encryption_algs), 0x0, NULL, HFILL }},
		{ &hf_tns_data_sns_integrity, {
			"Integrity Algorithm", "tns.data_sns.integrity", FT_UINT8, BASE_DEC,
			VALS(tns_sns_integrity_algs), 0x0, NULL, HFILL }},

		{ &hf_tns_data_setdt_charset_in, {
			"Charset In", "tns.data_setdt.charset_in", FT_UINT16, BASE_DEC,
			VALS(tns_charsets), 0x0, "NLS_LANGUAGE charset id", HFILL }},
		{ &hf_tns_data_setdt_charset_out, {
			"Charset Out", "tns.data_setdt.charset_out", FT_UINT16, BASE_DEC,
			VALS(tns_charsets), 0x0, "NLS_NCHAR charset id", HFILL }},
		{ &hf_tns_data_setdt_tz, {
			"Time Zone Block", "tns.data_setdt.tz", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_tz_offset, {
			"Time Zone Offset", "tns.data_setdt.tz_offset", FT_STRING, BASE_NONE,
			NULL, 0x0, "The offset from UTC the time zone block carries", HFILL }},
		{ &hf_tns_data_setdt_tzfile, {
			"Timezone File Version", "tns.data_setdt.tzfile_version", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_ncharset, {
			"National Charset", "tns.data_setdt.ncharset", FT_UINT16, BASE_DEC,
			VALS(tns_charsets), 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_flag, {
			"Flag", "tns.data_setdt.flag", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_caphdr, {
			"Compile Capabilities", "tns.data_setdt.caphdr", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_caphdr_version, {
			"Version", "tns.data_setdt.caphdr.version", FT_UINT24, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_caphdr_flags, {
			"Flags", "tns.data_setdt.caphdr.flags", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_field_version, {
			"Field Version", "tns.data.field_version", FT_UINT8, BASE_DEC,
			VALS(tns_field_versions), 0x0, "TTC field version in force on the connection", HFILL }},
		{ &hf_tns_data_setdt_field_version, {
			"Field Version", "tns.data_setdt.field_version", FT_UINT8, BASE_DEC,
			VALS(tns_field_versions), 0x0, "TTC field version the connection uses", HFILL }},
		{ &hf_tns_data_setdt_tblhdr, {
			"Runtime Capabilities", "tns.data_setdt.tblhdr", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_type, {
			"Data Type", "tns.data_setdt.type", FT_UINT16, BASE_DEC,
			VALS(tns_data_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_conv_type, {
			"Conversion Type", "tns.data_setdt.conv_type", FT_UINT16, BASE_DEC,
			VALS(tns_data_types), 0x0, "The type the server sends it as", HFILL }},
		{ &hf_tns_data_setdt_rep, {
			"Representation", "tns.data_setdt.rep", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_conv_source, {
			"Conversion Source", "tns.data_setdt.conv_source", FT_UINT16, BASE_DEC,
			VALS(tns_data_types), 0x0, "A further type the server converts it from", HFILL }},
		{ &hf_tns_data_setdt_idmap, {
			"Identity Map", "tns.data_setdt.idmap", FT_BYTES, BASE_NONE,
			NULL, 0x0, "245 entries: type N -> repr N (default mapping)", HFILL }},
		{ &hf_tns_data_setdt_overrides, {
			"Type Overrides", "tns.data_setdt.overrides", FT_NONE, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_override_client, {
			"Client Type", "tns.data_setdt.override.client", FT_UINT8, BASE_DEC,
			VALS(tns_data_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_override_repr, {
			"Server Repr", "tns.data_setdt.override.repr", FT_UINT8, BASE_DEC,
			VALS(tns_data_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_setdt_override_format, {
			"Format", "tns.data_setdt.override.format", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_rpa_num_al8o4, {
			"Number of al8o4 Words", "tns.data_rpa.num_al8o4", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rpa_al8o4, {
			"al8o4", "tns.data_rpa.al8o4", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rpa_al8txl, {
			"al8txl", "tns.data_rpa.al8txl", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rpa_num_kv, {
			"Number of Key/Value Pairs", "tns.data_rpa.num_kv", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rpa_registration, {
			"Registration", "tns.data_rpa.registration", FT_BYTES, BASE_NONE,
			NULL, 0x0, "Query registration; the last 8 bytes are the query id", HFILL }},
		{ &hf_tns_data_rpa_num_rowcounts, {
			"Number of Row Counts", "tns.data_rpa.num_rowcounts", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rpa_dml_rowcount, {
			"DML Row Count", "tns.data_rpa.dml_rowcount", FT_UINT64, BASE_DEC,
			NULL, 0x0, "Rows one iteration of an array DML affected", HFILL }},
		{ &hf_tns_data_spb_opcode, {
			"Opcode", "tns.data_spb.opcode", FT_UINT8, BASE_DEC,
			VALS(tns_spb_opcodes), 0x0, NULL, HFILL }},
		{ &hf_tns_data_spb_ltxid, {
			"Logical Transaction Id", "tns.data_spb.ltxid", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_spb_os_pid, {
			"OS PID", "tns.data_spb.os_pid", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_spb_num_kv, {
			"Number of Key/Value Pairs", "tns.data_spb.num_kv", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_spb_flags, {
			"Flags", "tns.data_spb.flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_spb_session_id, {
			"Session Id", "tns.data_spb.session_id", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_spb_serial_num, {
			"Serial Number", "tns.data_spb.serial_num", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kv_text, {
			"Text Value", "tns.data_kv.text", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kv_binary, {
			"Binary Value", "tns.data_kv.binary", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kv_keyword, {
			"Keyword", "tns.data_kv.keyword", FT_UINT16, BASE_DEC,
			VALS(tns_kv_keywords), 0x0, NULL, HFILL }},
		{ &hf_tns_data_wrn_code, {
			"Warning Code", "tns.data_wrn.code", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_wrn_length, {
			"Message Length", "tns.data_wrn.length", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_wrn_flags, {
			"Flags", "tns.data_wrn.flags", FT_UINT16, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_wrn_message, {
			"Message", "tns.data_wrn.message", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oci_oer_status, {
			"Status", "tns.data_oer.oci_status", FT_UINT8, BASE_DEC,
			VALS(tns_oci_oer_status_vals), 0x0, NULL, HFILL }},
		{ &hf_tns_data_oci_oer_seq, {
			"End-to-End Sequence", "tns.data_oer.seq", FT_UINT16, BASE_DEC,
			NULL, 0x0, "A per-session counter the server advances with each reply", HFILL }},
		{ &hf_tns_data_oci_oer_error_pos, {
			"Error Position", "tns.data_oer.error_pos", FT_UINT8, BASE_DEC,
			NULL, 0x0, "Offset into the SQL text of the parse error", HFILL }},
		{ &hf_tns_data_oci_oer_command, {
			"Command Type", "tns.data_oer.command_type", FT_UINT8, BASE_DEC,
			VALS(tns_command_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_oci_oer_call_seq, {
			"Call Sequence", "tns.data_oer.call_seq", FT_UINT16, BASE_DEC,
			NULL, 0x0, "Sequence number of the call this status answers", HFILL }},
		{ &hf_tns_data_auth_mode, {
			"Authentication Mode", "tns.data_auth.mode", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_auth_mode_logon, {
			"Logon", "tns.data_auth.mode.logon", FT_BOOLEAN, 32,
			NULL, 0x00000001, NULL, HFILL }},
		{ &hf_tns_data_auth_mode_change_password, {
			"Change Password", "tns.data_auth.mode.change_password", FT_BOOLEAN, 32,
			NULL, 0x00000002, NULL, HFILL }},
		{ &hf_tns_data_auth_mode_sysdba, {
			"SYSDBA", "tns.data_auth.mode.sysdba", FT_BOOLEAN, 32,
			NULL, 0x00000020, NULL, HFILL }},
		{ &hf_tns_data_auth_mode_sysoper, {
			"SYSOPER", "tns.data_auth.mode.sysoper", FT_BOOLEAN, 32,
			NULL, 0x00000040, NULL, HFILL }},
		{ &hf_tns_data_auth_mode_with_password, {
			"With Password", "tns.data_auth.mode.with_password", FT_BOOLEAN, 32,
			NULL, 0x00000100, NULL, HFILL }},
		{ &hf_tns_data_auth_user, {
			"User", "tns.data_auth.user", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sta_call_status, {
			"Call Status", "tns.data_sta.call_status", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_sta_seq, {
			"End-to-End Sequence", "tns.data_sta.seq", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_call_status_txn, {
			"Transaction in progress", "tns.data.call_status.txn_in_progress", FT_BOOLEAN, 32,
			NULL, TNS_CALL_STATUS_TXN_IN_PROGRESS, NULL, HFILL }},
		{ &hf_tns_data_call_status_sess_release, {
			"Session release", "tns.data.call_status.sess_release", FT_BOOLEAN, 32,
			NULL, TNS_CALL_STATUS_SESS_RELEASE, NULL, HFILL }},
		{ &hf_tns_data_oer_call_status, {
			"Call Status", "tns.data_oer.call_status", FT_INT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_rowcount, {
			"Row Count", "tns.data_oer.rowcount", FT_INT32, BASE_DEC,
			NULL, 0x0, "The rows the call applied - on an error, the rows it managed before failing (11g)", HFILL }},
		{ &hf_tns_data_oer_err_code, {
			"Error Code", "tns.data_oer.err_code", FT_INT32, BASE_DEC,
			NULL, 0x0, "ORA-NNNNN (0 = success)", HFILL }},
		{ &hf_tns_data_oer_cursor_id, {
			"Cursor Id", "tns.data_oer.cursor_id", FT_INT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_rowid, {
			"Last Rowid", "tns.data_oer.rowid", FT_STRING, BASE_NONE,
			NULL, 0x0, "The rowid of the last row the statement touched", HFILL }},
		{ &hf_tns_data_oer_n_batch_errcodes, {
			"Batch Error Codes", "tns.data_oer.n_batch_errcodes", FT_INT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_n_batch_offsets, {
			"Batch Error Offsets", "tns.data_oer.n_batch_offsets", FT_INT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_n_batch_messages, {
			"Batch Error Messages", "tns.data_oer.n_batch_messages", FT_INT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_err_num_ext, {
			"Error Number", "tns.data_oer.err_num", FT_UINT32, BASE_DEC,
			NULL, 0x0, "The error code at its full width (12.1 and later)", HFILL }},
		{ &hf_tns_data_oer_rowcount_ext, {
			"Row Count (64 bit)", "tns.data_oer.rowcount64", FT_UINT64, BASE_DEC,
			NULL, 0x0, "The rows the call applied, at full width (12.1 and later)", HFILL }},
		{ &hf_tns_data_oer_sql_type, {
			"SQL Type", "tns.data_oer.sql_type", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_checksum, {
			"Server Checksum", "tns.data_oer.checksum", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_warn_flags, {
			"Warning Flags", "tns.data_oer.warn_flags", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_oer_warn_compile, {
			"Compiled with errors", "tns.data_oer.warn_flags.compilation_error", FT_BOOLEAN, 8,
			NULL, TNS_WARN_COMPILATION_ERROR, "A PL/SQL object was created in an invalid state", HFILL }},
		{ &hf_tns_data_oer_message, {
			"Message", "tns.data_oer.message", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_opi_version2_banner_len, {
			"Banner Length", "tns.data_opi.vers2.banner_len", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_opi_version2_banner, {
			"Banner", "tns.data_opi.vers2.banner", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_opi_version2_vsnum, {
			"Version", "tns.data_opi.vers2.version", FT_UINT32, BASE_CUSTOM,
			CF_FUNC(vsnum_to_vstext_basecustom), 0x0, NULL, HFILL }},

		{ &hf_tns_data_opi_num_of_params, {
			"Number of parameters", "tns.data_opi.num_of_params", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_opi_param_length, {
			"Length", "tns.data_opi.param_length", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_opi_param_name, {
			"Name", "tns.data_opi.param_name", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_opi_param_value, {
			"Value", "tns.data_opi.param_value", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_auth_version_no, {
			"Server Release", "tns.data_opi.server_release", FT_UINT32, BASE_CUSTOM,
			CF_FUNC(vsnum_to_vstext_basecustom), 0x0, NULL, HFILL }},

		{ &hf_tns_data_iov_num_binds, {
			"Number of Binds", "tns.data_iov.num_binds", FT_UINT32, BASE_DEC,
			NULL, 0x0, "num_iters * 256 + num_requests", HFILL }},
		{ &hf_tns_data_iov_bind_dir, {
			"Bind Direction", "tns.data_iov.bind_dir", FT_UINT8, BASE_DEC,
			VALS(tns_iov_bind_dirs), 0x0, NULL, HFILL }},

		{ &hf_tns_data_bind_actual_len, {
			"Actual Length", "tns.data_bind.actual_len", FT_INT32, BASE_DEC,
			NULL, 0x0, "The returned value's length before it was cut to the declared size: 0 when it fitted, -1 when NULL", HFILL }},
		{ &hf_tns_data_dcb_num_columns, {
			"Number of Columns", "tns.data_dcb.num_columns", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_type, {
			"Data Type", "tns.data_col.type", FT_UINT8, BASE_DEC,
			VALS(tns_data_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_precision, {
			"Precision", "tns.data_col.precision", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_scale, {
			"Scale", "tns.data_col.scale", FT_INT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_max_length, {
			"Max Data Length", "tns.data_col.max_length", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_charset, {
			"Charset", "tns.data_col.charset", FT_UINT32, BASE_DEC,
			VALS(tns_charsets), 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_csform, {
			"Charset Form", "tns.data_col.csform", FT_UINT8, BASE_DEC,
			VALS(tns_csform_vals), 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_max_elements, {
			"Max Array Elements", "tns.data_col.max_elements", FT_UINT32, BASE_DEC,
			NULL, 0x0, "Capacity of an array bind", HFILL }},
		{ &hf_tns_data_bind_num_elements, {
			"Array Elements", "tns.data_bind.num_elements", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_bind_cursor_count, {
			"Cursor Count", "tns.data_bind.cursor_count", FT_UINT32, BASE_DEC,
			NULL, 0x0, "The cursor ids a REF CURSOR bind passes; none asks for a new cursor", HFILL }},
		{ &hf_tns_data_bind_oci_flags, {
			"Flags", "tns.data_bind.oci_flags", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_bind_oci_repeat, {
			"Repeated name", "tns.data_bind.oci_flags.repeat", FT_BOOLEAN, 8,
			NULL, TNS_OCI_BIND_REPEAT, "The name occurs earlier in the statement; the row carries no value for it", HFILL }},
		{ &hf_tns_data_bind_oci_return_code, {
			"Return Code", "tns.data_bind.oci_return_code", FT_INT16, BASE_DEC,
			NULL, 0x0, "The code behind an OUT value an OCI client gets: 0, or -1 for a NULL", HFILL }},
		{ &hf_tns_data_col_max_size, {
			"Max Size", "tns.data_col.max_size", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_nulls_ok, {
			"Nulls Allowed", "tns.data_col.nulls_ok", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_name, {
			"Column Name", "tns.data_col.name", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_col_uds_flags, {
			"UDS Flags", "tns.data_col.uds_flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, "Marks a JSON column", HFILL }},
		{ &hf_tns_data_col_domain_schema, {
			"Domain Schema", "tns.data_col.domain_schema", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_domain_name, {
			"Domain Name", "tns.data_col.domain_name", FT_STRING, BASE_NONE,
			NULL, 0x0, "The column's SQL domain", HFILL }},
		{ &hf_tns_data_col_annotation, {
			"Annotation", "tns.data_col.annotation", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_vector_dims, {
			"Vector Dimensions", "tns.data_col.vector_dims", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_col_vector_format, {
			"Vector Format", "tns.data_col.vector_format", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rxh_num_requests, {
			"Number of Requests", "tns.data_rxh.num_requests", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rxh_iter_num, {
			"Iteration Number", "tns.data_rxh.iter_num", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_bit_vector, {
			"Bit Vector", "tns.data.bit_vector", FT_BYTES, BASE_NONE,
			NULL, 0x0, "Columns the next row sends; a clear bit repeats the previous row's value", HFILL }},
		{ &hf_tns_data_bvc_num_cols_sent, {
			"Columns Sent", "tns.data_bvc.num_cols_sent", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_irs_num_results, {
			"Number of Result Sets", "tns.data_irs.num_results", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_rxh_num_iters, {
			"Number of Iterations", "tns.data_rxh.num_iters", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_data_all8_options, {
			"Options", "tns.data_all8.options", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_parse, {
			"Parse", "tns.data_all8.options.parse", FT_BOOLEAN, 32,
			NULL, 0x00000001, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_bind, {
			"Bind Values Present", "tns.data_all8.options.bind", FT_BOOLEAN, 32,
			NULL, 0x00000008, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_define, {
			"Define Columns Present", "tns.data_all8.options.define", FT_BOOLEAN, 32,
			NULL, 0x00000010, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_execute, {
			"Execute", "tns.data_all8.options.execute", FT_BOOLEAN, 32,
			NULL, 0x00000020, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_commit, {
			"Autocommit", "tns.data_all8.options.commit", FT_BOOLEAN, 32,
			NULL, 0x00000100, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_plsql, {
			"PL/SQL Binds", "tns.data_all8.options.plsql", FT_BOOLEAN, 32,
			NULL, 0x00000400, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_fetch, {
			"Fetch", "tns.data_all8.options.fetch", FT_BOOLEAN, 32,
			NULL, 0x00000040, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_not_plsql, {
			"Not PL/SQL", "tns.data_all8.options.not_plsql", FT_BOOLEAN, 32,
			NULL, 0x00008000, NULL, HFILL }},
		{ &hf_tns_data_all8_parse_only, {
			"Parse Only", "tns.data_all8.parse_only", FT_BOOLEAN, BASE_NONE,
			NULL, 0x0, "The execute asks for no work: nothing to run, nothing to fetch", HFILL }},
		{ &hf_tns_data_all8_opt_describe, {
			"Describe", "tns.data_all8.options.describe", FT_BOOLEAN, 32,
			NULL, 0x00020000, NULL, HFILL }},
		{ &hf_tns_data_all8_opt_batch_errors, {
			"Batch Errors", "tns.data_all8.options.batch_errors", FT_BOOLEAN, 32,
			NULL, 0x00080000, NULL, HFILL }},
		{ &hf_tns_data_all8_fetch_rows, {
			"Fetch Rows", "tns.data_all8.fetch_rows", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_iterations, {
			"Execution Count", "tns.data_all8.iterations", FT_UINT32, BASE_DEC,
			NULL, 0x0, "Number of times a DML statement runs (array DML)", HFILL }},
		{ &hf_tns_data_all8_prefetch, {
			"Prefetch Rows", "tns.data_all8.prefetch", FT_UINT32, BASE_DEC,
			NULL, 0x0, "Rows a query returns with the execute, before any fetch", HFILL }},
		{ &hf_tns_data_all8_is_query, {
			"Query", "tns.data_all8.is_query", FT_BOOLEAN, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_oci_stmt_type, {
			"Statement Type", "tns.data_all8.oci_stmt_type", FT_UINT32, BASE_DEC,
			VALS(tns_oci_stmt_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_exec_flags, {
			"Execute Flags", "tns.data_all8.exec_flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_xflag_scrollable, {
			"Scrollable", "tns.data_all8.exec_flags.scrollable", FT_BOOLEAN, 32,
			NULL, 0x00000002, NULL, HFILL }},
		{ &hf_tns_data_all8_xflag_no_cancel_on_eof, {
			"No Cancel on EOF", "tns.data_all8.exec_flags.no_cancel_on_eof", FT_BOOLEAN, 32,
			NULL, 0x00000080, NULL, HFILL }},
		{ &hf_tns_data_all8_xflag_dml_rowcounts, {
			"DML Row Counts", "tns.data_all8.exec_flags.dml_rowcounts", FT_BOOLEAN, 32,
			NULL, 0x00004000, "Return the rows each iteration of an array DML affected", HFILL }},
		{ &hf_tns_data_all8_xflag_implicit_rs, {
			"Implicit Result Sets", "tns.data_all8.exec_flags.implicit_resultset", FT_BOOLEAN, 32,
			NULL, 0x00008000, NULL, HFILL }},
		{ &hf_tns_data_all8_fetch_orientation, {
			"Fetch Orientation", "tns.data_all8.fetch_orientation", FT_UINT32, BASE_HEX,
			VALS(tns_fetch_orientations), 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_fetch_pos, {
			"Fetch Position", "tns.data_all8.fetch_pos", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_reexec_iterations, {
			"Execution Count", "tns.data_reexec.iterations", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_reexec_options2, {
			"Options 2", "tns.data_reexec.options2", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_reexec_opt2_commit, {
			"Autocommit", "tns.data_reexec.options2.commit", FT_BOOLEAN, 32,
			NULL, 0x00000001, NULL, HFILL }},
		{ &hf_tns_data_all8_oci_preamble, {
			"Preamble", "tns.data_all8.oci_preamble", FT_STRING, BASE_NONE,
			NULL, 0x0, "The fixed execute preamble of an OCI client", HFILL }},
		{ &hf_tns_data_all8_define_count, {
			"Define Count", "tns.data_all8.define_count", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_bind_count, {
			"Bind Count", "tns.data_all8.bind_count", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_all8_sql, {
			"SQL Text", "tns.data_all8.sql", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_bind_value, {
			"Bind Value", "tns.data_bind.value", FT_BYTES, BASE_NONE,
			NULL, 0x0, "Raw type-encoded bind value", HFILL }},
		{ &hf_tns_data_fetch_rows, {
			"Rows to Fetch", "tns.data_fetch.rows", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_opcode, {
			"Describe Opcode", "tns.data_kod.opcode", FT_UINT32, BASE_DEC,
			VALS(tns_kod_opcodes), 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_kind, {
			"Message Kind", "tns.data_kod.kind", FT_UINT8, BASE_DEC,
			VALS(tns_kod_kinds), 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_schema, {
			"Schema", "tns.data_kod.schema", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_name, {
			"Type Name", "tns.data_kod.name", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_oid, {
			"Object Id", "tns.data_kod.oid", FT_BYTES, BASE_NONE,
			NULL, 0x0, "The id of the type described", HFILL }},
		{ &hf_tns_data_kod_type_oid, {
			"Type Id", "tns.data_kod.type_oid", FT_BYTES, BASE_NONE,
			NULL, 0x0, "The id of the system type the descriptor is an instance of", HFILL }},
		{ &hf_tns_data_kod_system_type, {
			"System Type", "tns.data_kod.system_type", FT_UINT8, BASE_HEX,
			VALS(tns_kod_system_types), 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_image, {
			"Descriptor Image", "tns.data_kod.image", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_version, {
			"Type Version", "tns.data_kod.version", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_kod_typecode, {
			"Typecode", "tns.data_kod.typecode", FT_UINT16, BASE_DEC,
			VALS(tns_kod_typecodes), 0x0, NULL, HFILL }},
		{ &hf_tns_data_lob_op, {
			"LOB Operation", "tns.data_lob.op", FT_UINT32, BASE_HEX,
			VALS(tns_lob_ops), 0x0, NULL, HFILL }},
		{ &hf_tns_data_lob_offset, {
			"Source Offset", "tns.data_lob.offset", FT_UINT64, BASE_DEC,
			NULL, 0x0, "1-based offset into the LOB", HFILL }},
		{ &hf_tns_data_lob_locator, {
			"Locator", "tns.data_lob.locator", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_lob_directory, {
			"Directory", "tns.data_lob.directory", FT_STRING, BASE_NONE,
			NULL, 0x0, "The directory object a BFILE's locator names", HFILL }},
		{ &hf_tns_data_lob_file_name, {
			"File Name", "tns.data_lob.file_name", FT_STRING, BASE_NONE,
			NULL, 0x0, "The file a BFILE's locator names", HFILL }},
		{ &hf_tns_data_lob_charset, {
			"Charset", "tns.data_lob.charset", FT_UINT32, BASE_DEC,
			VALS(tns_charsets), 0x0, NULL, HFILL }},
		{ &hf_tns_data_lob_csform, {
			"Charset Form", "tns.data_lob.csform", FT_UINT64, BASE_DEC|BASE_VAL64_STRING,
			VALS64(tns_csform_vals64), 0x0, "The charset form of a temporary LOB to create: 0 for a BLOB", HFILL }},
		{ &hf_tns_data_lob_type, {
			"LOB Type", "tns.data_lob.type", FT_UINT64, BASE_DEC|BASE_VAL64_STRING,
			VALS64(tns_lob_types64), 0x0, "The type of a temporary LOB to create", HFILL }},
		{ &hf_tns_data_lob_data, {
			"Data", "tns.data_lob.data", FT_BYTES, BASE_NONE,
			NULL, 0x0, "LOB content; UTF-16BE for a CLOB", HFILL }},
		{ &hf_tns_data_lob_total_size, {
			"Total Locator Size", "tns.data_lob.total_size", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_schema, {
			"Current Schema", "tns.data_piggyback.schema", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_app_ctx_op, {
			"Application Context Operation", "tns.data_piggyback.app_context_op", FT_UINT16, BASE_DEC,
			VALS(tns_app_ctx_ops), 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_app_ctx_namespace, {
			"Application Context Namespace", "tns.data_piggyback.app_context_namespace", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_app_ctx_attr, {
			"Attribute", "tns.data_piggyback.app_context_attr", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_app_ctx_value, {
			"Value", "tns.data_piggyback.app_context_value", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_alter_param, {
			"Session Parameter", "tns.data_piggyback.alter_session_param", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_alter_value, {
			"Value", "tns.data_piggyback.alter_session_value", FT_STRING, BASE_NONE,
			NULL, 0x0, "Empty to restore the database default", HFILL }},
		{ &hf_tns_data_pgy_session_state, {
			"Session State", "tns.data_piggyback.session_state", FT_UINT64, BASE_HEX,
			NULL, 0x0, "Request boundary: the client begins or ends a request", HFILL }},
		{ &hf_tns_data_pgy_e2e_flags, {
			"Changed Attributes", "tns.data_piggyback.e2e_flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_client_id, {
			"Client Identifier", "tns.data_piggyback.client_id", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_module, {
			"Module", "tns.data_piggyback.module", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_action, {
			"Action", "tns.data_piggyback.action", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_client_info, {
			"Client Info", "tns.data_piggyback.client_info", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_dbop, {
			"Database Operation", "tns.data_piggyback.dbop", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_error_set_id, {
			"Error Set Id", "tns.data_piggyback.error_set_id", FT_UINT16, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_error_set_mode, {
			"Error Set Mode", "tns.data_piggyback.error_set_mode", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_pipeline_mode, {
			"Pipeline Mode", "tns.data_piggyback.pipeline_mode", FT_UINT8, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_sec_flags, {
			"Security Context Flags", "tns.data_piggyback.sec_flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_sec_key, {
			"Security Context Key", "tns.data_piggyback.sec_key", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_pgy_sec_value, {
			"Security Context Value", "tns.data_piggyback.sec_value", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_lob_text, {
			"Text", "tns.data_lob.text", FT_STRING, BASE_NONE,
			NULL, 0x0, "A CLOB's content, decoded as its locator says", HFILL }},
		{ &hf_tns_data_release_tag, {
			"Tag", "tns.data_release.tag", FT_STRING, BASE_NONE,
			NULL, 0x0, "Session tag for the pool", HFILL }},
		{ &hf_tns_data_release_mode, {
			"Release Mode", "tns.data_release.mode", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_release_mode_deauth, {
			"Deauthenticate", "tns.data_release.mode.deauthenticate", FT_BOOLEAN, 32,
			NULL, 0x00000002, "The session is being closed, not just returned", HFILL }},
		{ &hf_tns_data_aq_queue, {
			"Queue", "tns.data_aq.queue", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_consumer, {
			"Consumer", "tns.data_aq.consumer", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_correlation, {
			"Correlation", "tns.data_aq.correlation", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_exception_queue, {
			"Exception Queue", "tns.data_aq.exception_queue", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_condition, {
			"Condition", "tns.data_aq.condition", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_msgid, {
			"Message Id", "tns.data_aq.msgid", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_toid, {
			"Payload Type OID", "tns.data_aq.toid", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_payload, {
			"Payload", "tns.data_aq.payload", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_priority, {
			"Priority", "tns.data_aq.priority", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_delay, {
			"Delay", "tns.data_aq.delay", FT_UINT32, BASE_DEC,
			NULL, 0x0, "Seconds before the message becomes available", HFILL }},
		{ &hf_tns_data_aq_expiration, {
			"Expiration", "tns.data_aq.expiration", FT_INT32, BASE_DEC,
			NULL, 0x0, "Seconds the message stays available, -1 for ever", HFILL }},
		{ &hf_tns_data_aq_attempts, {
			"Attempts", "tns.data_aq.attempts", FT_UINT32, BASE_DEC,
			NULL, 0x0, "Delivery attempts so far", HFILL }},
		{ &hf_tns_data_aq_state, {
			"State", "tns.data_aq.state", FT_UINT32, BASE_DEC,
			VALS(tns_aq_states), 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_enq_time, {
			"Enqueue Time", "tns.data_aq.enq_time", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_visibility, {
			"Visibility", "tns.data_aq.visibility", FT_UINT32, BASE_DEC,
			VALS(tns_aq_visibility), 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_deq_mode, {
			"Dequeue Mode", "tns.data_aq.deq_mode", FT_UINT32, BASE_DEC,
			VALS(tns_aq_deq_modes), 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_navigation, {
			"Navigation", "tns.data_aq.navigation", FT_UINT32, BASE_DEC,
			VALS(tns_aq_navigation), 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_wait, {
			"Wait", "tns.data_aq.wait", FT_INT32, BASE_DEC,
			NULL, 0x0, "Seconds to wait for a message; -1 waits for ever", HFILL }},
		{ &hf_tns_data_aq_flags, {
			"Flags", "tns.data_aq.flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_delivery_flags, {
			"Delivery Flags", "tns.data_aq.delivery_flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, "0x02 marks a buffered message", HFILL }},
		{ &hf_tns_data_aq_array_op, {
			"Array Operation", "tns.data_aq.array_op", FT_UINT32, BASE_DEC,
			VALS(tns_aq_array_ops), 0x0, NULL, HFILL }},
		{ &hf_tns_data_aq_num_messages, {
			"Messages", "tns.data_aq.num_messages", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_switch_op, {
			"Operation", "tns.data_tpc.switch_op", FT_UINT32, BASE_HEX,
			VALS(tns_tpc_switch_ops), 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_change_op, {
			"Operation", "tns.data_tpc.change_op", FT_UINT32, BASE_HEX,
			VALS(tns_tpc_change_ops), 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_format_id, {
			"XID Format Id", "tns.data_tpc.format_id", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_gtrid, {
			"Global Transaction Id", "tns.data_tpc.gtrid", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_bqual, {
			"Branch Qualifier", "tns.data_tpc.bqual", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_flags, {
			"Flags", "tns.data_tpc.flags", FT_UINT32, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_timeout, {
			"Timeout", "tns.data_tpc.timeout", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_state, {
			"State", "tns.data_tpc.state", FT_UINT32, BASE_DEC,
			VALS(tns_tpc_states), 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_context, {
			"Transaction Context", "tns.data_tpc.context", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_app_value, {
			"Application Value", "tns.data_tpc.app_value", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_internal_name, {
			"Internal Name", "tns.data_tpc.internal_name", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_tpc_external_name, {
			"External Name", "tns.data_tpc.external_name", FT_STRING, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_lob_flag, {
			"Result", "tns.data_lob.flag", FT_BOOLEAN, BASE_NONE,
			NULL, 0x0, "Whether the LOB is open, or the file exists", HFILL }},
		{ &hf_tns_data_lob_amount, {
			"Amount", "tns.data_lob.amount", FT_UINT64, BASE_DEC,
			NULL, 0x0, "Characters for a CLOB, bytes for a BLOB; the mode for OPEN", HFILL }},
		{ &hf_tns_data_col_value, {
			"Column Value", "tns.data_col.value", FT_BYTES, BASE_NONE,
			NULL, 0x0, "Raw type-encoded row column value", HFILL }},

		{ &hf_tns_data_lob_size, {
			"LOB Size", "tns.data_lob.size", FT_UINT64, BASE_DEC,
			NULL, 0x0, "Characters for a CLOB, bytes for a BLOB", HFILL }},
		{ &hf_tns_data_lob_chunk_size, {
			"LOB Chunk Size", "tns.data_lob.chunk_size", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_json_image, {
			"OSON Image", "tns.data_json.image", FT_BYTES, BASE_NONE,
			NULL, 0x0, "Binary JSON (OSON) value", HFILL }},
		{ &hf_tns_data_vector_image, {
			"Vector Image", "tns.data_vector.image", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_obj_toid, {
			"Type OID", "tns.data_obj.toid", FT_BYTES, BASE_NONE,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_obj_image, {
			"Object Image", "tns.data_obj.image", FT_BYTES, BASE_NONE,
			NULL, 0x0, "Packed object attributes, or an XMLType document", HFILL }},
		{ &hf_tns_data_descriptor_row_count, {
			"Row Count", "tns.data_descriptor.row_count", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_data_descriptor_row_size, {
			"Row Size", "tns.data_descriptor.row_size", FT_UINT32, BASE_DEC,
			NULL, 0x0, NULL, HFILL }},

		{ &hf_tns_packet_flags, {
			"Packet Flags", "tns.packet_flags", FT_UINT8, BASE_HEX,
			NULL, 0x0, NULL, HFILL }},
		{ &hf_tns_packet_flags_tls_reneg, {
			"TLS Renegotiation", "tns.packet_flags.tls_renegotiation", FT_BOOLEAN, 8,
			NULL, TNS_PACKET_FLAG_TLS_RENEG, "The server runs a TLS handshake of its own before the client sends the CONNECT again", HFILL }},
		{ &hf_tns_packet_type, {
			"Packet Type", "tns.type", FT_UINT8, BASE_DEC,
			VALS(tns_type_vals), 0x0, "Type of TNS packet", HFILL }}

	};

	static int *ett[] = {
		&ett_tns,
		&ett_tns_packet_flags,
		&ett_tns_connect,
		&ett_tns_accept,
		&ett_tns_refuse,
		&ett_tns_abort,
		&ett_tns_redirect,
		&ett_tns_marker,
		&ett_tns_attention,
		&ett_tns_control,
		&ett_tns_data,
		&ett_tns_data_flag,
		&ett_tns_acc_versions,
		&ett_tns_opi_params,
		&ett_tns_opi_par,
		&ett_tns_sopt_flag,
		&ett_tns_ntp_flag,
		&ett_tns_conn_flag,
		&ett_tns_accept_flags2,
		&ett_tns_rows,
		&ett_tns_setdt_caphdr,
		&ett_tns_setdt_overrides,
		&ett_tns_setdt_override,
		&ett_tns_oer,
		&ett_tns_kod,
		&ett_tns_app_ctx,
		&ett_tns_alter_session,
		&ett_tns_call_status,
		&ett_tns_warn_flags,
		&ett_tns_auth_mode,
		&ett_tns_sns_service,
		&ett_tns_sns_subpacket,
		&ett_tns_release_mode,
		&ett_tns_aq_props,
		&ett_tns_rpa,
		&ett_tns_kv,
		&ett_tns_iov,
		&ett_tns_dcb_col,
		&ett_tns_all8_options,
		&ett_tns_all8_i4,
		&ett_tns_all8_exec_flags,
		&ett_tns_binds,
		&ett_tns_bind,
		&ett_tns_defines,
		&ett_tns_reexec_options2,
		&ett_tns_bind_row,
		&ett_tns_bind_oci_flags,
		&ett_tns_rxd_row,
		&ett_tns_value,
		&ett_tns_irs,
		&ett_tns_out_binds,
		&ett_sql
	};

	static ei_register_info ei[] = {
		{ &ei_tns_connect_data_next_packet, { "tns.connect_data.next_packet", PI_REQUEST_CODE, PI_CHAT, "Long Connect Data (over 230 bytes) carried in subsequent Data packet", EXPFILL }},
		{ &ei_tns_data_descriptor_size_mismatch, { "tns.data_descriptor.size_mismatch", PI_PROTOCOL, PI_WARN, "Data size from summing row sizes differs from size in descriptor", EXPFILL }},
		{ &ei_tns_data_piggyback_cursors, { "tns.data.piggyback.cursors.invalid", PI_MALFORMED, PI_ERROR, "Cursor count is larger than the data left in the packet", EXPFILL }},
		{ &ei_tns_data_count_too_large, { "tns.data.count.invalid", PI_MALFORMED, PI_ERROR, "Count is larger than the data left in the packet", EXPFILL }},
		{ &ei_tns_data_value_truncated, { "tns.data_bind.truncated", PI_RESPONSE_CODE, PI_WARN, "The value was cut to the size the client declared", EXPFILL }},
		{ &ei_tns_data_compilation_error, { "tns.data_oer.compilation_error", PI_RESPONSE_CODE, PI_NOTE, "The statement created a PL/SQL object that compiled with errors", EXPFILL }},
		{ &ei_tns_data_encrypted, { "tns.data.encrypted", PI_DECRYPTION, PI_NOTE, "Encrypted by native network encryption", EXPFILL }},
	};

	module_t *tns_module;
	expert_module_t* expert_tns;

	proto_tns = proto_register_protocol("Transparent Network Substrate Protocol", "TNS", "tns");
	proto_register_field_array(proto_tns, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));
	expert_tns = expert_register_protocol(proto_tns);
	expert_register_field_array(expert_tns, ei, array_length(ei));
	tns_handle = register_dissector("tns", dissect_tns, proto_tns);

	tns_module = prefs_register_protocol(proto_tns, NULL);
	prefs_register_bool_preference(tns_module, "desegment_tns_messages",
	  "Reassemble TNS messages spanning multiple TCP segments",
	  "Whether the TNS dissector should reassemble messages spanning multiple TCP segments. "
	  "To use this option, you must also enable \"Allow subdissectors to reassemble TCP streams\" in the TCP protocol settings.",
	  &tns_desegment);
}

void
proto_reg_handoff_tns(void)
{
	dissector_add_uint_with_preference("tcp.port", TCP_PORT_TNS, tns_handle);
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
