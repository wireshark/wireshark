/* packet-saphdb.c
 * Routines for SAP HDB (HANA SQL Command Network Protocol) dissection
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
 * This is a dissector that partially implements the HDB protocol. Reference of the protocol can be found in SAP's official documentation:
 *    https://help.sap.com/viewer/7e4aba181371442d9e4395e7ff71b777/2.0.03/en-US/d5b80175490741adbf1a1ba5ec8f2695.html
 *
 * and the blog series SecureAuth published around the topic "Exploring the SAP HANA SQL Command Network Protocol":
 *    - Protocol Basics and Authentication: https://www.secureauth.com/blog/exploring-sap-hana-sql-command-network-protocol-protocol-basics-and-authentication/
 *    - Password-based Authentication and TLS: https://www.secureauth.com/blog/exploring-sap-hana-sql-command-network-protocol-password-based-authentication-and-tls/
 *    - Federated Authentication: https://www.secureauth.com/blog/exploring-the-sap-hana-sql-command-network-protocol-federated-authentication/
 */

#include <config.h>

#ifdef HAVE_LZ4
#include <lz4.h>
#endif

#include <epan/packet.h>
#include <epan/credentials.h>
#include <epan/conversation.h>
#include <epan/proto_data.h>
#include <epan/prefs.h>
#include <epan/expert.h>
#include <epan/tap.h>
#include <wsutil/wmem/wmem.h>
#include <epan/wmem_scopes.h>

#include <wsutil/ws_roundup.h>
#include <wsutil/ws_padding_to.h>

#include "packet-tcp.h"
#include "packet-tls.h"


/*
 * Define default ports. The right range should be 3NN13 and 3NN15, but as port numbers are proprietary and not
 * IANA assigned, we leave only the ones corresponding to the instance 00.
 */
#define SAPHDB_PORT_RANGE "30013,30015"

/* Header Length */
#define SAPHDB_HEADER_LEN 32
#define SAPHDB_SEGMENT_HEADER_LEN 24
#define SAPHDB_MAX_DECOMPRESSED_VARPART (64 * 1024 * 1024)

/* SAP HDB Packet Options values */
static const value_string saphdb_message_header_packetoptions_vals[] = {
	{ 0, "Uncompressed" },
	{ 2, "Compressed" },
	/* NULL */
	{ 0x00, NULL }
};

/* SAP HDB Segment Kind values */
static const value_string saphdb_segment_segmentkind_vals[] = {
	{ 0, "Invalid" },
	{ 1, "Request" },
	{ 2, "Reply" },
	{ 5, "Error" },
	/* NULL */
	{ 0x00, NULL }
};

/* SAP HDB Segment Message Type values */
static const value_string saphdb_segment_messagetype_vals[] = {
	{ 0, "NIL" },
	{ 2, "EXECUTEDIRECT" },
	{ 3, "PREPARE" },
	{ 4, "ABAPSTREAM" },
	{ 5, "XA_START" },
	{ 6, "XA_JOIN" },
	{ 7, "XA_COMMIT" },
	{ 8, "XA_ROLLBACK" },
	{ 9, "EXECUTENEXTITAB" },
	{ 13, "EXECUTE" },
	{ 16, "READLOB" },
	{ 17, "WRITELOB" },
	{ 18, "FINDLOB" },
	{ 25, "PING" },
	{ 65, "AUTHENTICATE" },
	{ 66, "CONNECT" },
	{ 67, "COMMIT" },
	{ 68, "ROLLBACK" },
	{ 69, "CLOSERESULTSET" },
	{ 70, "DROPSTATEMENTID" },
	{ 71, "FETCHNEXT" },
	{ 72, "FETCHABSOLUTE" },
	{ 73, "FETCHRELATIVE" },
	{ 74, "FETCHFIRST" },
	{ 75, "FETCHLAST" },
	{ 76, "FETCHLASTWITHROWNO" },
	{ 77, "DISCONNECT" },
	{ 78, "EXECUTEITAB" },
	{ 79, "FETCHNEXTITAB" },
	{ 80, "INSERTNEXTITAB" },
	{ 81, "BATCHPREPARE" },
	{ 82, "DBCONNECTINFO" },
	{ 83, "XOPEN_XASTART" },
	{ 84, "XOPEN_XAEND" },
	{ 85, "XOPEN_XAPREPARE" },
	{ 86, "XOPEN_XACOMMIT" },
	{ 87, "XOPEN_XAROLLBACK" },
	{ 88, "XOPEN_XARECOVER" },
	{ 89, "XOPEN_XAFORGET" },
	{ 90, "PREPAREANDEXECUTE" },
	{ 91, "INSERTNEXTPARAMETER" },
	{ 92, "CLEANPOOLEDCONNECTION" },
	{ 93, "CLIENTREATTACH" },
	{ 94, "CLIENTPING" },
	/* NULL */
	{ 0x00, NULL }
};

/* SAP HDB Segment Function Code values */
static const value_string saphdb_segment_functioncode_vals[] = {
	{ 0, "NIL" },
	{ 1, "DDL" },
	{ 2, "INSERT" },
	{ 3, "UPDATE" },
	{ 4, "DELETE" },
	{ 5, "SELECT" },
	{ 6, "SELECTFORUPDATE" },
	{ 7, "EXPLAIN" },
	{ 8, "DBPROCEDURECALL" },
	{ 9, "DBPROCEDURECALLWITHRESULT" },
	{ 10, "FETCH" },
	{ 11, "COMMIT" },
	{ 12, "ROLLBACK" },
	{ 13, "SAVEPOINT" },
	{ 14, "CONNECT" },
	{ 15, "WRITELOB" },
	{ 16, "READLOB" },
	{ 17, "PING" },
	{ 18, "DISCONNECT" },
	{ 19, "CLOSECURSOR" },
	{ 20, "FINDLOB" },
	{ 21, "ABAPSTREAM" },
	{ 22, "XASTART" },
	{ 23, "XAJOIN" },
	{ 24, "ITABWRITE" },
	{ 25, "XOPEN_XACONTROL" },
	{ 26, "XOPEN_XAPREPARE" },
	{ 27, "XOPEN_XARECOVER" },
	{ 28, "PARAMETERSTREAMING" },
	{ 29, "REQUESTINGREATTACH" },
	{ 30, "CLIENTPINGREQUESTED" },
	/* NULL */
	{ 0x00, NULL }
};


/* SAP HDB Part Kind values */
static const value_string saphdb_part_partkind_vals[] = {
	{ 0, "NIL" },
	{ 3, "COMMAND" },
	{ 5, "RESULTSET" },
	{ 6, "ERROR" },
	{ 9, "COLUMNRESULT" },
	{ 10, "STATEMENTID" },
	{ 11, "TRANSACTIONID" },
	{ 12, "ROWSAFFECTED" },
	{ 13, "RESULTSETID" },
	{ 15, "TOPOLOGYINFORMATION" },
	{ 16, "TABLELOCATION" },
	{ 17, "READLOBREQUEST" },
	{ 18, "READLOBREPLY" },
	{ 24, "ITABPARAMETER" },
	{ 25, "ABAPISTREAM" },
	{ 26, "ABAPOSTREAM" },
	{ 27, "COMMANDINFO" },
	{ 28, "WRITELOBREQUEST" },
	{ 29, "CLIENTCONTEXT" },
	{ 30, "WRITELOBREPLY" },
	{ 32, "PARAMETERS" },
	{ 33, "AUTHENTICATION" },
	{ 34, "SESSIONCONTEXT" },
	{ 35, "CLIENTID" },
	{ 38, "PROFILE" },
	{ 39, "STATEMENTCONTEXT" },
	{ 40, "PARTITIONINFORMATION" },
	{ 41, "OUTPUTPARAMETERS" },
	{ 42, "CONNECTOPTIONS" },
	{ 43, "COMMITOPTIONS" },
	{ 44, "FETCHOPTIONS" },
	{ 45, "FETCHSIZE" },
	{ 47, "PARAMETERMETADATA" },
	{ 48, "RESULTSETMETADATA" },
	{ 49, "FINDLOBREQUEST" },
	{ 50, "FINDLOBREPLY" },
	{ 51, "ITABSHM" },
	{ 53, "ITABCHUNKMETADATA" },
	{ 55, "ITABMETADATA" },
	{ 56, "ITABRESULTCHUNK" },
	{ 57, "CLIENTINFO" },
	{ 58, "STREAMDATA" },
	{ 59, "OSTREAMRESULT" },
	{ 60, "FDAREQUESTMETADATA" },
	{ 61, "FDAREPLYMETADATA" },
	{ 62, "BATCHPREPARE" },
	{ 63, "BATCHEXECUTE" },
	{ 64, "TRANSACTIONFLAGS" },
	{ 65, "ROWSLOTIMAGEPARAMMETADATA" },
	{ 66, "ROWSLOTIMAGERESULTSET" },
	{ 67, "DBCONNECTINFO" },
	{ 68, "LOBFLAGS" },
	{ 69, "RESULTSETOPTIONS" },
	{ 70, "XATRANSACTIONINFO" },
	{ 71, "SESSIONVARIABLE" },
	{ 72, "WORKLOADREPLAYCONTEXT" },
	{ 73, "SQLREPLYOPTIONS" },
	{ 74, "SQLPRINTOPTIONS" },
	{ 75, "DROPSTATEMENTID" },
	{ 76, "TABLEPARAMETER" },
	{ 77, "INCOMPLETEPARAMETER" },
	{ 78, "CLIENTROUTINGINFO" },
	{ 79, "TABLEPARAMETERLOBREPLY / CLEANPOOLEDCONNOPTIONS" },
	{ 80, "SESSIONCOOKIE" },
	{ 81, "SESSIONREATTACH" },
	{ 82, "CLIENTPING" },
	/* NULL */
	{ 0x00, NULL }
};


/* SAP HDB Type values */
static const value_string saphdb_part_type_vals[] = {
	{ 0, "NULL" },
	{ 1, "TINYINT" },
	{ 2, "SMALLINT" },
	{ 3, "INT" },
	{ 4, "BIGINT" },
	{ 5, "DECIMAL" },
	{ 6, "REAL" },
	{ 7, "DOUBLE" },
	{ 8, "CHAR" },
	{ 9, "VARCHAR1" },
	{ 10, "NCHAR" },
	{ 11, "NVARCHAR" },
	{ 12, "BINARY" },
	{ 13, "VARBINARY" },
	{ 14, "DATE" },
	{ 15, "TIME" },
	{ 16, "TIMESTAMP" },
	{ 17, "TIME_TZ" },
	{ 18, "TIME_LTZ" },
	{ 19, "TIMESTAMP_TZ" },
	{ 20, "TIMESTAMP_LTZ" },
	{ 21, "INTERVAL_YM" },
	{ 22, "INTERVAL_DS" },
	{ 23, "ROWID" },
	{ 24, "UROWID" },
	{ 25, "CLOB" },
	{ 26, "NCLOB" },
	{ 27, "BLOB" },
	{ 28, "BOOLEAN" },
	{ 29, "STRING" },
	{ 30, "NSTRING" },
	{ 31, "LOCATOR" },
	{ 32, "NLOCATOR" },
	{ 33, "BSTRING" },
	{ 34, "DECIMAL_DIGIT_ARRAY" },
	{ 35, "VARCHAR2" },
	{ 36, "VARCHAR3" },
	{ 37, "NVARCHAR3" },
	{ 38, "VARBINARY3" },
	{ 39, "VARGROUP" },
	{ 40, "TINYINT_NOTNULL" },
	{ 41, "SMALLINT_NOTNULL" },
	{ 42, "INT_NOTNULL" },
	{ 43, "BIGINT_NOTNULL" },
	{ 44, "ARGUMENT" },
	{ 45, "TABLE" },
	{ 46, "CURSOR" },
	{ 47, "SMALLDECIMAL" },
	{ 48, "ABAPSTREAM" },
	{ 49, "ABAPSTRUCT" },
	{ 50, "ARRAY" },
	{ 51, "TEXT" },
	{ 52, "SHORTTEXT" },
	{ 53, "FIXEDSTRING" },
	{ 54, "FIXEDPOINTDECIMAL" },
	{ 55, "ALPHANUM" },
	{ 56, "TLOCATOR" },
	{ 61, "LONGDATE" },
	{ 62, "SECONDDATE" },
	{ 63, "DAYDATE" },
	{ 64, "SECONDTIME" },
	{ 65, "CSDATE" },
	{ 66, "CSTIME" },
	{ 71, "BLOB_DISK" },
	{ 72, "CLOB_DISK" },
	{ 73, "NCLOB_DISK" },
	{ 74, "GEOMETRY" },
	{ 75, "POINT" },
	{ 76, "FIXED16" },
	{ 77, "ABAP_ITAB" },
	{ 78, "RECORD_ROW_STORE" },
	{ 79, "RECORD_COLUMN_STORE" },
	{ 80, "POINTZ" },
	{ 81, "FIXED8" },
	{ 82, "FIXED12" },
	{ 90, "CIPHERTEXT" },
	{ 127, "TABLEROWS" },
	{ 176, "SECONDTIME_NULL" },
	/* NULL */
	{ 0x00, NULL }
};

/* SAP HDB Error Level values */
static const value_string saphdb_error_level_vals[] = {
	{ 0, "WARNING" },
	{ 1, "ERROR" },
	{ 2, "FATALERROR" },
	/* NULL */
	{ 0x00, NULL }
};


/* Structure to define Option Parts */
typedef struct _option_part_definition {
    int8_t      value;
    const char *identifier_strptr;
    int8_t	    type;
} option_part_definition;


static const option_part_definition saphdb_part_connect_options_vals[] = {
	{ 1, "Connection ID", 3 },
	{ 2, "Complete Array Execution", 28 },
	{ 3, "Client Locale", 29 },
	{ 4, "Supports Large Bulk Operations", 28 },
	{ 5, "Distribution Enabled", 28 },
	{ 6, "Primary Connection ID", 0 },
	{ 7, "Primary Connection Host", 0 },
	{ 8, "Primary Connection Port", 0 },
	{ 9, "Complete Data Type Support", 0 },
	{ 10, "Large Number of Parameters Support", 28 },
	{ 11, "System ID", 29 },
	{ 12, "Data Format Version", 3 },
	{ 13, "ABAP VARCHAR Mode", 28 },
	{ 14, "Select for Update Supported", 28 },
	{ 15, "Client Distribution Mode", 3 },
	{ 16, "Engine Data Format Version", 3 },
	{ 17, "Distribution Protocol Version", 3 },
	{ 18, "Split Batch Commands", 28 },
	{ 19, "Use Transaction Flags Only", 28 },
	{ 20, "Row and Column Optimized Format", 28 },
	{ 21, "Ignore Unknown Parts", 3 },
	{ 22, "Table Output Parameter", 28 },
	{ 23, "Data Format Version 2", 3 },
	{ 24, "ITAB Parameter", 28 },
	{ 25, "Describe Table Output Parameter", 28 },
	{ 26, "Columnar Result Set", 33 },
	{ 27, "Scrollable Result Set", 3 },
	{ 28, "Client Info NULL Value Supported", 28 },
	{ 29, "Associated Connection ID", 3 },
	{ 30, "Non-Transactional Prepare", 28 },
	{ 31, "Fast Data Access Enabled", 28 },
	{ 32, "OS User", 29 },
	{ 33, "Row Slot Image Result", 0 },   /* This is BITVECTOR type ??? */
	{ 34, "Endianness", 3 },
	{ 35, "Update Topology Anywhere", 28 },
	{ 36, "Enable Array Type", 28 },
	{ 37, "Implicit LOB Streaming", 28 },
	{ 38, "Cached View Property", 28 },
	{ 39, "X OpenXA Protocol Supported", 28 },
	{ 40, "Master Commit Redirection Supported", 28 },
	{ 41, "Active/Active Protocol Version", 3 },
	{ 42, "Active/Active Connection Origin Site", 3 },
	{ 43, "Query Timeout Supported", 28 },
	{ 44, "Full Version String", 29 },
	{ 45, "Database Name", 29 },
	{ 46, "Build Platform", 3 },
	{ 47, "Implicit XA Session Supported", 28 },
	{ 48, "Client Side Column Encryption Version", 3 },
	{ 49, "Compression Level And Flags", 3 },
	{ 50, "Client Side Re-Execution Supported", 28 },
	{ 51, "Client Reconnect Wait Timeout", 3 },
	{ 52, "Original Anchor Connection ID", 3 },
	{ 53, "Flag Set 1", 3 },
	{ 54, "Topology Network Group", 28 },
	{ 55, "IP Address", 29 },
	{ 56, "LRR Ping Time", 3 },
	{ 57, "Redirection Type", 3 },
	{ 58, "Redirected Host", 29 },
	{ 59, "Redirected Port", 3 },
	{ 60, "End Point Host", 29 },
	{ 61, "End Point Port", 3 },
	{ 62, "End Point List", 29 },
	{ 63, "Client Local Port", 0 },
	{ 64, "Connection Diagnostic Metric Flag Set 1", 0 },
	{ 65, "Cloud Version String", 0 },
	{ 66, "Client Packet Size Limit", 0 },
	{ 67, "Default Schema", 0 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_sql_print_options_vals[] = {
	{ 1, "Print Line", 29 },
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_sql_reply_options_vals[] = {
	{ 1, "SQL Statement Type", 3 },
	{ 2, "Column Encryption Key Name", 29 },
	{ 3, "Column Encryption Key ID", 33 },
	{ 4, "Encryption Algorithm Name", 29 },
	{ 5, "Client Key Pair Name", 29 },
	{ 6, "Client Key Pair ID", 33 },
	{ 7, "Encoded Public Key Value", 33 },
	{ 8, "Pre Column Encryption Key ID", 33 },
	{ 9, "New Column Encryption Key ID", 33 },
	{ 10, "Table Name", 29 },
	{ 11, "Column Name", 29 },
	{ 12, "Hidden Column Name", 29 },
	{ 13, "Second Hidden Column Name", 29 },
	{ 14, "Encryption Type", 3 },
	{ 15, "Primary Key", 29 },
	{ 16, "Schema Name", 29 },
	{ 17, "Encrypted Server Token", 33 },
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_client_routing_info_vals[] = {
	{ 1, "Description Type", 3 },
	{ 2, "Description", 29 },
	{ 3, "Flag", 28 },
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_session_cookie_vals[] = {
	{ 1, "Session Cookie", 29 },
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_session_reattach_vals[] = {
	{ 1, "Reattach Type", 3 },
	{ 2, "Reattach Token", 33 },
	{ 3, "Session ID", 4 },
	{ 4, "Server Reattach Status", 3 },
	{ 5, "Client Reattach Status", 28 },
	{ 6, "Reattach Failure Reason", 29 },
	{ 7, "New Client Local Port", 3 },
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_commit_options_vals[] = {
	{ 1, "Hold Cursors Over Commit", 28 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_fetch_options_vals[] = {
	{ 1, "Result Set Pos", 3 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_transaction_flags_vals[] = {
	{ 0, "Rolled Back", 28 },
	{ 1, "Committed", 28 },
	{ 2, "New Isolation Level", 3 },
	{ 3, "DDL Commit Mode Changed", 28 },
	{ 4, "Write Transaction Started", 28 },
	{ 5, "No Write Transaction Started", 28 },
	{ 6, "Session Closing Transaction Error", 28 },
	{ 7, "Read Only Mode", 28 },
	/* NULL */
	{ 0x00, NULL, 0x00}
};

static const option_part_definition saphdb_part_topology_info_vals[] = {
	{ 1, "Host Name", 29 },
	{ 2, "Host Port Number", 3 },
	{ 3, "Tenant Name", 29 },
	{ 4, "Load Factor", 7 },
	{ 5, "Site Volume ID", 3 },
	{ 6, "Is Master", 28 },
	{ 7, "Is Current Session", 28 },
	{ 8, "Service Type", 3 },
	{ 9, "Network Domain", 29 },
	{ 10, "Is Stand-By", 28 },
	{ 11, "All IP Addresses", 29 },
	{ 12, "All Host Names", 29 },
	{ 13, "Site Type", 3 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_command_info_vals[] = {
	{ 1, "Line Number", 3 },
	{ 2, "Source Module", 29 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_client_context_vals[] = {
	{ 1, "Client Version", 29 },
	{ 2, "Client Type", 29 },
	{ 3, "Application Name", 29 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_session_context_vals[] = {
	{ 1, "Primary Connection ID", 3 },
	{ 2, "Primary Host Name", 29 },
	{ 3, "Primary Host Port Number", 3 },
	{ 4, "Master Connection ID", 3 },
	{ 5, "Master Host Name", 29 },
	{ 6, "Master Host Port Number", 3 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_statement_context_vals[] = {
	{ 1, "Statement Sequence Info", 33 },
	{ 2, "Server Processing Time", 4 },
	{ 3, "Schema Name", 29 },
	{ 4, "Flag Set", 8 },
	{ 5, "Query Time Out", 4 },
	{ 6, "Client Reconnection Wait Timeout", 3 },
	{ 7, "Server CPU Time", 4 },
	{ 8, "Server Memory Usage", 4 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_dbconnect_info_flags_vals[] = {
	{ 1, "Database Name", 29 },
	{ 2, "Host", 29 },
	{ 3, "Port", 3 },
	{ 4, "Is Connected", 28 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};

static const option_part_definition saphdb_part_lob_flags_vals[] = {
	{ 0, "Implicit Streaming", 28 },
	/* NULL */
	{ 0x00, NULL, 0x00 }
};


static int proto_saphdb;

/* SAP HDB Initialization items */
static int hf_saphdb_initialization_request;
static int hf_saphdb_initialization_reply;
static int hf_saphdb_initialization_reply_product_version_major;
static int hf_saphdb_initialization_reply_product_version_minor;
static int hf_saphdb_initialization_reply_protocol_version_major;
static int hf_saphdb_initialization_reply_protocol_version_minor;

/* SAP HDB Message Header items */
static int hf_saphdb_message_header;
static int hf_saphdb_message_header_sessionid;
static int hf_saphdb_message_header_packetcount;
static int hf_saphdb_message_header_varpartlength;
static int hf_saphdb_message_header_varpartsize;
static int hf_saphdb_message_header_noofsegm;
static int hf_saphdb_message_header_packetoptions;
static int hf_saphdb_message_header_compressionvarpartlength;
static int hf_saphdb_message_header_reserved;
/* SAP HDB Message Buffer items */
static int hf_saphdb_message_buffer;
static int hf_saphdb_compressed_buffer;

/* SAP HDB Segment items */
static int hf_saphdb_segment;
static int hf_saphdb_segment_segmentlength;
static int hf_saphdb_segment_segmentofs;
static int hf_saphdb_segment_noofparts;
static int hf_saphdb_segment_segmentno;
static int hf_saphdb_segment_segmentkind;
static int hf_saphdb_segment_messagetype;
static int hf_saphdb_segment_commit;
static int hf_saphdb_segment_commandoptions;
static int hf_saphdb_segment_functioncode;
static int hf_saphdb_segment_reserved;
/* SAP HDB Segment Buffer items */
static int hf_saphdb_segment_buffer;

/* SAP HDB Part items */
static int hf_saphdb_part;
static int hf_saphdb_part_partkind;
static int hf_saphdb_part_partattributes;
static int hf_saphdb_part_argumentcount;
static int hf_saphdb_part_bigargumentcount;
static int hf_saphdb_part_bufferlength;
static int hf_saphdb_part_buffersize;
/* SAP HDB Part Buffer items */
static int hf_saphdb_part_buffer;
static int hf_saphdb_part_statement_id;
static int hf_saphdb_part_rows_affected;
static int hf_saphdb_part_resultset_id;
static int hf_saphdb_part_table_location_volume;
static int hf_saphdb_part_table_location_site;
static int hf_saphdb_part_fetch_size;
static int hf_saphdb_part_lob_locator_id;
static int hf_saphdb_part_table_lob_prefix;
static int hf_saphdb_part_table_parameter_index;
static int hf_saphdb_part_lob_offset;
static int hf_saphdb_part_lob_chunk_size;
static int hf_saphdb_part_lob_options;
static int hf_saphdb_part_lob_data_length;
static int hf_saphdb_part_lob_position;
static int hf_saphdb_part_lob_data;
static int hf_saphdb_part_find_offset;
static int hf_saphdb_part_find_pattern_length;
static int hf_saphdb_part_find_pattern;
static int hf_saphdb_part_clientinfo_key;
static int hf_saphdb_part_clientinfo_value;
static int hf_saphdb_part_metadata_options;
static int hf_saphdb_part_metadata_type;
static int hf_saphdb_part_metadata_mode;
static int hf_saphdb_part_metadata_precision;
static int hf_saphdb_part_metadata_scale;
static int hf_saphdb_part_metadata_name_offset;
static int hf_saphdb_part_metadata_names;
static int hf_saphdb_part_row;
static int hf_saphdb_part_row_type;
static int hf_saphdb_part_row_null;
static int hf_saphdb_part_row_integer;
static int hf_saphdb_part_row_boolean;
static int hf_saphdb_part_row_float;
static int hf_saphdb_part_row_double;
static int hf_saphdb_part_row_bytes;
static int hf_saphdb_part_row_decimal;
static int hf_saphdb_part_row_time;
static int hf_saphdb_part_row_date;
static int hf_saphdb_part_row_timestamp;

/* SAP HDB Part Buffer Option Part Data items */
static int hf_saphdb_part_option_argcount;
static int hf_saphdb_part_option_name;
static int hf_saphdb_part_option_type;
static int hf_saphdb_part_option_length;
static int hf_saphdb_part_option_value;
static int hf_saphdb_part_option_value_bool;
static int hf_saphdb_part_option_value_byte;
static int hf_saphdb_part_option_value_short;
static int hf_saphdb_part_option_value_int;
static int hf_saphdb_part_option_value_bigint;
static int hf_saphdb_part_option_value_string;
static int hf_saphdb_part_option_value_double;
static int hf_saphdb_part_session_cookie;

/* SAP HDB Part Buffer COMMAND items */
static int hf_saphdb_part_command;

/* SAP HDB Part Buffer ERROR items */
static int hf_saphdb_part_error_code;
static int hf_saphdb_part_error_position;
static int hf_saphdb_part_error_text_length;
static int hf_saphdb_part_error_level;
static int hf_saphdb_part_error_sqlstate;
static int hf_saphdb_part_error_text;

/* SAP HDB Part Buffer AUTHENTICATE items */
static int hf_saphdb_part_authentication_field_count;
static int hf_saphdb_part_authentication_field_length;
static int hf_saphdb_part_authentication_field_value;
static int hf_saphdb_part_authentication_jwt;
static int hf_saphdb_part_authentication_saml;
static int hf_saphdb_part_authentication_saplogon_ticket;
static int hf_saphdb_part_authentication_session_cookie;
static int hf_saphdb_part_authentication_issued_cookie;

/* SAP HDB Part Buffer CLIENTID items */
static int hf_saphdb_part_clientid;


static int ett_saphdb;


/* Global port preference */
static range_t *global_saphdb_port_range;


/* Expert info */
static expert_field ei_saphdb_compressed_failed;
static expert_field ei_saphdb_compression_unavailable;
static expert_field ei_saphdb_option_part_unknown;
static expert_field ei_saphdb_segments_incorrect_order;
static expert_field ei_saphdb_segments_number_incorrect;
static expert_field ei_saphdb_segment_length;
static expert_field ei_saphdb_buffer_length;
static expert_field ei_saphdb_parts_number_incorrect;
static expert_field ei_saphdb_varpartlength_incorrect;
static expert_field ei_saphdb_authentication_field_length;


/* Global highlight preference */
static bool global_saphdb_highlight_items = true;


/* Protocol handle */
static dissector_handle_t saphdb_handle;
static dissector_handle_t saphdb_handle_tls;
static dissector_handle_t gssapi_handle;
static int credentials_tap;

typedef struct {
	uint16_t count;
	uint8_t *types;
	uint8_t *modes;
	int16_t *scales;
} saphdb_field_metadata;

typedef struct {
	saphdb_field_metadata *result_fields;
	saphdb_field_metadata *parameter_fields;
	saphdb_field_metadata *output_fields;
	wmem_map_t *resultsets;
	wmem_map_t *statements;
	uint64_t statement_id;
	int pending_message_type;
} saphdb_conversation_state;

static saphdb_conversation_state *
saphdb_get_state(packet_info *pinfo)
{
	conversation_t *conversation = find_or_create_conversation(pinfo);
	saphdb_conversation_state *state = (saphdb_conversation_state *)conversation_get_proto_data(conversation, proto_saphdb);
	if (!state) {
		state = wmem_new0(wmem_file_scope(), saphdb_conversation_state);
		state->resultsets = wmem_map_new(wmem_file_scope(), g_int64_hash, g_int64_equal);
		state->statements = wmem_map_new(wmem_file_scope(), g_int64_hash, g_int64_equal);
		conversation_add_proto_data(conversation, proto_saphdb, state);
	}
	return state;
}

static void
saphdb_store_metadata(wmem_map_t *map, uint64_t id, saphdb_field_metadata *metadata)
{
	uint64_t *key = wmem_new(wmem_file_scope(), uint64_t);
	*key = id;
	wmem_map_insert(map, key, metadata);
}


void proto_reg_handoff_saphdb(void);
void proto_register_saphdb(void);


static const option_part_definition *
saphdb_find_option(int8_t value, const option_part_definition *definition)
{
	if (definition) {
		for (int i = 0; definition[i].identifier_strptr; i++) {
			if (definition[i].value == value)
				return &definition[i];
		}
	}
	return NULL;
}

static void
saphdb_queue_credential(packet_info *pinfo, int field_id, const char *method)
{
	tap_credential_t *credential = wmem_new0(pinfo->pool, tap_credential_t);
	credential->num = pinfo->num;
	credential->password_hf_id = field_id;
	credential->proto = "SAPHDB";
	credential->username = wmem_strdup(pinfo->pool, CREDENTIALS_PLACEHOLDER);
	credential->info = wmem_strdup(pinfo->pool, method);
	tap_queue_packet(credentials_tap, pinfo, credential);
}

static int
dissect_saphdb_part_options_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, uint32_t offset, int16_t argcount, uint8_t partkind, const option_part_definition *definition)
{
	uint32_t parsed_length = 0;

	while (argcount > 0 && tvb_reported_length_remaining(tvb, offset + parsed_length) > 2) {
		int8_t option_key = 0;
		int32_t option_type = 0, option_length = 0;
		int8_t option_value_byte = 0;
		proto_item *option_type_item = NULL;
		const option_part_definition *option;

		option_key = tvb_get_int8(tvb, offset + parsed_length);
		option = saphdb_find_option(option_key, definition);
		proto_tree_add_int_format(tree, hf_saphdb_part_option_name, tvb, offset + parsed_length, 1, option_key,
				"Option Name: %s (%d)", option ? option->identifier_strptr : "Unknown", option_key);
		parsed_length += 1;

		option_type_item = proto_tree_add_item_ret_int(tree, hf_saphdb_part_option_type,
			tvb, offset + parsed_length, 1, ENC_NA, &option_type);
		parsed_length += 1;

		if (option && option->type != 0 && option_type != option->type) {
			if (global_saphdb_highlight_items){
				expert_add_info_format(pinfo, option_type_item, &ei_saphdb_option_part_unknown, "Option Type for key %d in part kind %d doesn't match! (expected %d, obtained %d)", option_key, partkind, option->type, option_type);
			}
		}

		switch (option_type) {
			case 1:		// TINYINT
				proto_tree_add_item(tree, hf_saphdb_part_option_value_byte, tvb, offset + parsed_length, 1, ENC_NA);
				parsed_length += 1;
				break;
			case 2:		// SMALLINT
				proto_tree_add_item(tree, hf_saphdb_part_option_value_short, tvb, offset + parsed_length, 2, ENC_LITTLE_ENDIAN);
				parsed_length += 2;
				break;
			case 3:     // INT
				proto_tree_add_item(tree, hf_saphdb_part_option_value_int, tvb, offset + parsed_length, 4, ENC_LITTLE_ENDIAN);
				parsed_length += 4;
				break;
			case 4:     // BIGINT
				proto_tree_add_item(tree, hf_saphdb_part_option_value_bigint, tvb, offset + parsed_length, 8, ENC_LITTLE_ENDIAN);
				parsed_length += 8;
				break;
			case 7:     // DOUBLE
				proto_tree_add_item(tree, hf_saphdb_part_option_value_double, tvb, offset + parsed_length, 8, ENC_LITTLE_ENDIAN);
				parsed_length += 8;
				break;
			case 28:	// BOOLEAN
				option_value_byte = tvb_get_int8(tvb, offset + parsed_length);
				proto_tree_add_boolean(tree, hf_saphdb_part_option_value_bool, tvb, offset + parsed_length, 1, option_value_byte);
				parsed_length += 1;
				break;
			case 29:     // STRING
			case 30:     // NSTRING
			case 33:     // BSTRING
				proto_tree_add_item_ret_int(tree, hf_saphdb_part_option_length,
					tvb, offset + parsed_length, 2, ENC_LITTLE_ENDIAN, &option_length);
				parsed_length += 2;
				if (option_length < 0 || tvb_reported_length_remaining(tvb, offset + parsed_length) < (uint32_t)option_length) {
					expert_add_info_format(pinfo, option_type_item, &ei_saphdb_buffer_length,
						"Option value in part %u is truncated", partkind);
					return parsed_length;
				}

				if (option_length > 0) {
					if (option_type == 29) {
						/* TODO: This need to be CESU-8 decoded */
						proto_tree_add_item(tree, hf_saphdb_part_option_value_string, tvb, offset + parsed_length, option_length, ENC_UTF_8);
						if (partkind == 80 && option_key == 1) {
							proto_tree_add_item(tree, hf_saphdb_part_session_cookie, tvb,
							                    offset + parsed_length, option_length, ENC_NA);
							saphdb_queue_credential(pinfo, hf_saphdb_part_session_cookie,
							                       "Session Cookie part");
						}
						parsed_length += option_length;
					} else if (option_type == 30) {
						proto_tree_add_item(tree, hf_saphdb_part_option_value_string, tvb, offset + parsed_length, option_length, ENC_UTF_8);
						parsed_length += option_length;
					} else if (option_type == 33) {
						/* This is binary data, not rendering it as a string */
						proto_tree_add_item(tree, hf_saphdb_part_option_value, tvb, offset + parsed_length, option_length, ENC_NA);
						parsed_length += option_length;
					}
				}
				break;
			default:     // Unknown type, we don't know the length nor how to parse it
				if (global_saphdb_highlight_items){
					expert_add_info_format(pinfo, option_type_item, &ei_saphdb_option_part_unknown, "Option Type %d length unknown", option_type);
				}
				break;
		}
		argcount--;
	}

	return parsed_length;
}

static int
dissect_saphdb_part_multi_line_options_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, uint32_t offset, int16_t rowcount, uint8_t partkind, const option_part_definition *definition)
{
	uint32_t parsed_length = 0;

	/* In Multi-line Option Part, the part's argcount is the number of rows. For each row we need to parse the options. */
	while (rowcount > 0 && tvb_reported_length_remaining(tvb, offset + parsed_length) > 2) {
		int32_t argcount = 0;

		/* First we read the amount of arguments in this row */
		proto_tree_add_item_ret_int(tree, hf_saphdb_part_option_argcount,
			tvb, offset + parsed_length, 2, ENC_LITTLE_ENDIAN, &argcount);
		parsed_length += 2;

		/* Now parse the options in the row if there are*/
		if (argcount > 0) {
			parsed_length += dissect_saphdb_part_options_data(tvb, pinfo, tree, offset + parsed_length, argcount, partkind, definition);
		}

		rowcount--;
	}

	return parsed_length;

}

static uint32_t
dissect_saphdb_authentication_field_length(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                                            uint32_t offset, uint32_t remaining, uint32_t *field_length)
{
	uint8_t indicator;
	int encoding;

	if (remaining < 1) {
		expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length,
		                       "Authentication field length is truncated");
		return 0;
	}
	indicator = tvb_get_uint8(tvb, offset);
	if (indicator == 246 || indicator == 255) {
		if (remaining < 3) {
			expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length,
			                       "Authentication extended field length is truncated (actual=%u)", remaining);
			return 0;
		}
		encoding = indicator == 255 ? ENC_BIG_ENDIAN : ENC_LITTLE_ENDIAN;
		*field_length = tvb_get_uint16(tvb, offset + 1, encoding);
		proto_tree_add_item(tree, hf_saphdb_part_authentication_field_length, tvb, offset + 1, 2, encoding);
		return 3;
	}
	if (indicator == 247) {
		if (remaining < 5) {
			expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length,
			                       "Authentication extended field length is truncated (actual=%u)", remaining);
			return 0;
		}
		*field_length = tvb_get_uint32(tvb, offset + 1, ENC_LITTLE_ENDIAN);
		proto_tree_add_item(tree, hf_saphdb_part_authentication_field_length, tvb, offset + 1, 4, ENC_LITTLE_ENDIAN);
		return 5;
	}
	*field_length = indicator;
	proto_tree_add_item(tree, hf_saphdb_part_authentication_field_length, tvb, offset, 1, ENC_LITTLE_ENDIAN);
	return 1;
}

static uint32_t
dissect_saphdb_nested_authentication_fields(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, uint32_t offset, uint32_t length, bool decode_gss_token, bool connect_reply)
{
	uint8_t commtype = 0;
	uint16_t field_count = 0;
	uint32_t field_length, prefix_length, parsed_length = 0;

	if (length < 2) {
		expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length, "Nested authentication field count is truncated (actual=%u)", length);
		return 0;
	}

	/* Parse the field count */
	proto_tree_add_item_ret_uint16(tree, hf_saphdb_part_authentication_field_count, tvb, offset, 2, ENC_LITTLE_ENDIAN, &field_count);
	offset += 2;
	parsed_length += 2;

	for (uint16_t field = 0; field < field_count && parsed_length < length; field++) {
		bool complete_field;

		prefix_length = dissect_saphdb_authentication_field_length(
			tvb, pinfo, tree, offset, length - parsed_length, &field_length);
		if (prefix_length == 0)
			break;
		offset += prefix_length;
		parsed_length += prefix_length;

		complete_field = field_length <= length - parsed_length;
		if (!complete_field) {
			expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length, "Invalid nested authentication field length (expected=%u, actual=%u)", field_length, length - parsed_length);
			field_length = length - parsed_length;
		}

		/* We try then to see if we're dealing with the commtype field (second field and with length 1)
		 * and extract it
		 */
		if ((field == 1) && (field_length == 1))
		{
			commtype = tvb_get_uint8(tvb, offset);
		}

		/* If this is the last value of a three field packet, and is one of the commtypes that carries a
		 * GSS token, we call the GSSAPI dissector. The token is extracted in a new TVB.
		 */
		if (decode_gss_token && connect_reply && commtype == 7 && field_count == 3 && field == 2 && field_length > 0 && complete_field) {
			proto_tree_add_item(tree, hf_saphdb_part_authentication_issued_cookie,
			                    tvb, offset, field_length, ENC_NA);
			saphdb_queue_credential(pinfo, hf_saphdb_part_authentication_issued_cookie,
			                       "GSS issued session cookie");
		} else if (decode_gss_token && ((commtype == 3) || (commtype == 6)) && (field_count == 3) && (field == 2)) {
			tvbuff_t *kerberos_tvb;
			kerberos_tvb = tvb_new_subset_length(tvb, offset, field_length);
			add_new_data_source(pinfo, kerberos_tvb, "Kerberos Data");
			call_dissector(gssapi_handle, kerberos_tvb, pinfo, tree);
		}
		else
		/* If not we add the field value in plain */
		{
			proto_tree_add_item(tree, hf_saphdb_part_authentication_field_value, tvb, offset, field_length, ENC_NA);
		}

		offset += field_length;
		parsed_length += field_length;
	}

	return parsed_length;
}


static int
dissect_saphdb_part_authentication_fields(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, uint32_t offset, uint32_t length, bool auth_request, bool connect_reply)
{
	uint16_t field_count = 0;
	uint32_t field_length, prefix_length, parsed_length = 0;

	proto_item *auth_item = NULL;
	proto_tree *auth_tree = NULL;

	bool is_gss = false;
	bool is_ldap = false;
	bool is_spnego = false;
	bool is_x509 = false;
	bool is_x509_internal = false;
	bool is_saplogon = false;
	bool may_issue_cookie = false;
	int request_credential_field = 0;
	const char *request_credential_info = NULL;

	if (length < 2) {
		expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length, "Authentication field count is truncated (actual=%u)", length);
		return 0;
	}

	/* Parse the field count */ /* TODO: Should this match with argcount? */
	proto_tree_add_item_ret_uint16(tree, hf_saphdb_part_authentication_field_count, tvb, offset, 2, ENC_LITTLE_ENDIAN, &field_count);
	offset += 2;
	parsed_length += 2;

	for (uint16_t field = 0; field < field_count && parsed_length < length; field++) {
		bool complete_field;

		prefix_length = dissect_saphdb_authentication_field_length(
			tvb, pinfo, tree, offset, length - parsed_length, &field_length);
		if (prefix_length == 0)
			break;
		offset += prefix_length;
		parsed_length += prefix_length;

		complete_field = field_length <= length - parsed_length;
		if (!complete_field) {
			expert_add_info_format(pinfo, tree, &ei_saphdb_authentication_field_length, "Invalid authentication field length (expected=%u, actual=%u)", field_length, length - parsed_length);
			field_length = length - parsed_length;
		}

		/* Check if this is a GSS field so we can parse the remaining fields */
		if ((((field_count == 2) && (field == 0)) || ((field_count == 3) && (field == 1))) &&
			(field_length == 3) && (tvb_strneql(tvb, offset, "GSS", 3) != -1)) {
			is_gss = true;
		}
		if (((field_count == 2 && field == 0) || (field_count == 3 && field == 1))) {
			if (field_length == 4 && tvb_strneql(tvb, offset, "LDAP", 4) != -1)
				is_ldap = true;
			else if (field_length == 4 && tvb_strneql(tvb, offset, "X509", 4) != -1)
				is_x509 = true;
			else if (field_length == 6 && tvb_strneql(tvb, offset, "SPNEGO", 6) != -1) {
				is_spnego = true;
				may_issue_cookie = true;
			} else if (field_length == 12 && tvb_strneql(tvb, offset, "X509Internal", 12) != -1) {
				is_x509_internal = true;
				may_issue_cookie = true;
			} else if (field_length == 8 && tvb_strneql(tvb, offset, "SAPLogon", 8) != -1) {
				is_saplogon = true;
				may_issue_cookie = true;
				request_credential_field = hf_saphdb_part_authentication_saplogon_ticket;
				request_credential_info = "SAPLogon ticket";
			} else if (field_length == 3 && tvb_strneql(tvb, offset, "JWT", 3) != -1) {
				may_issue_cookie = true;
				request_credential_field = hf_saphdb_part_authentication_jwt;
				request_credential_info = "JWT";
			} else if (field_length == 4 && tvb_strneql(tvb, offset, "SAML", 4) != -1) {
				may_issue_cookie = true;
				request_credential_field = hf_saphdb_part_authentication_saml;
				request_credential_info = "SAML bearer assertion";
			} else if (field_length == 13 && tvb_strneql(tvb, offset, "SessionCookie", 13) != -1) {
				may_issue_cookie = true;
				request_credential_field = hf_saphdb_part_authentication_session_cookie;
				request_credential_info = "SessionCookie authentication";
			}
		}

		int credential_field = 0;
		const char *credential_info = NULL;
		if (field == field_count - 1 && field_length > 0 && complete_field) {
			if (auth_request && field_count == 3) {
				credential_field = request_credential_field;
				credential_info = request_credential_info;
			} else if (connect_reply && field_count == 2 && may_issue_cookie && !is_gss) {
				credential_field = hf_saphdb_part_authentication_issued_cookie;
				credential_info = "Issued session cookie";
			}
		}
		auth_item = proto_tree_add_item(tree, credential_field ? credential_field : hf_saphdb_part_authentication_field_value,
		                           tvb, offset, field_length, ENC_NA);
		if (credential_field)
			saphdb_queue_credential(pinfo, credential_field, credential_info);

		/* If the method is GSS, and this is the last value, we add a new tree and parse the value */
		if (is_gss && field == field_count - 1) {
			proto_item_append_text(auth_item, ": GSS Token");
			auth_tree = proto_item_add_subtree(auth_item, ett_saphdb);
			dissect_saphdb_nested_authentication_fields(tvb, pinfo, auth_tree, offset, field_length, true, connect_reply);
		} else if (field == field_count - 1 && field_length >= 2 &&
			(is_ldap || (is_x509 && field_count == 3 && tvb_get_uint16(tvb, offset, ENC_LITTLE_ENDIAN) == 3))) {
			proto_item_append_text(auth_item, is_ldap ? ": LDAP Parameters" : ": X509 Certificate Proof");
			auth_tree = proto_item_add_subtree(auth_item, ett_saphdb);
			dissect_saphdb_nested_authentication_fields(tvb, pinfo, auth_tree, offset, field_length, false, false);
		} else if (field == field_count - 1 && is_spnego && field_length > 0) {
			tvbuff_t *spnego_tvb = tvb_new_subset_length(tvb, offset, field_length);
			proto_item_append_text(auth_item, ": SPNEGO Token");
			add_new_data_source(pinfo, spnego_tvb, "SPNEGO Token");
			call_dissector(gssapi_handle, spnego_tvb, pinfo, tree);
		} else if (field == field_count - 1 && is_x509_internal) {
			proto_item_append_text(auth_item, ": X509Internal Certificate Chain");
		} else if (field == field_count - 1 && is_saplogon) {
			proto_item_append_text(auth_item, ": SAPLogon Ticket");
		}

		offset += field_length; parsed_length += field_length;

	}

	return parsed_length;
}


static proto_item *
dissect_saphdb_li_bytes(tvbuff_t *tvb, proto_tree *tree, uint32_t *offset,
                        uint32_t end, int hf)
{
	uint32_t size, prefix = 1;
	uint8_t indicator;
	proto_item *item;

	if (*offset >= end)
		return NULL;
	indicator = tvb_get_uint8(tvb, *offset);
	if (indicator == 255) {
		item = proto_tree_add_item(tree, hf, tvb, *offset, 1, ENC_NA);
		*offset += 1;
		return item;
	}
	if (indicator <= 245) {
		size = indicator;
	} else if (indicator == 246 && end - *offset >= 3) {
		prefix = 3;
		size = tvb_get_uint16(tvb, *offset + 1, ENC_LITTLE_ENDIAN);
	} else if (indicator == 247 && end - *offset >= 5) {
		prefix = 5;
		size = tvb_get_uint32(tvb, *offset + 1, ENC_LITTLE_ENDIAN);
	} else {
		return NULL;
	}
	if (size > end - *offset - prefix)
		return NULL;
	item = proto_tree_add_item(tree, hf, tvb, *offset + prefix, size, ENC_NA);
	*offset += prefix + size;
	return item;
}

static void
saphdb_report_part_truncated(packet_info *pinfo, proto_tree *tree, uint8_t partkind)
{
	expert_add_info_format(pinfo, tree, &ei_saphdb_buffer_length,
		"Part %u payload is truncated", partkind);
}

static void
saphdb_report_row_truncated(packet_info *pinfo, proto_tree *tree)
{
	expert_add_info_format(pinfo, tree, &ei_saphdb_buffer_length,
		"Typed row payload is truncated or inconsistent with metadata");
}

static void
dissect_saphdb_part_fixed_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                               uint32_t offset, uint32_t length, int16_t argcount, uint8_t partkind)
{
	uint32_t pos = offset, end = offset + length;
	uint32_t record_size = 0;
	saphdb_conversation_state *state = NULL;
	saphdb_field_metadata *metadata = NULL;
	int i;

	if (argcount < 0)
		return;
	switch (partkind) {
	case 10: case 13: case 30: case 50: case 75:
		record_size = 8;
		break;
	case 12: case 16: case 45:
		record_size = 4;
		break;
	case 17:
		record_size = 24;
		break;
	case 49:
		record_size = 280;
		break;
	case 47:
		record_size = 16;
		break;
	case 48:
		record_size = 24;
		break;
	default:
		break;
	}
	if (record_size && (uint32_t)argcount > length / record_size) {
		expert_add_info_format(pinfo, tree, &ei_saphdb_buffer_length,
			"Part %u has %d arguments but only %u payload bytes", partkind, argcount, length);
		return;
	}
	if (!pinfo->fd->visited && (partkind == 10 || partkind == 13 || partkind == 47 || partkind == 48))
		state = saphdb_get_state(pinfo);
	if (state && (partkind == 47 || partkind == 48) && argcount <= 1024) {
		metadata = wmem_new0(wmem_file_scope(), saphdb_field_metadata);
		metadata->count = (uint16_t)argcount;
		metadata->types = (uint8_t *)wmem_alloc(wmem_file_scope(), argcount);
		metadata->modes = (uint8_t *)wmem_alloc(wmem_file_scope(), argcount);
		metadata->scales = wmem_alloc_array(wmem_file_scope(), int16_t, argcount);
	}
	for (i = 0; i < argcount && pos < end; i++) {
		uint32_t data_length;
		switch (partkind) {
		case 10: case 75: {
			uint64_t id;
			proto_tree_add_item_ret_uint64(tree, hf_saphdb_part_statement_id,
				tvb, pos, 8, ENC_LITTLE_ENDIAN, &id);
			if (state) {
				state->statement_id = id;
				state->parameter_fields = (saphdb_field_metadata *)wmem_map_lookup(state->statements, &state->statement_id);
			}
			pos += 8;
			break;
		}
		case 12:
			proto_tree_add_item(tree, hf_saphdb_part_rows_affected, tvb, pos, 4, ENC_LITTLE_ENDIAN);
			pos += 4;
			break;
		case 13: {
			uint64_t id;
			proto_tree_add_item_ret_uint64(tree, hf_saphdb_part_resultset_id,
				tvb, pos, 8, ENC_LITTLE_ENDIAN, &id);
			if (state) {
				saphdb_field_metadata *saved = (saphdb_field_metadata *)wmem_map_lookup(state->resultsets, &id);
				if (saved)
					state->result_fields = saved;
				else if (state->result_fields)
					saphdb_store_metadata(state->resultsets, id, state->result_fields);
			}
			pos += 8;
			break;
		}
		case 16:
			proto_tree_add_item(tree, hf_saphdb_part_table_location_volume,
			                    tvb, pos, 3, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_table_location_site,
			                    tvb, pos + 3, 1, ENC_NA);
			pos += 4;
			break;
		case 45:
			proto_tree_add_item(tree, hf_saphdb_part_fetch_size, tvb, pos, 4, ENC_LITTLE_ENDIAN);
			pos += 4;
			break;
		case 17:
			proto_tree_add_item(tree, hf_saphdb_part_lob_locator_id, tvb, pos, 8, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_lob_offset, tvb, pos + 8, 8, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_lob_chunk_size, tvb, pos + 16, 4, ENC_LITTLE_ENDIAN);
			pos += 24;
			break;
		case 30:
			proto_tree_add_item(tree, hf_saphdb_part_lob_locator_id, tvb, pos, 8, ENC_LITTLE_ENDIAN);
			pos += 8;
			break;
		case 49:
			data_length = tvb_get_uint32(tvb, pos + 16, ENC_LITTLE_ENDIAN);
			if (data_length > 256) {
				expert_add_info_format(pinfo, tree, &ei_saphdb_buffer_length,
				                       "Part 49 pattern length %u exceeds 256", data_length);
				return;
			}
			proto_tree_add_item(tree, hf_saphdb_part_lob_locator_id, tvb, pos, 8, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_find_offset, tvb, pos + 8, 8, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_find_pattern_length, tvb, pos + 16, 4, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_find_pattern, tvb, pos + 20, data_length, ENC_NA);
			pos += 280;
			break;
		case 50:
			proto_tree_add_item(tree, hf_saphdb_part_find_offset, tvb, pos, 8, ENC_LITTLE_ENDIAN);
			pos += 8;
			break;
		case 18: case 28:
			if (end - pos < (partkind == 18 ? 16U : 21U)) {
				saphdb_report_part_truncated(pinfo, tree, partkind);
				return;
			}
			proto_tree_add_item(tree, hf_saphdb_part_lob_locator_id, tvb, pos, 8, ENC_LITTLE_ENDIAN);
			proto_tree_add_item(tree, hf_saphdb_part_lob_options, tvb, pos + 8, 1, ENC_NA);
			if (partkind == 18) {
				data_length = tvb_get_uint32(tvb, pos + 9, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(tree, hf_saphdb_part_lob_data_length, tvb, pos + 9, 4, ENC_LITTLE_ENDIAN);
				pos += 16;
			} else {
				proto_tree_add_item(tree, hf_saphdb_part_lob_offset, tvb, pos + 9, 8, ENC_LITTLE_ENDIAN);
				data_length = tvb_get_uint32(tvb, pos + 17, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(tree, hf_saphdb_part_lob_data_length, tvb, pos + 17, 4, ENC_LITTLE_ENDIAN);
				pos += 21;
			}
			if (data_length > end - pos) {
				saphdb_report_part_truncated(pinfo, tree, partkind);
				return;
			}
			proto_tree_add_item(tree, hf_saphdb_part_lob_data, tvb, pos, data_length, ENC_NA);
			pos += data_length;
			break;
		case 57:
			if (!dissect_saphdb_li_bytes(tvb, tree, &pos, end, hf_saphdb_part_clientinfo_key) ||
			    !dissect_saphdb_li_bytes(tvb, tree, &pos, end, hf_saphdb_part_clientinfo_value)) {
				saphdb_report_part_truncated(pinfo, tree, partkind);
				return;
			}
			break;
		case 47:
		case 48: {
			uint8_t type_code, mode = 0;
			int32_t scale;
			proto_tree_add_item(tree, hf_saphdb_part_metadata_options, tvb, pos, 1, ENC_NA);
			proto_tree_add_item_ret_uint8(tree, hf_saphdb_part_metadata_type,
				tvb, pos + 1, 1, ENC_NA, &type_code);
			if (metadata)
				metadata->types[i] = type_code;
			if (partkind == 47) {
				proto_tree_add_item_ret_uint8(tree, hf_saphdb_part_metadata_mode,
					tvb, pos + 2, 1, ENC_NA, &mode);
				proto_tree_add_item(tree, hf_saphdb_part_metadata_name_offset, tvb, pos + 4, 4, ENC_LITTLE_ENDIAN);
				proto_tree_add_item(tree, hf_saphdb_part_metadata_precision, tvb, pos + 8, 2, ENC_LITTLE_ENDIAN);
				proto_tree_add_item_ret_int(tree, hf_saphdb_part_metadata_scale,
					tvb, pos + 10, 2, ENC_LITTLE_ENDIAN, &scale);
			} else {
				proto_tree_add_item_ret_int(tree, hf_saphdb_part_metadata_scale,
					tvb, pos + 2, 2, ENC_LITTLE_ENDIAN, &scale);
				proto_tree_add_item(tree, hf_saphdb_part_metadata_precision, tvb, pos + 4, 2, ENC_LITTLE_ENDIAN);
				for (uint32_t name = 8; name < 24; name += 4)
					proto_tree_add_item(tree, hf_saphdb_part_metadata_name_offset, tvb, pos + name, 4, ENC_LITTLE_ENDIAN);
			}
			if (metadata) {
				metadata->scales[i] = (int16_t)scale;
				if (partkind == 47)
					metadata->modes[i] = mode;
			}
			pos += record_size;
			break;
		}
		default:
			return;
		}
	}
	if ((partkind == 47 || partkind == 48) && pos < end)
		proto_tree_add_item(tree, hf_saphdb_part_metadata_names, tvb, pos, end - pos, ENC_NA);
	if (state && metadata) {
		if (partkind == 47) {
			saphdb_field_metadata *input = wmem_new0(wmem_file_scope(), saphdb_field_metadata);
			saphdb_field_metadata *output = wmem_new0(wmem_file_scope(), saphdb_field_metadata);
			input->types = (uint8_t *)wmem_alloc(wmem_file_scope(), metadata->count);
			output->types = (uint8_t *)wmem_alloc(wmem_file_scope(), metadata->count);
			input->scales = wmem_alloc_array(wmem_file_scope(), int16_t, metadata->count);
			output->scales = wmem_alloc_array(wmem_file_scope(), int16_t, metadata->count);
			for (i = 0; i < metadata->count; i++) {
				if (metadata->modes[i] & 3) {
					input->types[input->count] = metadata->types[i];
					input->scales[input->count++] = metadata->scales[i];
				}
				if (metadata->modes[i] & 6) {
					output->types[output->count] = metadata->types[i];
					output->scales[output->count++] = metadata->scales[i];
				}
			}
			state->parameter_fields = input;
			state->output_fields = output;
			if (state->statement_id)
				saphdb_store_metadata(state->statements, state->statement_id, input);
		} else {
			state->result_fields = metadata;
		}
	}
	return;
}

static bool
saphdb_is_li_type(uint8_t type)
{
	switch (type) {
	case 8: case 9: case 10: case 11: case 12: case 13:
	case 29: case 30: case 33: case 52: case 55: case 90:
		return true;
	default:
		return false;
	}
}

static bool
saphdb_is_lob_type(uint8_t type)
{
	switch (type) {
	case 25: case 26: case 27: case 31: case 32: case 51: case 53:
		return true;
	default:
		return false;
	}
}

static bool
saphdb_format_fixed(tvbuff_t *tvb, uint32_t offset, unsigned size, int scale, char *out, size_t out_size)
{
	uint8_t magnitude[16], digits[40] = { 0 };
	bool negative;
	int highest = 39;
	size_t used = 0;

	if (size > sizeof(magnitude) || scale < -38 || scale > 38 || out_size < 82)
		return false;
	tvb_memcpy(tvb, magnitude, offset, size);
	negative = (magnitude[size - 1] & 0x80) != 0;
	if (negative) {
		unsigned carry = 1;
		for (unsigned i = 0; i < size; i++) {
			unsigned value = (unsigned)(uint8_t)~magnitude[i] + carry;
			magnitude[i] = (uint8_t)value;
			carry = value >> 8;
		}
	}
	for (int i = (int)size - 1; i >= 0; i--) {
		unsigned carry = magnitude[i];
		for (unsigned j = 0; j < sizeof(digits); j++) {
			unsigned value = digits[j] * 256U + carry;
			digits[j] = (uint8_t)(value % 10);
			carry = value / 10;
		}
	}
	while (highest > 0 && digits[highest] == 0)
		highest--;
	if (negative && digits[highest] != 0)
		out[used++] = '-';
	if (scale > highest) {
		out[used++] = '0';
		out[used++] = '.';
		for (int i = 0; i < scale - highest - 1; i++)
			out[used++] = '0';
	}
	for (int i = highest; i >= 0; i--) {
		if (scale > 0 && i == scale - 1 && scale <= highest)
			out[used++] = '.';
		out[used++] = (char)('0' + digits[i]);
	}
	for (int i = 0; i < -scale; i++)
		out[used++] = '0';
	out[used] = '\0';
	return true;
}

static char *
saphdb_format_daydate(wmem_allocator_t *allocator, int32_t daydate)
{
	int64_t julian = (int64_t)daydate + 1721423;
	int64_t factor, era, day_group, month_group;
	int year, month, day;

	if (julian < 1721424)
		return NULL;
	if (julian < 2299161)
		factor = julian + 1401;
	else
		factor = julian + 1401 + (((4 * julian + 274277) / 146097) * 3) / 4 - 38;
	era = 4 * factor + 3;
	day_group = (era % 1461) / 4;
	month_group = 5 * day_group + 2;
	day = (int)((month_group % 153) / 5 + 1);
	month = (int)((month_group / 153 + 2) % 12 + 1);
	year = (int)(era / 1461 - 4716 + (14 - month) / 12);
	if (year < 1 || year > 9999)
		return NULL;
	return wmem_strdup_printf(allocator, "%04d-%02d-%02d", year, month, day);
}

static void
dissect_saphdb_typed_rows(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
                          uint32_t offset, uint32_t length, int16_t argcount,
                          uint8_t partkind)
{
	saphdb_conversation_state *state = saphdb_get_state(pinfo);
	saphdb_field_metadata *metadata;
	uint32_t pos = offset, end = offset + length;
	int key = partkind == 32 ? 1 : partkind == 41 ? 2 : 0;

	if (pinfo->fd->visited) {
		metadata = (saphdb_field_metadata *)p_get_proto_data(wmem_file_scope(), pinfo, proto_saphdb, key);
	} else {
		metadata = partkind == 32 ? state->parameter_fields :
		           partkind == 41 ? state->output_fields : state->result_fields;
		if (metadata)
			p_add_proto_data(wmem_file_scope(), pinfo, proto_saphdb, key, metadata);
	}
	if (!metadata || !metadata->count || argcount < 0)
		return;
	for (int row = 0; row < argcount; row++) {
		uint32_t row_start = pos;
		uint32_t *lob_sizes = NULL;
		proto_item *row_item;
		proto_tree *row_tree;
		if (pos >= end) {
			saphdb_report_row_truncated(pinfo, tree);
			return;
		}
		row_item = proto_tree_add_none_format(tree, hf_saphdb_part_row, tvb, pos, 0, "Row %d", row + 1);
		row_tree = proto_item_add_subtree(row_item, ett_saphdb);
		if (partkind == 32)
			lob_sizes = wmem_alloc0_array(pinfo->pool, uint32_t, metadata->count);
		for (uint16_t col = 0; col < metadata->count; col++) {
			uint8_t type = metadata->types[col];
			uint32_t size;
			if (pos >= end) {
				saphdb_report_row_truncated(pinfo, tree);
				return;
			}
			if (partkind == 32) {
				uint8_t encoded_type;
				uint8_t expected_type = (type == 31 || type == 51 || type == 53) ? 26 : type;
				proto_tree_add_item_ret_uint8(row_tree, hf_saphdb_part_row_type,
					tvb, pos, 1, ENC_NA, &encoded_type);
				pos++;
				if (encoded_type == (uint8_t)(type == 64 ? 176 : type | 0x80)) {
					proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos - 1, 1, true);
					continue;
				}
				if (encoded_type != expected_type) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
			} else {
				proto_tree_add_uint(row_tree, hf_saphdb_part_row_type, tvb, pos, 0, type);
			}
			if (type >= 1 && type <= 4) {
				size = 1U << (type - 1);
				if (partkind != 32) {
					if (tvb_get_uint8(tvb, pos++) == 0) {
						proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos - 1, 1, true);
						continue;
					}
				}
				if (size > end - pos) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				int64_t value = size == 1 ? tvb_get_uint8(tvb, pos) :
				                size == 2 ? tvb_get_int16(tvb, pos, ENC_LITTLE_ENDIAN) :
				                size == 4 ? tvb_get_int32(tvb, pos, ENC_LITTLE_ENDIAN) :
				                            tvb_get_int64(tvb, pos, ENC_LITTLE_ENDIAN);
				proto_tree_add_int64(row_tree, hf_saphdb_part_row_integer, tvb, pos, size, value);
				pos += size;
			} else if (type == 28) {
				uint8_t value = tvb_get_uint8(tvb, pos);
				if (value == 1)
					proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos, 1, true);
				else
					proto_tree_add_boolean(row_tree, hf_saphdb_part_row_boolean, tvb, pos, 1, value != 0);
				pos++;
			} else if (type == 6 || type == 7) {
				static const uint8_t null_float[8] = { 0xff, 0xff, 0xff, 0xff,
				                                         0xff, 0xff, 0xff, 0xff };
				size = type == 6 ? 4 : 8;
				if (size > end - pos) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				if (tvb_memeql(tvb, pos, null_float, size) == 0)
					proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos, size, true);
				else
					proto_tree_add_item(row_tree, type == 6 ? hf_saphdb_part_row_float : hf_saphdb_part_row_double,
					                    tvb, pos, size, ENC_LITTLE_ENDIAN);
				pos += size;
			} else if (type == 76 || type == 81 || type == 82) {
				char decimal[82];
				size = type == 76 ? 16 : type == 81 ? 8 : 12;
				if (partkind != 32) {
					if (tvb_get_uint8(tvb, pos++) == 0) {
						proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos - 1, 1, true);
						continue;
					}
				}
				if (size > end - pos) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				if (saphdb_format_fixed(tvb, pos, size, metadata->scales[col], decimal, sizeof(decimal)))
					proto_tree_add_string(row_tree, hf_saphdb_part_row_decimal, tvb, pos, size, decimal);
				else
					proto_tree_add_item(row_tree, hf_saphdb_part_row_bytes, tvb, pos, size, ENC_NA);
				pos += size;
			} else if (type == 64) {
				int32_t secondtime;
				if (end - pos < 4) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				secondtime = tvb_get_int32(tvb, pos, ENC_LITTLE_ENDIAN);
				if (secondtime == 86402)
					proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos, 4, true);
				else if (secondtime >= 1 && secondtime <= 86400) {
					int seconds = secondtime - 1;
					proto_tree_add_string(row_tree, hf_saphdb_part_row_time, tvb, pos, 4,
						wmem_strdup_printf(pinfo->pool, "%02d:%02d:%02d",
							seconds / 3600, (seconds / 60) % 60, seconds % 60));
				} else {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				pos += 4;
			} else if (type == 61 || type == 62 || type == 63) {
				char *formatted;
				int64_t value, day, ticks;
				size = type == 63 ? 4 : 8;
				if (size > end - pos) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				value = type == 63 ? tvb_get_int32(tvb, pos, ENC_LITTLE_ENDIAN) :
				        tvb_get_int64(tvb, pos, ENC_LITTLE_ENDIAN);
				if ((type == 61 && value == INT64_C(3155380704000000001)) ||
				    (type == 62 && value == INT64_C(315538070401)) ||
				    (type == 63 && value == 3652062)) {
					proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos, size, true);
				} else if (type == 63) {
					formatted = saphdb_format_daydate(pinfo->pool, (int32_t)value);
					if (formatted)
						proto_tree_add_string(row_tree, hf_saphdb_part_row_date, tvb, pos, size, formatted);
					else
						proto_tree_add_item(row_tree, hf_saphdb_part_row_bytes, tvb, pos, size, ENC_NA);
				} else if (value > 0) {
					int seconds;
					if (type == 61) {
						day = (value - 1) / INT64_C(864000000000);
						ticks = (value - 1) % INT64_C(864000000000);
						seconds = (int)(ticks / 10000000);
					} else {
						day = (value - 1) / 86400;
						seconds = (int)((value - 1) % 86400);
						ticks = 0;
					}
				formatted = saphdb_format_daydate(pinfo->pool, (int32_t)(day + 1));
				if (formatted) {
					wmem_strbuf_t *timestamp = wmem_strbuf_new(pinfo->pool, formatted);
						if (type == 61)
						wmem_strbuf_append_printf(timestamp, " %02d:%02d:%02d.%07d",
							seconds / 3600, (seconds / 60) % 60, seconds % 60,
							(int)(ticks % 10000000));
						else
						wmem_strbuf_append_printf(timestamp, " %02d:%02d:%02d",
							seconds / 3600, (seconds / 60) % 60, seconds % 60);
						proto_tree_add_string(row_tree, hf_saphdb_part_row_timestamp,
						                      tvb, pos, size, wmem_strbuf_finalize(timestamp));
					} else {
						proto_tree_add_item(row_tree, hf_saphdb_part_row_bytes, tvb, pos, size, ENC_NA);
					}
				} else {
					proto_tree_add_item(row_tree, hf_saphdb_part_row_bytes, tvb, pos, size, ENC_NA);
				}
				pos += size;
			} else if (saphdb_is_li_type(type)) {
				if (!dissect_saphdb_li_bytes(tvb, row_tree, &pos,
					end, hf_saphdb_part_row_bytes)) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
			} else if (saphdb_is_lob_type(type)) {
				if (partkind == 32) {
					if (end - pos < 9) {
						saphdb_report_row_truncated(pinfo, tree);
						return;
					}
					proto_tree_add_item(row_tree, hf_saphdb_part_lob_options, tvb, pos, 1, ENC_NA);
					lob_sizes[col] = tvb_get_uint32(tvb, pos + 1, ENC_LITTLE_ENDIAN);
					proto_tree_add_item(row_tree, hf_saphdb_part_lob_data_length, tvb, pos + 1, 4, ENC_LITTLE_ENDIAN);
					proto_tree_add_item(row_tree, hf_saphdb_part_lob_position, tvb, pos + 5, 4, ENC_LITTLE_ENDIAN);
					pos += 9;
				} else {
					uint8_t lob_options;
					if (end - pos < 2) {
						saphdb_report_row_truncated(pinfo, tree);
						return;
					}
					proto_tree_add_item_ret_uint8(row_tree, hf_saphdb_part_lob_options,
						tvb, pos + 1, 1, ENC_NA, &lob_options);
					if (lob_options & 1) {
						proto_tree_add_boolean(row_tree, hf_saphdb_part_row_null, tvb, pos + 1, 1, true);
						pos += 2;
						continue;
					}
					if (end - pos < 32) {
						saphdb_report_row_truncated(pinfo, tree);
						return;
					}
					proto_tree_add_item(row_tree, hf_saphdb_part_lob_locator_id, tvb, pos + 20, 8, ENC_LITTLE_ENDIAN);
					size = tvb_get_uint32(tvb, pos + 28, ENC_LITTLE_ENDIAN);
					proto_tree_add_item(row_tree, hf_saphdb_part_lob_data_length, tvb, pos + 28, 4, ENC_LITTLE_ENDIAN);
					pos += 32;
					if (size > end - pos) {
						saphdb_report_row_truncated(pinfo, tree);
						return;
					}
					proto_tree_add_item(row_tree, hf_saphdb_part_lob_data, tvb, pos, size, ENC_NA);
					pos += size;
				}
			} else {
				/* Without a known wire size, leave the remaining bytes visible as raw part data. */
				return;
			}
		}
		if (lob_sizes) {
			for (uint16_t col = 0; col < metadata->count; col++) {
				if (lob_sizes[col] > end - pos) {
					saphdb_report_row_truncated(pinfo, tree);
					return;
				}
				if (lob_sizes[col]) {
						proto_tree_add_item(row_tree, hf_saphdb_part_lob_data, tvb, pos, lob_sizes[col], ENC_NA);
						pos += lob_sizes[col];
					}
			}
		}
		proto_item_set_len(row_item, pos - row_start);
	}
	if (pos != end)
		expert_add_info_format(pinfo, tree, &ei_saphdb_buffer_length,
			"Typed rows leave %u unconsumed bytes", end - pos);
}

static int
dissect_saphdb_part_buffer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, uint32_t offset, uint32_t length, int16_t argcount, uint8_t partkind, proto_item *partkind_item, bool auth_request, bool connect_reply)
{
	int32_t error_text_length = 0;

	switch (partkind) {
		case 5: case 32: case 41:
			dissect_saphdb_typed_rows(tvb, pinfo, tree, offset, length, argcount, partkind);
			break;
		case 10: case 12: case 13: case 16: case 17: case 18: case 28: case 30: case 75:
		case 45: case 47: case 48: case 49: case 50: case 57:
			dissect_saphdb_part_fixed_data(tvb, pinfo, tree, offset, length, argcount, partkind);
			break;
		case 3:   // COMMAND
			if ((length > 0) && ((uint32_t)tvb_reported_length_remaining(tvb, offset) >= length)) {
				proto_tree_add_item(tree, hf_saphdb_part_command, tvb, offset, length, ENC_ASCII);
				length = 0;
			}
			break;
		case 6:   // ERROR
			proto_tree_add_item(tree, hf_saphdb_part_error_code, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			offset += 4;
			length -= 4;
			proto_tree_add_item(tree, hf_saphdb_part_error_position, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			offset += 4;
			length -= 4;
			proto_tree_add_item_ret_int(tree, hf_saphdb_part_error_text_length, tvb, offset, 4, ENC_LITTLE_ENDIAN, &error_text_length);
			offset += 4;
			length -= 4;
			proto_tree_add_item(tree, hf_saphdb_part_error_level, tvb, offset, 1, ENC_NA);
			offset += 1;
			length -= 1;
			proto_tree_add_item(tree, hf_saphdb_part_error_sqlstate, tvb, offset, 5, ENC_ASCII);
			offset += 5;
			length -= 5;

			if ((error_text_length > 0) && (tvb_reported_length_remaining(tvb, offset) >= (unsigned)error_text_length)) {
				unsigned error_text_padding_length;

				proto_tree_add_item(tree, hf_saphdb_part_error_text, tvb, offset, error_text_length, ENC_ASCII);
				length -= error_text_length;

				/* Align the error text length to 8 */
				error_text_padding_length = WS_PADDING_TO_8(error_text_length);
				length += error_text_padding_length;
			}
			break;

		case 33:  // AUTHENTICATION
			dissect_saphdb_part_authentication_fields(tvb, pinfo, tree, offset, length,
			                                          auth_request, connect_reply);
			break;

		case 35:   // CLIENTID
			if ((length > 0) && ((uint32_t)tvb_reported_length_remaining(tvb, offset) >= length)) {
				proto_tree_add_item(tree, hf_saphdb_part_clientid, tvb, offset, length, ENC_ASCII);
				length = 0;
			}
			break;
		case 76:  // TABLEPARAMETER
			if (length >= 4)
				proto_tree_add_item(tree, hf_saphdb_part_table_parameter_index, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			else
				saphdb_report_part_truncated(pinfo, tree, partkind);
			break;

		// Multi-line Option Parts
		case 15:  // TOPOLOGYINFORMATION
			dissect_saphdb_part_multi_line_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_topology_info_vals);
			break;
		case 74:  // SQLPRINTOPTIONS
			dissect_saphdb_part_multi_line_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_sql_print_options_vals);
			break;
		case 73:  // SQLREPLYOPTIONS
			dissect_saphdb_part_multi_line_options_data(
				tvb_new_subset_length(tvb, offset, length), pinfo, tree, 0,
				argcount, partkind, saphdb_part_sql_reply_options_vals);
			break;
		case 78:  // CLIENTROUTINGINFO
			dissect_saphdb_part_multi_line_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_client_routing_info_vals);
			break;

		// Option Parts
		case 27:  // COMMANDINFO
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_command_info_vals);
			break;
		case 29:  // CLIENTCONTEXT
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_client_context_vals);
			break;
		case 34:  // SESSIONCONTEXT
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_session_context_vals);
			break;
		case 39:  // STATEMENTCONTEXT
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_statement_context_vals);
			break;
		case 42:  // CONNECTOPTIONS
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_connect_options_vals);
			break;
		case 43:  // COMMITOPTIONS
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_commit_options_vals);
			break;
		case 44:  // FETCHOPTIONS
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_fetch_options_vals);
			break;
		case 64:  // TRANSACTIONFLAGS
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_transaction_flags_vals);
			break;
		case 67:  // DBCONNECTINFO
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_dbconnect_info_flags_vals);
			break;
		case 68:  // LOBFLAGS
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_lob_flags_vals);
			break;
		case 79:  // Table Parameter LOB Reply; connection options also use this part kind.
			if (argcount > 0 && length == 4 + (uint32_t)argcount * 8 &&
			    tvb_get_letohl(tvb, offset) == 0) {
				proto_tree_add_item(tree, hf_saphdb_part_table_lob_prefix, tvb, offset, 4, ENC_LITTLE_ENDIAN);
				for (int i = 0; i < argcount; i++) {
					proto_tree_add_item(tree, hf_saphdb_part_lob_locator_id, tvb,
					                    offset + 4 + (uint32_t)i * 8, 8, ENC_LITTLE_ENDIAN);
				}
			}
			break;
		case 80:  // SESSIONCOOKIE
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_session_cookie_vals);
			break;
		case 81:  // SESSIONREATTACH
			dissect_saphdb_part_options_data(tvb, pinfo, tree, offset, argcount, partkind, saphdb_part_session_reattach_vals);
			break;

		default:
			if (global_saphdb_highlight_items){
				expert_add_info_format(pinfo, partkind_item, &ei_saphdb_option_part_unknown, "Part Kind %d unknown", partkind);
			}
			break;
	}

	return length;
}


static int
dissect_saphdb_part(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_, uint32_t offset, int16_t number_of_parts, uint16_t part_number, bool auth_request, bool connect_reply)
{
	int32_t partkind = 0, argcount = 0;
	int32_t bufferlength = 0;
	int32_t data_length = 0;
	uint32_t length = 0;
	proto_item *part_item = NULL, *partkind_item = NULL, *part_buffer_length_item = NULL, *part_buffer_item = NULL;
	proto_tree *part_tree = NULL, *part_buffer_tree = NULL;

	/* Add the Part subtree */
	part_item = proto_tree_add_item(tree, hf_saphdb_part, tvb, offset, 16, ENC_NA);
	part_tree = proto_item_add_subtree(part_item, ett_saphdb);
	proto_item_append_text(part_item, " (%d/%d)", part_number, number_of_parts);

	/* Add the Part fields */
	partkind_item = proto_tree_add_item_ret_int(part_tree, hf_saphdb_part_partkind,
		tvb, offset, 1, ENC_LITTLE_ENDIAN, &partkind);
	proto_item_append_text(part_item, ", %s", val_to_str_const(partkind, saphdb_part_partkind_vals, "Unknown"));
	offset += 1;
	length += 1;
	proto_tree_add_item(part_tree, hf_saphdb_part_partattributes, tvb, offset, 1, ENC_LITTLE_ENDIAN);
	offset += 1;
	length += 1;
	proto_tree_add_item_ret_int(part_tree, hf_saphdb_part_argumentcount,
		tvb, offset, 2, ENC_LITTLE_ENDIAN, &argcount);
	offset += 2;
	length += 2;
	proto_tree_add_item(part_tree, hf_saphdb_part_bigargumentcount, tvb, offset, 4, ENC_LITTLE_ENDIAN);
	offset += 4;
	length += 4;
	part_buffer_length_item = proto_tree_add_item_ret_int(part_tree, hf_saphdb_part_bufferlength, tvb, offset, 4, ENC_LITTLE_ENDIAN, &bufferlength);
	offset += 4;
	length += 4;
	proto_tree_add_item(part_tree, hf_saphdb_part_buffersize, tvb, offset, 4, ENC_LITTLE_ENDIAN);
	offset += 4;
	length += 4;

	/* Check the length */
	if (bufferlength < 0) {
		expert_add_info_format(pinfo, part_buffer_length_item, &ei_saphdb_buffer_length, "Part Buffer length %d is invalid", bufferlength);
	}
	data_length = bufferlength;

	/* Align the buffer length to 8 */
	bufferlength = WS_ROUNDUP_8(bufferlength);

	/* Adjust the length */
	if (data_length > 0 && (uint32_t)data_length > tvb_reported_length_remaining(tvb, offset)) {
		expert_add_info_format(pinfo, part_buffer_length_item, &ei_saphdb_buffer_length,
			"Part Buffer length %d exceeds remaining packet data", data_length);
	}
	if (bufferlength < 0 || tvb_reported_length_remaining(tvb, offset) < (unsigned)bufferlength) {
		bufferlength = tvb_reported_length_remaining(tvb, offset);
	}
	if (data_length < 0 || data_length > bufferlength)
		data_length = bufferlength;

    /* Add the part buffer tree and dissect it */
	if (argcount > 0) {
		part_buffer_item = proto_tree_add_item(part_tree, hf_saphdb_part_buffer, tvb, offset, bufferlength, ENC_NA);
		part_buffer_tree = proto_item_add_subtree(part_buffer_item, ett_saphdb);

		dissect_saphdb_part_buffer(tvb, pinfo, part_buffer_tree, offset, data_length, argcount,
		                           partkind, partkind_item, auth_request, connect_reply);
		length += bufferlength;
	}

	/* Adjust the item tree length */
	proto_item_set_len(part_tree, length);

	return length;
}


static int
dissect_saphdb_segment(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_, uint32_t offset, int16_t number_of_segments, uint16_t nosegment)
{
	saphdb_conversation_state *state = saphdb_get_state(pinfo);
	int32_t segmentkind = 0, message_type = 0;
	int32_t number_of_parts = 0, segment_number = 0, function_code = 0;
	uint32_t length = 0, part_length = 0;
	uint32_t shortfall = 0;
	uint16_t parsed_parts = 0;
	int32_t segmentlength = 0;
	proto_item *segment_item = NULL, *segmentlength_item = NULL, *number_of_parts_item = NULL, *segment_number_item = NULL, *segment_buffer_item = NULL;
	proto_tree *segment_tree = NULL, *segment_buffer_tree = NULL;

	/* Add the Segment subtree */
	segment_item = proto_tree_add_item(tree, hf_saphdb_segment, tvb, offset, 13, ENC_NA);
	segment_tree = proto_item_add_subtree(segment_item, ett_saphdb);
	proto_item_append_text(segment_item, " (%d/%d)", nosegment, number_of_segments);

	/* Add the Segment fields */
	segmentlength_item = proto_tree_add_item_ret_int(segment_tree, hf_saphdb_segment_segmentlength,
		tvb, offset, 4, ENC_LITTLE_ENDIAN, &segmentlength);
	offset += 4;
	length += 4;
	proto_tree_add_item(segment_tree, hf_saphdb_segment_segmentofs, tvb, offset, 4, ENC_LITTLE_ENDIAN);
	offset += 4;
	length += 4;
	number_of_parts_item = proto_tree_add_item_ret_int(segment_tree, hf_saphdb_segment_noofparts,
		tvb, offset, 2, ENC_LITTLE_ENDIAN, &number_of_parts);
	offset += 2;
	length += 2;
	segment_number_item = proto_tree_add_item_ret_int(segment_tree, hf_saphdb_segment_segmentno,
		tvb, offset, 2, ENC_LITTLE_ENDIAN, &segment_number);
	offset += 2;
	length += 2;
	proto_tree_add_item_ret_int(segment_tree, hf_saphdb_segment_segmentkind,
		tvb, offset, 1, ENC_LITTLE_ENDIAN, &segmentkind);
	offset += 1;
	length += 1;

	col_append_fstr(pinfo->cinfo, COL_INFO, "Segment %s (", val_to_str_const(segmentkind, saphdb_segment_segmentkind_vals, "Unknown"));
	proto_item_append_text(segment_item, ", %s", val_to_str_const(segmentkind, saphdb_segment_segmentkind_vals, "Unknown"));

	/* Check a couple of fields */
	if (segmentlength < 13) {
		expert_add_info_format(pinfo, segmentlength_item, &ei_saphdb_segment_length, "Segment length %d is invalid", segmentlength);
	}
	if (number_of_parts < 0) {
		expert_add_info_format(pinfo, number_of_parts_item, &ei_saphdb_parts_number_incorrect, "Number of parts %d is invalid", number_of_parts);
	}
	if (segment_number < 0 || nosegment != segment_number) {
		expert_add_info_format(pinfo, segment_number_item, &ei_saphdb_segments_incorrect_order, "Segment number %d is invalid (expected %d)", segment_number, nosegment);
	}

	/* Add additional fields according to the segment kind*/
	switch (segmentkind) {
		case 1: /* Request */
			proto_tree_add_item_ret_int(segment_tree, hf_saphdb_segment_messagetype,
				tvb, offset, 1, ENC_LITTLE_ENDIAN, &message_type);
			col_append_fstr(pinfo->cinfo, COL_INFO, "%s)", val_to_str_const(message_type, saphdb_segment_messagetype_vals, "Unknown"));
			proto_item_append_text(segment_item, ", %s", val_to_str_const(message_type, saphdb_segment_messagetype_vals, "Unknown"));
			offset += 1;
			length += 1;

			proto_tree_add_item(segment_tree, hf_saphdb_segment_commit, tvb, offset, 1, ENC_LITTLE_ENDIAN);
			offset += 1;
			length += 1;
			proto_tree_add_item(segment_tree, hf_saphdb_segment_commandoptions, tvb, offset, 1, ENC_LITTLE_ENDIAN);
			offset += 1;
			length += 1;

			proto_tree_add_item(segment_tree, hf_saphdb_segment_reserved, tvb, offset, 8, ENC_NA);
			offset += 8;
			length += 8;
			break;
		case 2: /* Reply */
			proto_tree_add_item(segment_tree, hf_saphdb_segment_reserved, tvb, offset, 1, ENC_NA);
			offset += 1;
			length += 1;

			proto_tree_add_item_ret_int(segment_tree, hf_saphdb_segment_functioncode,
				tvb, offset, 2, ENC_LITTLE_ENDIAN, &function_code);
			col_append_fstr(pinfo->cinfo, COL_INFO, "%s)", val_to_str_const(function_code, saphdb_segment_functioncode_vals, "Unknown"));
			proto_item_append_text(segment_item, ", %s", val_to_str_const(function_code, saphdb_segment_functioncode_vals, "Unknown"));
			offset += 2;
			length += 2;

			proto_tree_add_item(segment_tree, hf_saphdb_segment_reserved, tvb, offset, 8, ENC_NA);
			offset += 8;
			length += 8;
			break;
		default: /* Error and other types */
			proto_tree_add_item(segment_tree, hf_saphdb_segment_reserved, tvb, offset, 11, ENC_NA);
			offset += 11;
			length += 11;
			col_append_str(pinfo->cinfo, COL_INFO, ")");

			break;
	}

	/* Add the Segment Buffer subtree */
	if (((uint32_t)segmentlength > length) && (number_of_parts > 0)) {
		uint32_t segment_buffer_length = segmentlength - length;
		uint32_t segment_buffer_consumed = 0;
		if ((uint32_t)tvb_reported_length_remaining(tvb, offset) < segment_buffer_length) {
			shortfall = segment_buffer_length - tvb_reported_length_remaining(tvb, offset);
			segment_buffer_length = tvb_reported_length_remaining(tvb, offset);
		}
		segment_buffer_item = proto_tree_add_item(segment_tree, hf_saphdb_segment_buffer, tvb, offset, segment_buffer_length, ENC_NA);
		segment_buffer_tree = proto_item_add_subtree(segment_buffer_item, ett_saphdb);

		/* Iterate over the parts and dissect them */
		for (uint16_t part_number = 1; part_number <= number_of_parts && segment_buffer_consumed + 16 <= segment_buffer_length && tvb_reported_length_remaining(tvb, offset) >= 16; part_number++) {
			part_length = dissect_saphdb_part(tvb, pinfo, segment_buffer_tree, NULL, offset,
			                                  number_of_parts, part_number,
			                                  segmentkind == 1 && message_type == 65,
			                                  segmentkind == 2 && function_code == 14 &&
			                                  state->pending_message_type == 66);
			offset += part_length;
			length += part_length;
			segment_buffer_consumed += part_length;
			parsed_parts++;
		}
		/* HANA can omit the final alignment bytes while retaining the rounded segment length. */
		if (shortfall > 0 && (shortfall > 7 || parsed_parts != number_of_parts ||
			(segmentlength & 7) != 0)) {
			expert_add_info_format(pinfo, segmentlength_item, &ei_saphdb_segment_length,
				"Segment length %d exceeds remaining packet data", segmentlength);
		}

	}

	/* Adjust the item tree length */
	proto_item_set_len(segment_tree, length);
	if (segmentkind == 1)
		state->pending_message_type = message_type;
	else if (segmentkind == 2 || segmentkind == 5)
		state->pending_message_type = 0;

	return length;
}


static void
dissect_saphdb_segments(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
			uint32_t offset, uint32_t length, int16_t number_of_segments)
{
	uint32_t remaining = length;

	for (uint16_t segment_number = 1; segment_number <= number_of_segments; segment_number++) {
		int segment_length;

		if (remaining < SAPHDB_SEGMENT_HEADER_LEN ||
		    tvb_reported_length_remaining(tvb, offset) < SAPHDB_SEGMENT_HEADER_LEN) {
			expert_add_info_format(pinfo, tree, &ei_saphdb_segment_length,
				"HDB segment %u header is truncated", segment_number);
			return;
		}
		segment_length = dissect_saphdb_segment(tvb, pinfo, tree, NULL, offset,
							number_of_segments, segment_number);
		if (segment_length <= 0 || (uint32_t)segment_length > remaining) {
			expert_add_info_format(pinfo, tree, &ei_saphdb_segment_length,
				"HDB segment %u length exceeds the variable part", segment_number);
			return;
		}
		offset += segment_length;
		remaining -= segment_length;
	}
}


static int
dissect_saphdb_message(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
	uint32_t offset = 0;

	/* Add the protocol to the column */
	col_set_str(pinfo->cinfo, COL_PROTOCOL, "SAPHDB");
	/* Clear out stuff in the info column */
	col_clear(pinfo->cinfo,COL_INFO);

	/* we are being asked for details */
	if (tvb_reported_length(tvb) == 8 || tvb_reported_length(tvb) == 14 || tvb_reported_length(tvb) >= SAPHDB_HEADER_LEN) {

		proto_item *ti = NULL;
		proto_tree *saphdb_tree = NULL;

		/* Add the main saphdb subtree */
		ti = proto_tree_add_item(tree, proto_saphdb, tvb, offset, -1, ENC_NA);
		saphdb_tree = proto_item_add_subtree(ti, ett_saphdb);


		/* Initialization Request message */
		if (tvb_reported_length(tvb) == 14) {
			proto_tree_add_item(saphdb_tree, hf_saphdb_initialization_request, tvb, offset, 14, ENC_NA);
			offset += 14;
			col_set_str(pinfo->cinfo, COL_INFO, "Initialization Request");

		/* Initialization Reply message */
		} else if (tvb_reported_length(tvb) == 8) {
			proto_item *initialization_reply = NULL;
			proto_tree *initialization_reply_tree = NULL;

			/* Add the Initialization Reply subtree */
			initialization_reply = proto_tree_add_item(saphdb_tree, hf_saphdb_initialization_reply, tvb, offset, 8, ENC_NA);
			initialization_reply_tree = proto_item_add_subtree(initialization_reply, ett_saphdb);

			proto_tree_add_item(initialization_reply_tree, hf_saphdb_initialization_reply_product_version_major, tvb, offset, 1, ENC_LITTLE_ENDIAN);
			offset += 1;
			proto_tree_add_item(initialization_reply_tree, hf_saphdb_initialization_reply_product_version_minor, tvb, offset, 2, ENC_LITTLE_ENDIAN);
			offset += 2;
			proto_tree_add_item(initialization_reply_tree, hf_saphdb_initialization_reply_protocol_version_major, tvb, offset, 1, ENC_LITTLE_ENDIAN);
			offset += 1;
			proto_tree_add_item(initialization_reply_tree, hf_saphdb_initialization_reply_protocol_version_minor, tvb, offset, 2, ENC_LITTLE_ENDIAN);
			offset += 2;

			col_set_str(pinfo->cinfo, COL_INFO, "Initialization Reply");

		/* All other message types */
		} else if (tvb_reported_length(tvb) >= SAPHDB_HEADER_LEN) {

			bool compressed = false;
			int32_t number_of_segments = 0, packet_options = 0;
			uint32_t varpartlength = 0, compressionvarpartlength = 0;
			proto_item *message_header_item = NULL, *varpartlength_item = NULL, *number_of_segments_item = NULL, *message_buffer_item = NULL, *compressed_buffer_item = NULL;
			proto_tree *message_header_tree = NULL, *message_buffer_tree = NULL;

			/* Add the Message Header subtree */
			message_header_item = proto_tree_add_item(saphdb_tree, hf_saphdb_message_header, tvb, offset, SAPHDB_HEADER_LEN, ENC_NA);
			message_header_tree = proto_item_add_subtree(message_header_item, ett_saphdb);

			/* Add the Message Header fields */
			proto_tree_add_item(message_header_tree, hf_saphdb_message_header_sessionid, tvb, offset, 8, ENC_LITTLE_ENDIAN);
			offset += 8;
			proto_tree_add_item(message_header_tree, hf_saphdb_message_header_packetcount, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			offset += 4;
			varpartlength_item = proto_tree_add_item_ret_uint(message_header_tree, hf_saphdb_message_header_varpartlength, tvb, offset, 4, ENC_LITTLE_ENDIAN, &varpartlength);
			offset += 4;
			proto_tree_add_item(message_header_tree, hf_saphdb_message_header_varpartsize, tvb, offset, 4, ENC_LITTLE_ENDIAN);
			offset += 4;
			number_of_segments_item = proto_tree_add_item_ret_int(message_header_tree,
				hf_saphdb_message_header_noofsegm, tvb, offset, 2,
				ENC_LITTLE_ENDIAN, &number_of_segments);
			offset += 2;
			proto_tree_add_item_ret_int(message_header_tree, hf_saphdb_message_header_packetoptions,
				tvb, offset, 1, ENC_LITTLE_ENDIAN, &packet_options);
			compressed = (packet_options & 2) != 0;
			offset += 1;
			proto_tree_add_item(message_header_tree, hf_saphdb_message_header_reserved, tvb, offset, 1, ENC_NA);
			offset += 1;
			proto_tree_add_item_ret_uint(message_header_tree, hf_saphdb_message_header_compressionvarpartlength,
				tvb, offset, 4, ENC_LITTLE_ENDIAN, &compressionvarpartlength);
			offset += 4;
			proto_tree_add_item(message_header_tree, hf_saphdb_message_header_reserved, tvb, offset, 4, ENC_NA);
			offset += 4;

			/* Check the length of the variable part against the remaining packet */
			if ((uint32_t)tvb_reported_length_remaining(tvb, offset) != varpartlength) {
				expert_add_info_format(pinfo, varpartlength_item, &ei_saphdb_varpartlength_incorrect, "Length of variable part %d is invalid", varpartlength);
				varpartlength = tvb_reported_length_remaining(tvb, offset);
			}

			/* Add the Message Buffer subtree */
			if (varpartlength > 0 && number_of_segments > 0) {
				message_buffer_item = proto_tree_add_item(saphdb_tree, hf_saphdb_message_buffer, tvb, offset, varpartlength, ENC_NA);
				message_buffer_tree = proto_item_add_subtree(message_buffer_item, ett_saphdb);

				/* The message and first segment headers remain plain; the remaining variable part is one LZ4 block. */
				if (compressed) {
					if (varpartlength < SAPHDB_SEGMENT_HEADER_LEN) {
						expert_add_info_format(pinfo, message_buffer_item, &ei_saphdb_compressed_failed,
							"Compressed HDB packet has no segment header");
					} else {
						uint32_t compressed_length = varpartlength - SAPHDB_SEGMENT_HEADER_LEN;
						compressed_buffer_item = proto_tree_add_item(message_buffer_tree, hf_saphdb_compressed_buffer,
							tvb, offset + SAPHDB_SEGMENT_HEADER_LEN, compressed_length, ENC_NA);
						if (compressionvarpartlength < SAPHDB_SEGMENT_HEADER_LEN ||
							compressionvarpartlength > SAPHDB_MAX_DECOMPRESSED_VARPART ||
							compressed_length > SAPHDB_MAX_DECOMPRESSED_VARPART) {
							expert_add_info_format(pinfo, compressed_buffer_item, &ei_saphdb_compressed_failed,
								"Invalid HDB decompressed variable part length %u", compressionvarpartlength);
						} else {
#ifdef HAVE_LZ4
							uint8_t *plain = (uint8_t *)wmem_alloc(pinfo->pool, compressionvarpartlength);
							int decoded_length;
							tvbuff_t *plain_tvb;
							tvb_memcpy(tvb, plain, offset, SAPHDB_SEGMENT_HEADER_LEN);
							decoded_length = LZ4_decompress_safe(
								(const char *)tvb_get_ptr(tvb, offset + SAPHDB_SEGMENT_HEADER_LEN, compressed_length),
								(char *)plain + SAPHDB_SEGMENT_HEADER_LEN, (int)compressed_length,
								(int)(compressionvarpartlength - SAPHDB_SEGMENT_HEADER_LEN));
							if (decoded_length != (int)(compressionvarpartlength - SAPHDB_SEGMENT_HEADER_LEN)) {
								wmem_free(pinfo->pool, plain);
								expert_add_info_format(pinfo, compressed_buffer_item, &ei_saphdb_compressed_failed,
									"HDB LZ4 decompression failed or returned an unexpected length");
							} else {
								plain_tvb = tvb_new_child_real_data(tvb, plain, compressionvarpartlength,
									compressionvarpartlength);
								add_new_data_source(pinfo, plain_tvb, "LZ4 Decompressed HDB Variable Part");
								dissect_saphdb_segments(plain_tvb, pinfo, message_buffer_tree,
									0, compressionvarpartlength, number_of_segments);
							}
#else
							expert_add_info(pinfo, compressed_buffer_item, &ei_saphdb_compression_unavailable);
#endif
						}
					}

				} else {
					dissect_saphdb_segments(tvb, pinfo, message_buffer_tree,
						offset, varpartlength, number_of_segments);
				}

			} else {
				expert_add_info_format(pinfo, number_of_segments_item, &ei_saphdb_segments_number_incorrect, "Number of segments %d is invalid", number_of_segments);
			}

		}

	}

	return offset;
}

static unsigned
get_saphdb_pdu_len(packet_info *pinfo _U_, tvbuff_t *tvb, int offset, void *data _U_)
{
	/* Entire HDB packets are of 32-bytes header plus the value in varpartlength field */
	uint32_t varpartlength = tvb_get_uint32(tvb, offset + 12, ENC_LITTLE_ENDIAN);
	return varpartlength + SAPHDB_HEADER_LEN;
}

static int
dissect_saphdb_tcp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
	return dissect_saphdb_message(tvb, pinfo, tree, NULL);
}

static int
dissect_saphdb(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
	if (tvb_reported_length(tvb) == 14 || tvb_reported_length(tvb) == 8) {
		return dissect_saphdb_tcp(tvb, pinfo, tree, data);
	}
	else
	{
		/* Header must be present */
		if (!tvb_bytes_exist(tvb, 0, SAPHDB_HEADER_LEN))
			return 0;

		/* Filter on reserved bytes */
		if(tvb_get_uint8(tvb, 23) || tvb_get_uint32(tvb, 28, ENC_BIG_ENDIAN))
			return 0;

		tcp_dissect_pdus(tvb, pinfo, tree, true, SAPHDB_HEADER_LEN, get_saphdb_pdu_len, dissect_saphdb_tcp, data);
	}
	return tvb_reported_length(tvb);
}

void
proto_register_saphdb(void)
{
	static hf_register_info hf[] = {
		/* Initialization items */
		{ &hf_saphdb_initialization_request,
			{ "Initialization Request", "saphdb.init_request", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		{ &hf_saphdb_initialization_reply,
			{ "Initialization Reply", "saphdb.init_reply", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_initialization_reply_product_version_major,
			{ "Product Version Major", "saphdb.init_reply.product_version.major", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_initialization_reply_product_version_minor,
			{ "Product Version Minor", "saphdb.init_reply.product_version.minor", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_initialization_reply_protocol_version_major,
			{ "Protocol Version Major", "saphdb.init_reply.protocol_version.major", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_initialization_reply_protocol_version_minor,
			{ "Protocol Version Minor", "saphdb.init_reply.protocol_version.minor", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},

		/* Message Header items */
		{ &hf_saphdb_message_header,
			{ "Message Header", "saphdb.message_header", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_sessionid,
			{ "Session ID", "saphdb.sessionid", FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_packetcount,
			{ "Packet Count", "saphdb.packetcount", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_varpartlength,
			{ "Var Part Length", "saphdb.varpartlength", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_varpartsize,
			{ "Var Part Size", "saphdb.varpartsize", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_noofsegm,
			{ "Number of Segments", "saphdb.noofsegm", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_packetoptions,
			{ "Packet Options", "saphdb.packetoptions", FT_INT8, BASE_DEC, VALS(saphdb_message_header_packetoptions_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_compressionvarpartlength,
			{ "Compression Var Part Length", "saphdb.compressionvarpartlength", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_message_header_reserved,
			{ "Reserved", "saphdb.reserved", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		/* Message Buffer items */
		{ &hf_saphdb_message_buffer,
			{ "Message Buffer", "saphdb.messagebuffer", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_compressed_buffer,
			{ "Compressed Buffer", "saphdb.compressedbuffer", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* Segment items */
		{ &hf_saphdb_segment,
			{ "Segment", "saphdb.segment", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_segmentlength,
			{ "Segment Length", "saphdb.segment.length", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_segmentofs,
			{ "Segment Offset", "saphdb.segment.offset", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_noofparts,
			{ "Number of Parts", "saphdb.segment.noofparts", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_segmentno,
			{ "Segment Number", "saphdb.segment.segmentno", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_segmentkind,
			{ "Segment Kind", "saphdb.segment.kind", FT_INT8, BASE_DEC, VALS(saphdb_segment_segmentkind_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_messagetype,
			{ "Message Type", "saphdb.segment.messagetype", FT_INT8, BASE_DEC, VALS(saphdb_segment_messagetype_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_commit,
			{ "Commit", "saphdb.segment.commit", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_commandoptions,
			{ "Command Options", "saphdb.segment.commandoptions", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_functioncode,
			{ "Function Code", "saphdb.segment.functioncode", FT_INT16, BASE_DEC, VALS(saphdb_segment_functioncode_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_segment_reserved,
			{ "Reserved", "saphdb.segment.reserved", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* Segment Buffer items */
		{ &hf_saphdb_segment_buffer,
			{ "Segment Buffer", "saphdb.segment.buffer", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* Part items */
		{ &hf_saphdb_part,
			{ "Part", "saphdb.segment.part", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_partkind,
			{ "Part Kind", "saphdb.segment.part.partkind", FT_INT8, BASE_DEC, VALS(saphdb_part_partkind_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_partattributes,
			{ "Part Attributes", "saphdb.segment.part.partattributes", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_argumentcount,
			{ "Argument Count", "saphdb.segment.part.argumentcount", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_bigargumentcount,
			{ "Big Argument Count", "saphdb.segment.part.bigargumentcount", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_bufferlength,
			{ "Buffer Length", "saphdb.segment.part.bufferlength", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_buffersize,
			{ "Buffer Size", "saphdb.segment.part.buffersize", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},

		/* Part Buffer items */
		{ &hf_saphdb_part_buffer,
			{ "Part Buffer", "saphdb.segment.part.buffer", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_statement_id,
			{ "Statement ID", "saphdb.segment.part.statement_id", FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_rows_affected,
			{ "Rows Affected", "saphdb.segment.part.rows_affected", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_resultset_id,
			{ "Resultset ID", "saphdb.segment.part.resultset_id", FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_table_location_volume,
			{ "Table Location Volume ID", "saphdb.segment.part.table_location.volume_id", FT_UINT24, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_table_location_site,
			{ "Table Location Site ID", "saphdb.segment.part.table_location.site_id", FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_fetch_size,
			{ "Fetch Size", "saphdb.segment.part.fetch_size", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_locator_id,
			{ "LOB Locator ID", "saphdb.segment.part.lob.locator_id", FT_UINT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_table_lob_prefix,
			{ "Table Parameter LOB Reply Prefix", "saphdb.segment.part.table_lob.prefix", FT_UINT32, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_table_parameter_index,
			{ "Table Parameter Index", "saphdb.segment.part.table_parameter.index", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_offset,
			{ "LOB Offset", "saphdb.segment.part.lob.offset", FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_chunk_size,
			{ "LOB Chunk Size", "saphdb.segment.part.lob.chunk_size", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_options,
			{ "LOB Options", "saphdb.segment.part.lob.options", FT_UINT8, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_data_length,
			{ "LOB Data Length", "saphdb.segment.part.lob.data_length", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_data,
			{ "LOB Data", "saphdb.segment.part.lob.data", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_find_offset,
			{ "Find LOB Offset", "saphdb.segment.part.find_lob.offset", FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_find_pattern_length,
			{ "Find LOB Pattern Length", "saphdb.segment.part.find_lob.pattern_length", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_find_pattern,
			{ "Find LOB Pattern", "saphdb.segment.part.find_lob.pattern", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_lob_position,
			{ "LOB Position", "saphdb.segment.part.lob.position", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_clientinfo_key,
			{ "ClientInfo Key (CESU-8)", "saphdb.segment.part.clientinfo.key", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_clientinfo_value,
			{ "ClientInfo Value (CESU-8)", "saphdb.segment.part.clientinfo.value", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_options,
			{ "Metadata Options", "saphdb.segment.part.metadata.options", FT_UINT8, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_type,
			{ "Metadata Type", "saphdb.segment.part.metadata.type", FT_UINT8, BASE_DEC, VALS(saphdb_part_type_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_mode,
			{ "Parameter Mode", "saphdb.segment.part.metadata.mode", FT_UINT8, BASE_HEX, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_precision,
			{ "Metadata Precision", "saphdb.segment.part.metadata.precision", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_scale,
			{ "Metadata Scale", "saphdb.segment.part.metadata.scale", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_name_offset,
			{ "Metadata Name Offset", "saphdb.segment.part.metadata.name_offset", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_metadata_names,
			{ "Metadata Names (CESU-8)", "saphdb.segment.part.metadata.names", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row,
			{ "Row", "saphdb.segment.part.row", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_type,
			{ "Row Type", "saphdb.segment.part.row.type", FT_UINT8, BASE_DEC, VALS(saphdb_part_type_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_null,
			{ "Row Null", "saphdb.segment.part.row.null", FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_integer,
			{ "Row Integer", "saphdb.segment.part.row.integer", FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_boolean,
			{ "Row Boolean", "saphdb.segment.part.row.boolean", FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_float,
			{ "Row Float", "saphdb.segment.part.row.float", FT_FLOAT, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_double,
			{ "Row Double", "saphdb.segment.part.row.double", FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_bytes,
				{ "Row Bytes", "saphdb.segment.part.row.bytes", FT_BYTES, BASE_NONE, NULL, 0x0, "CESU-8 for unencrypted text", HFILL }},
		{ &hf_saphdb_part_row_decimal,
			{ "Row Fixed Decimal", "saphdb.segment.part.row.decimal", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_time,
			{ "Row Time", "saphdb.segment.part.row.time", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_date,
			{ "Row Date", "saphdb.segment.part.row.date", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_row_timestamp,
			{ "Row Timestamp", "saphdb.segment.part.row.timestamp", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* Part Buffer Option Part Data items */
		{ &hf_saphdb_part_option_argcount,
			{ "Argument Row Count", "saphdb.segment.part.option.argcount", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_name,
			{ "Option Name", "saphdb.segment.part.option.name", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_type,
			{ "Option Type", "saphdb.segment.part.option.type", FT_INT8, BASE_DEC, VALS(saphdb_part_type_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_length,
			{ "Option Length", "saphdb.segment.part.option.length", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value,
			{ "Option Value", "saphdb.segment.part.option.value", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_bool,
			{ "Option Value", "saphdb.segment.part.option.value.bool", FT_BOOLEAN, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_byte,
			{ "Option Value", "saphdb.segment.part.option.value.byte", FT_INT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_short,
			{ "Option Value", "saphdb.segment.part.option.value.short", FT_INT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_int,
			{ "Option Value", "saphdb.segment.part.option.value.int", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_bigint,
			{ "Option Value", "saphdb.segment.part.option.value.bigint", FT_INT64, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_string,
			{ "Option Value", "saphdb.segment.part.option.value.string", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_option_value_double,
			{ "Option Value", "saphdb.segment.part.option.value.double", FT_DOUBLE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_session_cookie,
			{ "Session Cookie", "saphdb.segment.part.session_cookie", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* SAP HDB Part Buffer COMMAND items */
		{ &hf_saphdb_part_command,
			{ "Command", "saphdb.segment.part.command", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* SAP HDB Part Buffer ERROR items */
		{ &hf_saphdb_part_error_code,
			{ "Error Code", "saphdb.segment.part.error.code", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_error_position,
			{ "Error Position", "saphdb.segment.part.error.position", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_error_text_length,
			{ "Error Text Length", "saphdb.segment.part.error.text_length", FT_INT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_error_level,
			{ "Error Level", "saphdb.segment.part.error.level", FT_INT8, BASE_DEC, VALS(saphdb_error_level_vals), 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_error_sqlstate,
			{ "SQL State", "saphdb.segment.part.error.sqlstate", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_error_text,
			{ "Error Text", "saphdb.segment.part.error.text", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* Part Buffer AUTHENTICATION items */
		{ &hf_saphdb_part_authentication_field_count,
			{ "Field Count", "saphdb.segment.part.authentication.fieldcount", FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_field_length,
		{ "Field Length", "saphdb.segment.part.authentication.fieldlength", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_field_value,
			{ "Field Value", "saphdb.segment.part.authentication.fieldvalue", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_jwt,
			{ "JWT", "saphdb.segment.part.authentication.jwt", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_saml,
			{ "SAML Bearer Assertion", "saphdb.segment.part.authentication.saml", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_saplogon_ticket,
			{ "SAPLogon Ticket", "saphdb.segment.part.authentication.saplogon_ticket", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_session_cookie,
			{ "SessionCookie Authentication Value", "saphdb.segment.part.authentication.session_cookie", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_saphdb_part_authentication_issued_cookie,
			{ "Issued Session Cookie", "saphdb.segment.part.authentication.issued_cookie", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		/* SAP HDB Part Buffer CLIENTID items */
		{ &hf_saphdb_part_clientid,
			{ "Client ID", "saphdb.segment.part.clientid", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},

	};

	/* Setup protocol subtree array */
	static int *ett[] = {
		&ett_saphdb
	};

	/* Register the expert info */
	static ei_register_info ei[] = {
		{ &ei_saphdb_compressed_failed, { "saphdb.compressed", PI_MALFORMED, PI_ERROR, "HDB LZ4 decompression failed", EXPFILL }},
		{ &ei_saphdb_compression_unavailable, { "saphdb.compressed.unavailable", PI_UNDECODED, PI_WARN, "HDB LZ4 decompression is unavailable in this build", EXPFILL }},
		{ &ei_saphdb_option_part_unknown, { "saphdb.segment.part.option.unknown", PI_UNDECODED, PI_WARN, "The Option Part has a unknown type that is not dissected", EXPFILL }},
		{ &ei_saphdb_segments_incorrect_order, { "saphdb.segment.segmentno.invalid", PI_MALFORMED, PI_ERROR, "The segments are in incorrect order or are invalid", EXPFILL }},
		{ &ei_saphdb_segments_number_incorrect, { "saphdb.noofsegm.invalid", PI_MALFORMED, PI_ERROR, "The number of segments is incorrect", EXPFILL }},
		{ &ei_saphdb_segment_length, { "saphdb.segment.segmentlength.invalid", PI_MALFORMED, PI_ERROR, "The segment length is incorrect", EXPFILL }},
		{ &ei_saphdb_buffer_length, { "saphdb.segment.part.bufferlength.invalid", PI_MALFORMED, PI_ERROR, "The part buffer length is incorrect", EXPFILL }},
		{ &ei_saphdb_parts_number_incorrect, { "saphdb.segment.noofparts.invalid", PI_MALFORMED, PI_ERROR, "The number of parts is incorrect", EXPFILL }},
		{ &ei_saphdb_varpartlength_incorrect, { "saphdb.varpartlength.invalid", PI_MALFORMED, PI_ERROR, "The length is incorrect", EXPFILL }},
		{ &ei_saphdb_authentication_field_length, { "saphdb.segment.part.authentication.field.length.invalid", PI_MALFORMED, PI_WARN, "The authentication field length is incorrect", EXPFILL }},
	};

	module_t *saphdb_module;
	expert_module_t* saphdb_expert;

	/* Register the protocol */
	proto_saphdb = proto_register_protocol("SAP HANA SQL Command Network Protocol", "SAPHDB", "saphdb");

	saphdb_expert = expert_register_protocol(proto_saphdb);
	expert_register_field_array(saphdb_expert, ei, array_length(ei));

	saphdb_handle = register_dissector("saphdb", dissect_saphdb, proto_saphdb);

	proto_register_field_array(proto_saphdb, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));
	credentials_tap = register_tap("credentials");

	/* Register the preferences */
	saphdb_module = prefs_register_protocol(proto_saphdb, proto_reg_handoff_saphdb);

	range_convert_str(wmem_epan_scope(), &global_saphdb_port_range, SAPHDB_PORT_RANGE, MAX_TCP_PORT);
	prefs_register_range_preference(saphdb_module, "tcp_ports", "SAP HANA SQL Command Network Protocol port numbers", "Port numbers used for SAP HANA SQL Command Network Protocol (default " SAPHDB_PORT_RANGE ")", &global_saphdb_port_range, MAX_TCP_PORT);

	prefs_register_bool_preference(saphdb_module, "highlight_unknown_items", "Highlight unknown SAP HANA HDB items", "Whether the SAP HANA HDB Protocol dissector should highlight unknown items (might be noise and generate a lot of expert warnings)", &global_saphdb_highlight_items);

}

/**
 * Helpers for dealing with the port range
 */
static void range_delete_callback (uint32_t port, void *ptr _U_)
{
	dissector_delete_uint("tcp.port", port, saphdb_handle);
}
static void range_add_callback (uint32_t port, void *ptr _U_)
{
	dissector_add_uint("tcp.port", port, saphdb_handle);
}

/**
 * Register Hand off for the SAP HDB Protocol
 */
void
proto_reg_handoff_saphdb(void)
{
	static bool initialized = false;
	static range_t *saphdb_port_range;

	if (!initialized) {
		saphdb_handle = create_dissector_handle(dissect_saphdb, proto_saphdb);
		saphdb_handle_tls = register_dissector_with_description("saphdb_tls", "SAPHDB over TLS", dissect_saphdb, proto_saphdb);
		initialized = true;
	} else {
		range_foreach(saphdb_port_range, range_delete_callback, NULL);
		wmem_free(wmem_epan_scope(), saphdb_port_range);
	}

	saphdb_port_range = range_copy(wmem_epan_scope(), global_saphdb_port_range);
	range_foreach(saphdb_port_range, range_add_callback, NULL);
	ssl_dissector_add(0, saphdb_handle_tls);

	gssapi_handle = find_dissector_add_dependency("gssapi", proto_saphdb);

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
