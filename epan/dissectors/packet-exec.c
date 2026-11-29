/* packet-exec.c
 * Routines for exec (rexec) dissection
 * Copyright 2006, Stephen Fisher (see AUTHORS file)
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * Based on BSD rexecd code/man page and parts of packet-rlogin.c
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/conversation.h>
#include <epan/prefs.h>
#include <epan/proto_data.h>
#include <wsutil/str_util.h>

/* The exec protocol uses TCP port 512 per its IANA assignment */
#define EXEC_PORT 512

/* Variables for our preferences */
static bool preference_info_show_username = true;
static bool preference_info_show_command;

void proto_register_exec(void);
void proto_reg_handoff_exec(void);

/* Initialize the protocol and registered fields */
static int proto_exec;

static int hf_exec_stderr_port;
static int hf_exec_username;
static int hf_exec_password;
static int hf_exec_command;
static int hf_exec_client_server_data;
static int hf_exec_server_client_data;

/* Initialize the subtree pointers */
static int ett_exec;

#define EXEC_STDERR_PORT_LEN 5
#define EXEC_USERNAME_LEN 16
#define EXEC_PASSWORD_LEN 16
#define EXEC_COMMAND_LEN 256 /* Longer depending on server operating system? */

/* Initialize the structure that will be tied to each conversation.
 * This is used to display the username and/or command in the INFO column of
 * each packet of the conversation. */

typedef enum {
	NONE,
	WAIT_FOR_STDERR_PORT,
	WAIT_FOR_USERNAME,
	WAIT_FOR_PASSWORD,
	WAIT_FOR_COMMAND,
	WAIT_FOR_DATA
} exec_session_state_t;


/* Per conversation: where we are in the session, as left by the frames
 * dissected so far (updated on the first pass only). */
typedef struct {
	exec_session_state_t state;
	char *username;
	char *command;
} exec_hash_entry_t;

/* Per frame: what a later pass needs to dissect the frame the same way. */
typedef struct {
	exec_session_state_t state_in;	/* state when the frame started */
	char *username;			/* known after this frame */
	char *command;
} exec_frame_data_t;


static int
dissect_exec(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void* data _U_)
{
	/* Set up structures needed to add the protocol subtree and manage it */
	proto_item *ti;
	proto_tree *exec_tree=NULL;

	/* Variables for extracting and displaying data from the packet */
	const char *field_stringz; /* Temporary storage for each field we extract */

	unsigned length;
	unsigned offset = 0;
	conversation_t *conversation;
	exec_hash_entry_t *hash_info;
	exec_frame_data_t *exec_fd;
	exec_session_state_t state;
	char *username, *command;
	bool first_pass = false;

	conversation = find_or_create_conversation(pinfo);

	/* Retrieve information from conversation
	 * or add it if it isn't there yet
	 */
	hash_info = (exec_hash_entry_t *)conversation_get_proto_data(conversation, proto_exec);
	if(!hash_info){
		hash_info = wmem_new(wmem_file_scope(), exec_hash_entry_t);

		hash_info->state = WAIT_FOR_STDERR_PORT; /* The first field we'll see */

		/* Start with empty username and command strings */
		hash_info->username=NULL;
		hash_info->command=NULL;

		conversation_add_proto_data(conversation, proto_exec, hash_info);
	}

	/* The conversation state changes on the first pass only. Keep what
	 * this frame started with and what it learned per frame, so that
	 * later passes, in any order, decode it the same way. */
	exec_fd = (exec_frame_data_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_exec, 0);
	if(!exec_fd){
		exec_fd = wmem_new0(wmem_file_scope(), exec_frame_data_t);
		exec_fd->state_in = hash_info->state;
		exec_fd->username = hash_info->username;
		exec_fd->command = hash_info->command;
		p_add_proto_data(wmem_file_scope(), pinfo, proto_exec, 0, exec_fd);
		first_pass = true;
	}
	state = exec_fd->state_in;
	username = exec_fd->username;
	command = exec_fd->command;

	col_set_str(pinfo->cinfo, COL_PROTOCOL, "EXEC");

	/* First, clear the info column */
	col_clear(pinfo->cinfo, COL_INFO);

	/* create display subtree for the protocol */
	ti = proto_tree_add_item(tree, proto_exec, tvb, 0, -1, ENC_NA);
	exec_tree = proto_item_add_subtree(ti, ett_exec);

	/* If this packet doesn't end with a null terminated string,
	 * then it must be session data only and we can skip looking
	 * for the other fields.
	 */
	if(tvb_get_uint8(tvb, tvb_captured_length(tvb)-1) != '\0'){
		state = WAIT_FOR_DATA;
	}

	if(state == WAIT_FOR_STDERR_PORT
	&& tvb_reported_length_remaining(tvb, offset)){
		field_stringz = (char*)tvb_get_stringz_enc(pinfo->pool, tvb, offset, &length, ENC_ASCII);

		/* Check if this looks like the stderr_port field.
		 * It is optional, so it may only be 1 character long
		 * (the NULL)
		 */
		if(length == 1 || (isdigit_string(field_stringz)
		&& length <= EXEC_STDERR_PORT_LEN)){
			proto_tree_add_string(exec_tree, hf_exec_stderr_port, tvb, offset, length, field_stringz);
			 /* Next field we need */
			state = WAIT_FOR_USERNAME;

			/* Used if the next field is in the same packet */
			offset += length;
		} else {
			/* Since the data doesn't match this field, it must be data only.
			 * Do not consume it, so that it is shown as data below. */
			state = WAIT_FOR_DATA;
		}
	}


	if(state == WAIT_FOR_USERNAME
	&& tvb_reported_length_remaining(tvb, offset)){
		field_stringz = (char*)tvb_get_stringz_enc(pinfo->pool, tvb, offset, &length, ENC_ASCII);

		/* Check if this looks like the username field */
		if(length != 1 && length <= EXEC_USERNAME_LEN
		&& isprint_string(field_stringz)){
			proto_tree_add_string(exec_tree, hf_exec_username, tvb, offset, length, field_stringz);

			/* Store the username so we can display it in the
			 * info column of the entire conversation
			 */
			if(!username){
				username=wmem_strdup(wmem_file_scope(), field_stringz);
			}

			 /* Next field we need */
			state = WAIT_FOR_PASSWORD;

			/* Used if the next field is in the same packet */
			offset += length;
		} else {
			/* Since the data doesn't match this field, it must be data only.
			 * Do not consume it, so that it is shown as data below. */
			state = WAIT_FOR_DATA;
		}
	}


	if(state == WAIT_FOR_PASSWORD
	&& tvb_reported_length_remaining(tvb, offset)){
		field_stringz = (char*)tvb_get_stringz_enc(pinfo->pool, tvb, offset, &length, ENC_ASCII);

		/* Check if this looks like the password field */
		if(length != 1 && length <= EXEC_PASSWORD_LEN
		&& isprint_string(field_stringz)){
			proto_tree_add_string(exec_tree, hf_exec_password, tvb, offset, length, field_stringz);
		}

		/* Used if the next field is in the same packet */
		offset += length;
		 /* Next field we are looking for */
		state = WAIT_FOR_COMMAND;
	}


	if(state == WAIT_FOR_COMMAND
	&& tvb_reported_length_remaining(tvb, offset)){
		field_stringz = (char*)tvb_get_stringz_enc(pinfo->pool, tvb, offset, &length, ENC_ASCII);

		/* Check if this looks like the command field */
		if(length != 1 && length <= EXEC_COMMAND_LEN
		&& isprint_string(field_stringz)){
			proto_tree_add_string(exec_tree, hf_exec_command, tvb, offset, length, field_stringz);

			/* Store the command so we can display it in the
			 * info column of the entire conversation
			 */
			if(!command){
				command=wmem_strdup(wmem_file_scope(), field_stringz);
			}

		} else {
			/* Since the data doesn't match this field, it must be data only */
			state = WAIT_FOR_DATA;
		}
	}


	/* Build the info column after this packet's fields have been parsed,
	 * so that the result does not depend on the pass. */
	/*username */
	if(username && preference_info_show_username == true){
		col_append_fstr(pinfo->cinfo, COL_INFO, "Username:%s ", username);
	}

	/* Command */
	if(command && preference_info_show_command == true){
		col_append_fstr(pinfo->cinfo, COL_INFO, "Command:%s ", command);
	}

	if(state == WAIT_FOR_DATA
	&& tvb_reported_length_remaining(tvb, offset)){
		if(pinfo->destport == EXEC_PORT){
			/* Packet going to the server */
			/* offset = 0 since the whole packet is data */
			proto_tree_add_item(exec_tree, hf_exec_client_server_data, tvb, 0, -1, ENC_NA);

			col_append_str(pinfo->cinfo, COL_INFO, "Client -> Server data");
		} else {
			/* This packet must be going back to the client */
			/* offset = 0 since the whole packet is data */
			proto_tree_add_item(exec_tree, hf_exec_server_client_data, tvb, 0, -1, ENC_NA);

			col_append_str(pinfo->cinfo, COL_INFO, "Server -> Client Data");
		}
	}

	/* We haven't seen all of the fields yet */
	if(state < WAIT_FOR_DATA){
		col_set_str(pinfo->cinfo, COL_INFO, "Session Establishment");
	}

	if(first_pass){
		/* Remember what this frame learned, for the later frames and passes */
		exec_fd->username = username;
		exec_fd->command = command;
		hash_info->state = state;
		hash_info->username = username;
		hash_info->command = command;
	}
	return tvb_captured_length(tvb);
}

void
proto_register_exec(void)
{
	static hf_register_info hf[] =
	{
	{ &hf_exec_stderr_port, { "Stderr port (optional)", "exec.stderr_port",
		FT_STRINGZ, BASE_NONE, NULL, 0,
		"Client port that is listening for stderr stream from server", HFILL } },

	{ &hf_exec_username, { "Client username", "exec.username",
		FT_STRINGZ, BASE_NONE, NULL, 0,
		"Username client uses to log in to the server.", HFILL } },

	{ &hf_exec_password, { "Client password", "exec.password",
		FT_STRINGZ, BASE_NONE, NULL, 0,
		"Password client uses to log in to the server.", HFILL } },

	{ &hf_exec_command, { "Command to execute", "exec.command",
		FT_STRINGZ, BASE_NONE, NULL, 0,
		"Command client is requesting the server to run.", HFILL } },

	{ &hf_exec_client_server_data, { "Client -> Server Data", "exec.client_server_data",
		FT_BYTES, BASE_NONE, NULL, 0,
		NULL, HFILL } },

	{ &hf_exec_server_client_data, { "Server -> Client Data", "exec.server_client_data",
		FT_BYTES, BASE_NONE, NULL, 0,
		NULL, HFILL } },

	};

	static int *ett[] =
	{
		&ett_exec
	};

	module_t *exec_module;

	/* Register the protocol name and description */
	proto_exec = proto_register_protocol("Remote Process Execution", "EXEC", "exec");

	/* Register the dissector function */
	register_dissector("exec", dissect_exec, proto_exec);

	/* Required function calls to register the header fields and subtrees used */
	proto_register_field_array(proto_exec, hf, array_length(hf));
	proto_register_subtree_array(ett, array_length(ett));

	/* Register preferences module */
	exec_module = prefs_register_protocol(proto_exec, NULL);

	/* Register our preferences */
	prefs_register_bool_preference(exec_module, "info_show_username",
		 "Show username in info column",
		 "Controls the display of the session's username in the info column.  This is only displayed if the packet containing it was seen during this capture session.", &preference_info_show_username);

	prefs_register_bool_preference(exec_module, "info_show_command",
		 "Show command in info column",
		 "Controls the display of the command being run on the server by this session in the info column.  This is only displayed if the packet containing it was seen during this capture session.", &preference_info_show_command);
}


/* Entry function */
void
proto_reg_handoff_exec(void)
{
	dissector_add_uint_with_preference("tcp.port", EXEC_PORT, find_dissector("exec"));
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
