/* ssh-base.c
 * ssh-base has base utility functions to connect to hosts via ssh
 *
 * Copyright 2016, Dario Lombardo
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN LOG_DOMAIN_EXTCAP

#ifdef __APPLE__
// Needed for memset_s on macOS
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#include "ssh-base.h"

#include <extcap/extcap-base.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>
#ifndef _WIN32
#include <poll.h>
#endif
#include <libssh/callbacks.h>
#include <ws_attributes.h>
#include <wsutil/file_util.h>
#include <wsutil/wslog.h>

#include <wsutil/socket.h>

#ifdef _WIN32
#include <wsutil/win32-utils.h>
#endif

/*
 * The unreleased 0.11.0 version of libssh has the ability to
 * add algorithms to the default supported list by prepending
 * "+" to the configuration list. For older versions, we have
 * to specify all the algorithms we want, but as long as at
 * least one succeeds the command won't fail. (That means that
 * it's possible that we won't actually add support for SHA-1,
 * say if it's running on a system in FIPS mode. We could parse
 * the returned list to check.)
 */
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0,11,0)
#define HOSTKEYS_SHA1 "+ssh-rsa"
#define KEY_EXCHANGE_SHA1 "+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1"
#define HMAC_SHA1 "+hmac-sha1-etm@openssh.com,hmac-sha1"
#else
#define HOSTKEYS_SHA1 \
	"ssh-ed25519," \
	"ecdsa-sha2-nistp521," \
	"ecdsa-sha2-nistp384," \
	"ecdsa-sha2-nistp256," \
	"sk-ssh-ed25519@openssh.com," \
	"sk-ecdsa-sha2-nistp256@openssh.com," \
	"rsa-sha2-512," \
	"rsa-sha2-256," \
	"ssh-rsa"
#define KEY_EXCHANGE_SHA1 \
	"curve25519-sha256,curve25519-sha256@libssh.org," \
	"ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521," \
	"diffie-hellman-group18-sha512,diffie-hellman-group16-sha512," \
	"diffie-hellman-group-exchange-sha256," \
	"diffie-hellman-group14-sha256," \
	"diffie-hellman-group-exchange-sha1," \
	"diffie-hellman-group14-sha1,diffie-hellman-group1-sha1"
#define HMAC_SHA1 \
	"hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com," \
	"hmac-sha2-256,hmac-sha2-512," \
	"hmac-sha1-etm@openssh.com,hmac-sha1"
#endif

/* The maximum SSH channel packet size that libssh and OpenSSH use. */
#define SSH_READ_BLOCK_SIZE 32768
/* How much of the remote command's stderr to keep for reporting. */
#define SSH_STDERR_RETAIN_SIZE 4096
/* Timeout for polling the SSH session, so the read loop notices if
 * extcap_end_application is set without the graceful shutdown socket. */
#define SSH_POLL_TIMEOUT_MS 30000

static void extcap_log(int priority, const char *function, const char *buffer, void *userdata _U_)
{
	enum ws_log_level level = LOG_LEVEL_DEBUG;
	switch (priority) {
	case SSH_LOG_TRACE:
		level = LOG_LEVEL_NOISY;
		break;
	case SSH_LOG_DEBUG:
		level = LOG_LEVEL_DEBUG;
		break;
	case SSH_LOG_INFO:
		level = LOG_LEVEL_INFO;
		break;
	case SSH_LOG_WARN:
	default:
	/* Prior to 0.11.0 libssh prints far too much at SSH_LOG_WARN,
	 * including merely informational messages.
	 * Lower them to LOG_LEVEL_INFO, which won't get shown in the GUI
	 * and aren't shown by default. (Anything INFO and below goes to
	 * stdout due to ws_log_console_writer_set_use_stdout in extcap-base.c)
	 * After the following commit libssh only uses LOG_LEVEL_WARN for
	 * serious issues:
	 * https://gitlab.com/libssh/libssh-mirror/-/commit/657d9143d121dfff74f5a63f734d0096c7f37194
	 *
	 * In 0.11.4 libssh added a common "ssh_strict_fopen" function that
	 * is used to open various configuration files. Unfortunately, it
	 * issues SSH_LOG_WARN (aka RARE) level logs for any errors, including
	 * a file not existing. Some files, like known_hosts, are optional
	 * and so it's harmless if they're missing. This was fixed in 0.12.1[1],
	 * but before then we downgrade just the WARN level log messages from
	 * ssh_strict_open. Since we only downgrade messages from one function,
	 * and all the logs in that function are low level in 0.12.1 and later,
	 * we can lower them even more than the WARN mesages pre 0.11.0, which
	 * were changed to a wider variety of levels upstream. We don't lower
	 * all the way to NOISY because the same change added a WARN in the
	 * parent function for problems opening files recursively included by
	 * a main config file. Also see #21051.
	 *
	 * 1 - https://gitlab.com/libssh/libssh-mirror/-/commit/a7fd80795e21b8c894b54409496ea6b569f7f4a3
	 */
#if LIBSSH_VERSION_INT < SSH_VERSION_INT(0,11,0)
		level = LOG_LEVEL_INFO;
#elif LIBSSH_VERSION_INT < SSH_VERSION_INT(0,13,0)
		if (strncmp(function, "ssh_strict_fopen", strlen("ssh_strict_fopen")) == 0) {
			level = LOG_LEVEL_DEBUG;
		} else {
			level = LOG_LEVEL_WARNING;
		}
#else
		level = LOG_LEVEL_WARNING;
#endif
		break;
	}
	/* We might have altered the level above, so we have to check the level. */
	ws_log_full("libssh", level, NULL, 0, function, "%s", buffer);
}

void ssh_base_list_config(unsigned *count)
{
	unsigned inc = *count;

        // Server tab
	printf("arg {number=%u}{call=--remote-host}{display=Remote SSH server address}"
		"{type=string}{tooltip=The remote SSH host. It can be both "
		"an IP address or a hostname}{required=true}{group=Server}\n", inc++);
	printf("arg {number=%u}{call=--remote-port}{display=Remote SSH server port}"
		"{type=unsigned}{default=22}{tooltip=The remote SSH host port (1-65535)}"
		"{range=1,65535}{group=Server}\n", inc++);

	// Authentication tab
	printf("arg {number=%u}{call=--remote-username}{display=Remote SSH server username}"
		"{type=string}{tooltip=The remote SSH username. If not provided, "
		"the current user will be used}{group=Authentication}\n", inc++);
	printf("arg {number=%u}{call=--remote-password}{display=Remote SSH server password}"
		"{type=password}{tooltip=The SSH password, used when other methods (SSH agent "
		"or key files) are unavailable.}{group=Authentication}\n", inc++);
	printf("arg {number=%u}{call=--sshkey}{display=Path to SSH private key}"
		"{type=fileselect}{tooltip=The path on the local filesystem of the private SSH key (OpenSSH format)}"
		"{mustexist=true}{group=Authentication}\n", inc++);
	printf("arg {number=%u}{call=--sshkey-passphrase}{display=SSH key passphrase}"
		"{type=password}{tooltip=Passphrase to unlock the SSH private key}{group=Authentication}\n",
		inc++);
	printf("arg {number=%u}{call=--proxycommand}{display=ProxyCommand}"
		"{type=string}{tooltip=The command to use as proxy for the SSH connection}"
		"{group=Authentication}\n", inc++);
	printf("arg {number=%u}{call=--update-known-hosts}{display=Update known hosts}"
		"{type=boolflag}{tooltip=Update user known hosts file if host key is unknown}{group=Authentication}"
		"\n", inc++);
	printf("arg {number=%u}{call=--ssh-sha1}{display=Support SHA-1 keys (deprecated)}"
		"{type=boolflag}{tooltip=Support keys and key exchange algorithms using SHA-1 (deprecated)}{group=Authentication}"
		"\n", inc++);
	*count = inc;
}

void ssh_base_add_help_options(extcap_parameters *extcap_conf)
{
	extcap_help_add_option(extcap_conf, "--remote-host <host>", "the remote SSH host");
	extcap_help_add_option(extcap_conf, "--remote-port <port>", "the remote SSH port");
	extcap_help_add_option(extcap_conf, "--remote-username <username>", "the remote SSH username");
	extcap_help_add_option(extcap_conf, "--remote-password <password>", "the remote SSH password. If not specified, ssh-agent and ssh-key are used");
	extcap_help_add_option(extcap_conf, "--sshkey <private key path>", "the path of the SSH key (OpenSSH format)");
	extcap_help_add_option(extcap_conf, "--sshkey-passphrase <private key passphrase>", "the passphrase to unlock private SSH key");
	extcap_help_add_option(extcap_conf, "--proxycommand <proxy command>", "the command to use as proxy for the SSH connection");
	extcap_help_add_option(extcap_conf, "--ssh-sha1", "support keys and key exchange using SHA-1 (deprecated)");
	extcap_help_add_option(extcap_conf, "--update-known-hosts", "update user known hosts file if host key unknown");
}

void add_libssh_info(extcap_parameters * extcap_conf)
{
	extcap_base_set_compiled_with(extcap_conf, "libssh version %s", SSH_STRINGIFY(LIBSSH_VERSION));
	extcap_base_set_running_with(extcap_conf, "libssh version %s", ssh_version(0));
}

static bool
verify_ssh_hostkey(ssh_session sshs, const ssh_params_t *ssh_params, char** err_info)
{
	ssh_key srv_pubkey = NULL;
	unsigned char *hash = NULL;
	char *fingerprint = NULL;
	size_t hlen;
	int rc;

#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0,12,2)
	/* If GSS-API key exchange was used, the server identity was already
	 * verified via the MIC. Servers in that scenario often don't send
	 * their host key, or change it frequently, so libssh recommends
	 * not performing verification here. */
	if (ssh_session_kex_is_gss(sshs)) {
		return true;
	}
#endif

	if (ssh_get_server_publickey(sshs, &srv_pubkey) != SSH_OK) {
		return false;
	}

	rc = ssh_get_publickey_hash(srv_pubkey, SSH_PUBLICKEY_HASH_SHA256, &hash, &hlen);
	ssh_key_free(srv_pubkey);

	if (rc != SSH_OK) {
		return false;
	}
	/* We require libssh 0.8.5, so we have ssh_session_is_known_server() */
	int state = ssh_session_is_known_server(sshs);

	switch (state) {
	case SSH_KNOWN_HOSTS_OK:
		ssh_clean_pubkey_hash(&hash);
		return true;
	case SSH_KNOWN_HOSTS_CHANGED:
		fingerprint = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hlen);
		*err_info = ws_strdup_printf("SSH host key verification failed: server host key changed to %s", fingerprint);
		ssh_string_free_char(fingerprint);
		break;
	case SSH_KNOWN_HOSTS_OTHER:
		*err_info = g_strdup("SSH host key verification failed: host key type differs from known_hosts");
		break;
	case SSH_KNOWN_HOSTS_NOT_FOUND:
		// No known hosts file available. libssh can create one.
	case SSH_KNOWN_HOSTS_UNKNOWN:
		fingerprint = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hlen);
		if (ssh_params->update_known_hosts) {
			if (ssh_session_update_known_hosts(sshs) == SSH_OK) {
				ws_log(LOG_DOMAIN_CAPCHILD, LOG_LEVEL_MESSAGE,
					"Added %s to user known_hosts with key %s",
					ssh_params->host, fingerprint);
				ssh_string_free_char(fingerprint);
				ssh_clean_pubkey_hash(&hash);
				return true;
			} else {
				*err_info = ws_strdup_printf("Adding SSH host key %s to known_hosts failed: %s", fingerprint, ssh_get_error(sshs));
			}
		} else {
			*err_info = ws_strdup_printf("SSH host key verification failed: server is not in known_hosts. Rerun with the \"update-known-hosts\" option to add %s to the user known_hosts files with key %s", ssh_params->host, fingerprint);
		}
		ssh_string_free_char(fingerprint);
		break;
	case SSH_KNOWN_HOSTS_ERROR:
	default:
		*err_info = ws_strdup_printf("SSH host key verification failed: %s", ssh_get_error(sshs));
		break;
	}

	ssh_clean_pubkey_hash(&hash);
	return false;
}

ssh_session create_ssh_connection(const ssh_params_t* ssh_params, char** err_info)
{
	ssh_session sshs;
	char* username = NULL;
	unsigned port;

	/* Open session and set options */
	sshs = ssh_new();
	if (sshs == NULL) {
		*err_info = g_strdup("Can't create ssh session");
		return NULL;
	}

	if (!ssh_params->host) {
		*err_info = g_strdup("Hostname needed");
		goto failure;
	}

	ssh_options_set(sshs, SSH_OPTIONS_LOG_VERBOSITY, &ssh_params->debug);
	ssh_set_log_callback(extcap_log);

	if (ssh_options_set(sshs, SSH_OPTIONS_HOST, ssh_params->host)) {
		*err_info = ws_strdup_printf("Can't set the host: %s", ssh_params->host);
		goto failure;
	}

	/* Load the configurations already present in the system configuration file. */
	/* They will be overwritten by the user-provided configurations. */
#ifdef _WIN32
	/* libssh < 0.11.4 tries to read C:\etc\ssh\ssh_config by default
	 * on Windows (i.e., if the second parameter is NULL.), and later
	 * versions try to read from %PROGRAMDATA%\ssh\ssh_config. Neither
	 * of those is a good choice for us, since anyone can create them
	 * if they don't exist. Just look for %HOME%\.ssh\config instead.
	 *
	 * libssh < 0.12.0 treats %d as "%HOME%\.ssh" (or "~/.ssh" on UN*X),
	 * which doesn't match ssh_config(5) or openssh. Fixed in
	 * https://gitlab.com/libssh/libssh-mirror/-/commit/ce0b616bc648e4d510bf8ea20af5572861b412a0
	 * https://gitlab.com/libssh/libssh-mirror/-/work_items/349
	 *
	 * We have to check the runtime version here.
	 */
	const char *user_config;
	if (NULL == ssh_version(SSH_VERSION_INT(0,12,0))) {
		user_config = "%d/config";
	} else {
		user_config = "%d/.ssh/config";
	}
	if (ssh_options_parse_config(sshs, user_config) != 0) {
#else
	if (ssh_options_parse_config(sshs, NULL) != 0) {
#endif
		*err_info = g_strdup("Unable to load the configuration file");
		goto failure;
	}

	if (ssh_params->ssh_sha1) {
		if (ssh_options_set(sshs, SSH_OPTIONS_HOSTKEYS, HOSTKEYS_SHA1)) {
			*err_info = ws_strdup_printf("Can't set host keys to allow SHA-1.");
			goto failure;
		}
		if (ssh_options_set(sshs, SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES, HOSTKEYS_SHA1)) {
			*err_info = ws_strdup_printf("Can't set public key algorithms to allow SSH-RSA (SHA-1).");
			goto failure;
		}
		if (ssh_options_set(sshs, SSH_OPTIONS_KEY_EXCHANGE, KEY_EXCHANGE_SHA1)) {
			*err_info = ws_strdup_printf("Can't set key exchange methods to allow SHA-1.");
			goto failure;
		}
		if (ssh_options_set(sshs, SSH_OPTIONS_HMAC_C_S, HMAC_SHA1)) {
			*err_info = ws_strdup_printf("Can't set MAC client to server algorithms to allow SHA-1.");
			goto failure;
		}
		if (ssh_options_set(sshs, SSH_OPTIONS_HMAC_S_C, HMAC_SHA1)) {
			*err_info = ws_strdup_printf("Can't set MAC server to client algorithms to allow SHA-1.");
			goto failure;
		}
	}

	if (ssh_params->port != 0) {
		port = ssh_params->port;
		if (ssh_options_set(sshs, SSH_OPTIONS_PORT, &port)) {
			*err_info = ws_strdup_printf("Can't set the port: %u", port);
			goto failure;
		}
	}

	if (ssh_params->proxycommand) {
#if defined(_WIN32) && (LIBSSH_VERSION_INT < SSH_VERSION_INT(0,11,0))
		// ProxyCommand isn't supported on Windows:
		// https://gitlab.com/libssh/libssh-mirror/-/issues/75
		// ssh_options_set "succeeds" in setting it, though.
		// On 0.11.0 and later, ssh_connect will fail.
		// Before 0.11.0, libssh silently ignores the option.
		// https://gitlab.com/libssh/libssh-mirror/-/commit/bed4438695df2f4635617fc45f802d782fdd8479
		*err_info = ws_strdup_printf("Can't set the ProxyCommand: %s (libssh does not support proxy commands on Windows.)", ssh_params->proxycommand);
		goto failure;
#endif
		if (ssh_options_set(sshs, SSH_OPTIONS_PROXYCOMMAND, ssh_params->proxycommand)) {
			*err_info = ws_strdup_printf("Can't set the ProxyCommand: %s", ssh_params->proxycommand);
			goto failure;
		}
	}

	if (ssh_params->username) {
		if (ssh_options_set(sshs, SSH_OPTIONS_USER, ssh_params->username)) {
			*err_info = ws_strdup_printf("Can't set the username: %s", ssh_params->username);
			goto failure;
		}
	}

	ssh_options_get(sshs, SSH_OPTIONS_USER, &username);
	ssh_options_get_port(sshs, &port);

	ws_log(LOG_DOMAIN_CAPCHILD, LOG_LEVEL_INFO, "Opening ssh connection to %s@%s:%u", username,
		ssh_params->host, port);

	ssh_string_free_char(username);

	/* Connect to server */
	if (ssh_connect(sshs) != SSH_OK) {
		*err_info = ws_strdup_printf("Connection error: %s", ssh_get_error(sshs));
		goto failure;
	}

	/* Verify the server identity before sending authentication material. */
	if (!verify_ssh_hostkey(sshs, ssh_params, err_info)) {
		ssh_disconnect(sshs);
		goto failure;
	}

	/* If a public key path has been provided, try to authenticate using it */
	if (ssh_params->sshkey_path) {
		ssh_key pkey = ssh_key_new();
		int ret;

		ws_info("Connecting using public key in %s...", ssh_params->sshkey_path);
		ret = ssh_pki_import_privkey_file(ssh_params->sshkey_path, ssh_params->sshkey_passphrase, NULL, NULL, &pkey);

		switch (ret) {

		case SSH_OK:
			if (ssh_userauth_publickey(sshs, NULL, pkey) == SSH_AUTH_SUCCESS) {
				ws_info("done");
				ssh_key_free(pkey);
				return sshs;
			}
			ws_info("failed (%s)", ssh_get_error(sshs));
			break;
		case SSH_EOF:
			ws_warning("Error importing key from %s. File doesn't exist or permission denied.",
				ssh_params->sshkey_path);
			break;
		case SSH_ERROR:
			/* Unfortunately we can't call ssh_get_error() on the
			 * key to determine why import failed.
			 */
			ws_warning("Error importing key from %s. Make sure it is a valid"
				" private key file and any necessary passphrase is configured.",
				ssh_params->sshkey_path);
			break;
		default:
			ws_warning("Unknown error from ssh_pki_import_privkey_file");
		}
		ssh_key_free(pkey);
	}

	/* Workaround: it may happen that libssh closes socket in meantime and any next ssh_ call fails so we should detect it in advance */
	if (ssh_get_fd(sshs) != (socket_t)-1) {
		/* If a password has been provided and all previous attempts failed, try to use it */
		if (ssh_params->password) {
			ws_info("Connecting using password...");
			if (ssh_userauth_password(sshs, ssh_params->username, ssh_params->password) == SSH_AUTH_SUCCESS) {
				ws_info("done");
				return sshs;
			}
			ws_info("failed");
		}
	} else {
		ws_info("ssh connection closed before password authentication");
	}

	/* Workaround: it may happen that libssh closes socket in meantime and any next ssh_ call fails so we should detect it in advance */
	if (ssh_get_fd(sshs) != (socket_t)-1) {
		/* Try to authenticate using standard public key */
		ws_info("Connecting using standard public key...");
		if (ssh_userauth_publickey_auto(sshs, NULL, NULL) == SSH_AUTH_SUCCESS) {
			ws_info("done");
			return sshs;
		}
		ws_info("failed");
	} else {
		ws_info("ssh connection closed before public key authentication");
	}

	*err_info = ws_strdup_printf("Can't find a valid authentication. Disconnecting.");

	/* All authentication failed. Disconnect and return */
	ssh_disconnect(sshs);

failure:
	ssh_free(sshs);
	return NULL;
}

int ssh_channel_printf(ssh_channel channel, const char* fmt, ...)
{
	char* buf;
	va_list arg;
	int ret = EXIT_SUCCESS;

	va_start(arg, fmt);
	buf = ws_strdup_vprintf(fmt, arg);
	ws_debug("%s", buf);
	if (ssh_channel_write(channel, buf, (uint32_t)strlen(buf)) == SSH_ERROR)
		ret = EXIT_FAILURE;
	va_end(arg);
	g_free(buf);

	return ret;
}

static socket_handle_t pipe_fds[2] = {INVALID_SOCKET, INVALID_SOCKET};

static void graceful_shutdown_cb(void)
{
	if (send(pipe_fds[1], "q", 1, 0) == SOCKET_ERROR) {
		ws_warning("failed to write to socket");
	}
}

bool ssh_base_setup_graceful_shutdown(extcap_parameters *extcap_conf _U_)
{
	if (ws_socketpair(SOCK_STREAM, pipe_fds) < 0) {
		ws_warning("socketpair failed");
		pipe_fds[0] = INVALID_SOCKET;
		return false;
	}
#ifdef _WIN32
	unsigned long non_blocking = 1;
	if (SOCKET_ERROR == ioctlsocket(pipe_fds[0], FIONBIO, &non_blocking)) {
		ws_info("Failure setting socket to non-blocking: %s", win32strerror(WSAGetLastError()));
	}
#else
	if (-1 == fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK)) {
		ws_info("Failure setting socket to non-blocking: %s", g_strerror(errno));
	}
#endif
	return extcap_base_register_graceful_shutdown_cb(extcap_conf, graceful_shutdown_cb);
}

/*
 * Keep the most recent bytes of the remote command's stderr, as the end
 * of its diagnostics is more likely to explain a failure than the start.
 */
static void retain_stderr(char *retained, size_t *retained_len, bool *truncated, const char *data, size_t len)
{
	if (len >= SSH_STDERR_RETAIN_SIZE) {
		memcpy(retained, data + len - SSH_STDERR_RETAIN_SIZE, SSH_STDERR_RETAIN_SIZE);
		*truncated = *truncated || *retained_len > 0 || len > SSH_STDERR_RETAIN_SIZE;
		*retained_len = SSH_STDERR_RETAIN_SIZE;
		return;
	}
	if (*retained_len + len > SSH_STDERR_RETAIN_SIZE) {
		size_t drop = *retained_len + len - SSH_STDERR_RETAIN_SIZE;
		memmove(retained, retained + drop, *retained_len - drop);
		*retained_len -= drop;
		*truncated = true;
	}
	memcpy(retained + *retained_len, data, len);
	*retained_len += len;
}

static int shutdown_socket_cb(socket_t fd, int revents, void *userdata)
{
	bool *shutdown_requested = (bool *)userdata;

	/*
	 * Treat a hangup or error as a shutdown request too. The poll()
	 * emulation libssh uses on Windows reports a socket whose peer has
	 * closed with POLLHUP alone.
	 */
	if (revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
		char buf[1];
		if (recv(fd, buf, 1, 0) == SOCKET_ERROR) {
			/* We don't really care if cleaning the socket
			 * fails because we're quitting anyway. */
		}
		*shutdown_requested = true;
	}

	/*
	 * Always return 0. libssh takes a negative value to mean that the
	 * callback removed its fd, and would silently stop polling it.
	 */
	return 0;
}

int ssh_async_loop_read(ssh_session sshs, ssh_channel channel, FILE* fp)
{
	int nbytes;
	int ret = EXIT_SUCCESS;
	/* Too large for the stack. */
	char *buffer = g_malloc(SSH_READ_BLOCK_SIZE);
	char stderr_buf[SSH_STDERR_RETAIN_SIZE];
	size_t stderr_len = 0;
	bool stderr_truncated = false;
	bool shutdown_requested = false;
	bool shutdown_fd_added = false;
	ssh_event event;

	event = ssh_event_new();
	if (event == NULL) {
		ws_warning("Error creating SSH event");
		goto end;
	}

	/*
	 * The event polls the session socket and processes incoming packets
	 * into the channel's buffers. Don't add the session socket with
	 * ssh_event_add_fd() as well; duplicate entries for the same fd can
	 * keep the session from being processed (e.g., on macOS).
	 */
	if (ssh_event_add_session(event, sshs) != SSH_OK) {
		ws_warning("Error adding SSH session to event");
		goto end;
	}

	if (pipe_fds[0] != INVALID_SOCKET) {
		if (ssh_event_add_fd(event, pipe_fds[0], POLLIN, shutdown_socket_cb, &shutdown_requested) != SSH_OK) {
			ws_warning("Error adding graceful shutdown socket to SSH event");
			goto end;
		}
		shutdown_fd_added = true;
	}

	while (true) {
		/*
		 * Drain everything already received before waiting, as data
		 * that libssh has already buffered doesn't make the session
		 * socket readable.
		 */
		while (!shutdown_requested && !extcap_end_application) {
			nbytes = ssh_channel_read_nonblocking(channel, buffer, SSH_READ_BLOCK_SIZE, 0);
			if (nbytes == SSH_ERROR) {
				ws_warning("Error reading from channel");
				goto end;
			}
			if (nbytes <= 0) {
				break;
			}
			if (fwrite(buffer, 1, nbytes, fp) != (unsigned)nbytes) {
				ws_warning("Error writing to fifo");
				ret = EXIT_FAILURE;
				goto end;
			}
		}
		fflush(fp);

		/*
		 * Read stderr as it arrives, as unread data can keep the
		 * remote side from sending more and the channel from closing.
		 */
		while (!shutdown_requested && !extcap_end_application) {
			nbytes = ssh_channel_read_nonblocking(channel, buffer, SSH_READ_BLOCK_SIZE, 1);
			if (nbytes == SSH_ERROR) {
				ws_warning("Error reading stderr from channel");
				goto end;
			}
			if (nbytes <= 0) {
				break;
			}
			retain_stderr(stderr_buf, &stderr_len, &stderr_truncated, buffer, nbytes);
		}

		if (shutdown_requested || extcap_end_application) {
			extcap_end_application = true;
			goto end;
		}

		/*
		 * libssh keeps the channel open while it has unread data, so
		 * this is only true once everything has been read.
		 */
		if (!ssh_channel_is_open(channel) || ssh_channel_is_eof(channel)) {
			break;
		}

		errno = 0;
		switch (ssh_event_dopoll(event, SSH_POLL_TIMEOUT_MS)) {
		case SSH_ERROR:
			/* Older versions of libssh don't retry on EINTR. */
			if (errno == EINTR) {
				ws_debug("got a signal, try again");
				continue;
			}
			ws_warning("Error polling SSH session");
			goto end;
		case SSH_AGAIN: /* timeout */
		case SSH_OK:
		default:
			break;
		}
	}

	/*
	 * The remote command ended on its own, so report what it wrote to
	 * stderr. Don't do so on a graceful shutdown, so that a normal stop
	 * does not report remote banners as errors.
	 */
	if (stderr_len > 0) {
		const char *start = stderr_buf;
		size_t len = stderr_len;
		if (stderr_truncated) {
			/* Start at a line boundary, if there is one. */
			const char *nl = memchr(stderr_buf, '\n', stderr_len - 1);
			if (nl != NULL) {
				start = nl + 1;
				len = stderr_len - (size_t)(start - stderr_buf);
			}
		}
		if (fwrite(start, 1, len, stderr) != len) {
			ws_warning("Error writing to stderr");
		}
	}

end:
	if (event != NULL) {
		if (shutdown_fd_added) {
			ssh_event_remove_fd(event, pipe_fds[0]);
		}
		/* This returns the session's socket to its default poll context. */
		ssh_event_free(event);
	}
	g_free(buffer);
	if (ssh_channel_send_eof(channel) != SSH_OK) {
		ws_warning("Error sending EOF in ssh channel");
		ret = EXIT_FAILURE;
	}
	return ret;
}

void ssh_cleanup(ssh_session* sshs, ssh_channel* channel)
{
	if (INVALID_SOCKET != pipe_fds[0]) {
		closesocket(pipe_fds[0]);
	}
	if (INVALID_SOCKET != pipe_fds[1]) {
		closesocket(pipe_fds[1]);
	}
	if (*channel) {
		ssh_channel_request_send_signal(*channel, "HUP");
		ssh_channel_send_eof(*channel);
		ssh_channel_close(*channel);
		ssh_channel_free(*channel);
		*channel = NULL;
	}

	if (*sshs) {
		ssh_disconnect(*sshs);
		ssh_free(*sshs);
		*sshs = NULL;
	}
}

ssh_params_t* ssh_params_new(void)
{
	return g_new0(ssh_params_t, 1);
}

#if HAVE_MEMSET_EXPLICIT
# define ZERO_FILL_STRING(str) if (str) memset_explicit(str, 0, strlen(str))
#elif _WIN32
# define ZERO_FILL_STRING(str) if (str) SecureZeroMemory(str, strlen(str))
#elif HAVE_EXPLICIT_BZERO
# define ZERO_FILL_STRING(str) if (str) explicit_bzero(str, strlen(str))
#elif HAVE_MEMSET_S
# define ZERO_FILL_STRING(str) if (str) (void) memset_s(str, strlen(str), 0, strlen(str))
#else // Something that will probably be optimized away.
# define ZERO_FILL_STRING(str) if (str) memset(str, 0, strlen(str))
#endif

void ssh_params_free(ssh_params_t* ssh_params)
{
	if (!ssh_params) {
		return;
	}
	ZERO_FILL_STRING(ssh_params->host);
	ZERO_FILL_STRING(ssh_params->username);
	ZERO_FILL_STRING(ssh_params->password);
	ZERO_FILL_STRING(ssh_params->sshkey_path);
	ZERO_FILL_STRING(ssh_params->sshkey_passphrase);
	ZERO_FILL_STRING(ssh_params->proxycommand);
	g_free(ssh_params->host);
	g_free(ssh_params->username);
	g_free(ssh_params->password);
	g_free(ssh_params->sshkey_path);
	g_free(ssh_params->sshkey_passphrase);
	g_free(ssh_params->proxycommand);
	g_free(ssh_params);
}

void ssh_params_set_log_level(ssh_params_t* ssh_params, enum ws_log_level level)
{
	switch (level) {
	case LOG_LEVEL_NOISY:
		ssh_params->debug = SSH_LOG_TRACE;
		break;
	case LOG_LEVEL_DEBUG:
		ssh_params->debug = SSH_LOG_DEBUG;
		break;
	case LOG_LEVEL_INFO:
		ssh_params->debug = SSH_LOG_INFO;
		break;
	default:
		ssh_params->debug = SSH_LOG_WARN;
	}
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
