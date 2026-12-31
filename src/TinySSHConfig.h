/**
 * @file TinySSHConfig.h
 * Configuration macros of the TinySSH library. Define a macro before including the
 * library to change its default.
 */
#pragma once

/** Library version. */
#define TINYSSH_VERSION "0.1.0"

/// Software name sent to the peer (no spaces or minus signs)
#ifndef TINYSSH_SOFTWARE_NAME
#define TINYSSH_SOFTWARE_NAME "TinySSH_0.1.0"
#endif

/// Maximum number of concurrent connections of a server
#ifndef TINYSSH_MAX_SESSIONS
#define TINYSSH_MAX_SESSIONS 2
#endif

/// Largest packet that can be received, in bytes. The first message of OpenSSH needs about 2000
#ifndef TINYSSH_MAX_PACKET_SIZE
#define TINYSSH_MAX_PACKET_SIZE 4096
#endif

/// Largest amount of channel data in one sent packet, in bytes (at least 512)
#ifndef TINYSSH_MAX_DATA_SIZE
#define TINYSSH_MAX_DATA_SIZE 1024
#endif

/// Receive buffer of a channel in bytes, which is also the window granted to the peer
#ifndef TINYSSH_WINDOW_SIZE
#define TINYSSH_WINDOW_SIZE 2048
#endif

/// Maximum number of users with a password on a server
#ifndef TINYSSH_MAX_USERS
#define TINYSSH_MAX_USERS 4
#endif

/// Maximum number of authorized public keys on a server
#ifndef TINYSSH_MAX_AUTHORIZED_KEYS
#define TINYSSH_MAX_AUTHORIZED_KEYS 4
#endif

/// Longest user name, in bytes
#ifndef TINYSSH_MAX_USER_LENGTH
#define TINYSSH_MAX_USER_LENGTH 32
#endif

/// Longest password, in bytes
#ifndef TINYSSH_MAX_PASSWORD_LENGTH
#define TINYSSH_MAX_PASSWORD_LENGTH 128
#endif

/// Number of failed login attempts after which a server closes the connection
#ifndef TINYSSH_MAX_AUTH_TRIES
#define TINYSSH_MAX_AUTH_TRIES 6
#endif

/// Default for the maximum length of a command line, in bytes
#ifndef TINYSSH_MAX_INPUT_BUFFER_SIZE
#define TINYSSH_MAX_INPUT_BUFFER_SIZE 256
#endif

/// Maximum number of parameters of a command
#ifndef TINYSSH_MAX_PARAMETERS
#define TINYSSH_MAX_PARAMETERS 16
#endif

/// Time to complete the login, and the time to complete a later key exchange, in ms
#ifndef TINYSSH_LOGIN_TIMEOUT_MS
#define TINYSSH_LOGIN_TIMEOUT_MS 60000
#endif

/// Time without any progress after which sending is given up, in ms
#ifndef TINYSSH_WRITE_TIMEOUT_MS
#define TINYSSH_WRITE_TIMEOUT_MS 10000
#endif

/// A silent peer is checked after this time in ms. The connection is closed after 3 unanswered checks
#ifndef TINYSSH_KEEPALIVE_MS
#define TINYSSH_KEEPALIVE_MS 60000
#endif

/// While clients are connected, a server looks for new ones in this interval in ms
#ifndef TINYSSH_ACCEPT_INTERVAL_MS
#define TINYSSH_ACCEPT_INTERVAL_MS 500
#endif

/// Read timeout set on the network client of a server connection, in ms
#ifndef TINYSSH_CLIENT_TIMEOUT_MS
#define TINYSSH_CLIENT_TIMEOUT_MS 50
#endif

/// New keys are negotiated after this number of bytes in one direction
#ifndef TINYSSH_REKEY_BYTES
#define TINYSSH_REKEY_BYTES 0x40000000UL
#endif

/// Longest log message, in bytes
#ifndef TINYSSH_MAX_LOG_MSG_SIZE
#define TINYSSH_MAX_LOG_MSG_SIZE 160
#endif
