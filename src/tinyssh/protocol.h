/**
 * @file protocol.h
 * SSH message numbers (RFC 4250) and the error codes of the library.
 */
#pragma once

#include <stdint.h>

namespace tinyssh {

/// SSH message numbers
enum Message : uint8_t {
  MsgDisconnect = 1,
  MsgIgnore = 2,
  MsgUnimplemented = 3,
  MsgDebug = 4,
  MsgServiceRequest = 5,
  MsgServiceAccept = 6,
  MsgExtInfo = 7,
  MsgKexInit = 20,
  MsgNewKeys = 21,
  MsgKexEcdhInit = 30,
  MsgKexEcdhReply = 31,
  MsgUserauthRequest = 50,
  MsgUserauthFailure = 51,
  MsgUserauthSuccess = 52,
  MsgUserauthBanner = 53,
  MsgUserauthInfoRequest = 60,  ///< Also SSH_MSG_USERAUTH_PK_OK
  MsgUserauthInfoResponse = 61,
  MsgGlobalRequest = 80,
  MsgRequestSuccess = 81,
  MsgRequestFailure = 82,
  MsgChannelOpen = 90,
  MsgChannelOpenConfirmation = 91,
  MsgChannelOpenFailure = 92,
  MsgChannelWindowAdjust = 93,
  MsgChannelData = 94,
  MsgChannelExtendedData = 95,
  MsgChannelEof = 96,
  MsgChannelClose = 97,
  MsgChannelRequest = 98,
  MsgChannelSuccess = 99,
  MsgChannelFailure = 100
};

/// Reason codes of a disconnect message
enum DisconnectReason : uint32_t {
  ReasonProtocolError = 2,
  ReasonKeyExchangeFailed = 3,
  ReasonMacError = 5,
  ReasonServiceNotAvailable = 7,
  ReasonHostKeyNotVerifiable = 9,
  ReasonConnectionLost = 10,
  ReasonByApplication = 11,
  ReasonNoMoreAuthMethods = 14
};

/// Result codes of a connection
enum class SSHError {
  None = 0,             ///< No error.
  ConnectFailed,        ///< The network connection could not be opened.
  ConnectionClosed,     ///< The network connection was closed.
  Timeout,              ///< The peer did not answer in time.
  ProtocolError,        ///< The peer sent a malformed or unexpected message.
  PacketTooLarge,       ///< A packet exceeds TINYSSH_MAX_PACKET_SIZE.
  NoCommonAlgorithm,    ///< The peer supports none of the algorithms of this library.
  MacError,             ///< A packet was modified on its way.
  KeyExchangeFailed,    ///< Invalid key or signature in the key exchange.
  HostKeyRejected,      ///< The host key of the server is unknown or wrong.
  AuthenticationFailed, ///< User name, password or key were not accepted.
  RandomFailed,         ///< The board has no random source; see addEntropySource().
  ChannelFailed,        ///< The peer refused to start a command or shell.
  CommandTooLong,       ///< The command does not fit into a message; see TINYSSH_MAX_DATA_SIZE.
  Disconnected          ///< The peer or the application closed the session.
};

/// Provides a description of an error
inline const char *errorString(SSHError e) {
  switch (e) {
    case SSHError::None: return "success";
    case SSHError::ConnectFailed: return "network connection failed";
    case SSHError::ConnectionClosed: return "connection closed";
    case SSHError::Timeout: return "timeout";
    case SSHError::ProtocolError: return "protocol error";
    case SSHError::PacketTooLarge: return "packet too large";
    case SSHError::NoCommonAlgorithm: return "no common algorithm";
    case SSHError::MacError: return "packet authentication failed";
    case SSHError::KeyExchangeFailed: return "key exchange failed";
    case SSHError::HostKeyRejected: return "host key not trusted";
    case SSHError::AuthenticationFailed: return "login refused";
    case SSHError::RandomFailed: return "no random source";
    case SSHError::ChannelFailed: return "command or shell refused";
    case SSHError::CommandTooLong: return "command too long";
    case SSHError::Disconnected: return "disconnected";
  }
  return "unknown error";
}

}  // namespace tinyssh
