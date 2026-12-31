/**
 * @file sftp_protocol.h
 * Definitions of the SFTP protocol, version 3, which are used by the client and the server.
 */
#pragma once

#include <stdint.h>

/// Result of an SFTP operation
enum class SFTPStatus {
  Ok = 0,            ///< No error.
  Eof,               ///< End of the file.
  NoSuchFile,        ///< The file or directory does not exist.
  PermissionDenied,  ///< The user has no permission.
  Failure,           ///< Any other error on the server, e.g. the file exists or the disk is full.
  BadMessage,        ///< The server or the client does not understand a message.
  NoConnection,      ///< SFTP is not active: call begin().
  ConnectionLost,    ///< The connection has ended.
  Unsupported,       ///< The server does not support the operation.
  Timeout,           ///< The server did not answer in time.
  Busy,              ///< Another operation was called while the files are listed.
  LocalError         ///< The data could not be written to the local destination.
};

/// Description of a file
struct SFTPInfo {
  const char *name = "";      ///< Name without the directory. Only valid in the callback of list().
  uint64_t size = 0;          ///< Size in bytes.
  uint32_t modified = 0;      ///< Time of the last change in seconds since 1970, or 0.
  uint32_t permissions = 0;   ///< Type and permissions as used by POSIX, or 0.
  bool is_directory = false;  ///< True for a directory.
};

namespace tinyssh {

/// Types of the SFTP messages
enum SftpMessage : uint8_t {
  SftpInit = 1,        ///< Client: first message.
  SftpVersion = 2,     ///< Server: answer to the first message.
  SftpOpen = 3,        ///< Opens a file.
  SftpClose = 4,       ///< Closes a file or directory.
  SftpRead = 5,        ///< Reads from a file.
  SftpWrite = 6,       ///< Writes to a file.
  SftpLStat = 7,       ///< Like SftpStat, but does not follow links.
  SftpFStat = 8,       ///< Attributes of an open file.
  SftpSetStat = 9,     ///< Changes the attributes of a file.
  SftpFSetStat = 10,   ///< Changes the attributes of an open file.
  SftpOpenDir = 11,    ///< Opens a directory.
  SftpReadDir = 12,    ///< Reads the next names of a directory.
  SftpRemove = 13,     ///< Deletes a file.
  SftpMkDir = 14,      ///< Creates a directory.
  SftpRmDir = 15,      ///< Deletes a directory.
  SftpRealPath = 16,   ///< Converts a path to an absolute one.
  SftpStat = 17,       ///< Attributes of a file.
  SftpRename = 18,     ///< Renames a file.
  SftpStatus = 101,    ///< Result of a request.
  SftpHandle = 102,    ///< Result of SftpOpen and SftpOpenDir.
  SftpData = 103,      ///< Result of SftpRead.
  SftpName = 104,      ///< Result of SftpReadDir and SftpRealPath.
  SftpAttrs = 105      ///< Result of the requests for attributes.
};

/// Flags to open a file
enum SftpOpenFlag : uint32_t {
  SftpFlagRead = 1,         ///< Read access.
  SftpFlagWrite = 2,        ///< Write access.
  SftpFlagAppend = 4,       ///< All data is written to the end.
  SftpFlagCreate = 8,       ///< Creates the file if it does not exist.
  SftpFlagTruncate = 0x10,  ///< Removes the content.
  SftpFlagExclusive = 0x20  ///< The file must not exist.
};

/// Flags for the available attributes
enum SftpAttribute : uint32_t {
  SftpHasSize = 1,                 ///< Size.
  SftpHasOwner = 2,                ///< User and group.
  SftpHasPermissions = 4,          ///< Type and permissions.
  SftpHasTimes = 8,                ///< Time of the last access and change.
  SftpHasExtensions = 0x80000000U  ///< Extensions of the protocol.
};

/// Largest accepted message, as defined by OpenSSH
static constexpr uint32_t SftpMaxMessage = 256 * 1024;

/// Provides the text of a status
inline const char *sftpStatusString(SFTPStatus status) {
  switch (status) {
    case SFTPStatus::Ok: return "success";
    case SFTPStatus::Eof: return "end of file";
    case SFTPStatus::NoSuchFile: return "no such file";
    case SFTPStatus::PermissionDenied: return "permission denied";
    case SFTPStatus::Failure: return "failure";
    case SFTPStatus::BadMessage: return "bad message";
    case SFTPStatus::NoConnection: return "SFTP is not active";
    case SFTPStatus::ConnectionLost: return "connection lost";
    case SFTPStatus::Unsupported: return "not supported by the server";
    case SFTPStatus::Timeout: return "timeout";
    case SFTPStatus::Busy: return "busy";
    case SFTPStatus::LocalError: return "local write error";
  }
  return "unknown error";
}

}  // namespace tinyssh
