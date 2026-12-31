/**
 * @file TinySFTPClient.h
 * SFTP client: access to the files of an SSH server.
 */
#pragma once

#include <limits.h>
#include "TinySSHClient.h"

/// Buffer of the SFTP client for small writes, in bytes. At least 256
#ifndef TINYSFTP_BUFFER_SIZE
#define TINYSFTP_BUFFER_SIZE 512
#endif

/// Longest file handle of a server, in bytes. The protocol allows 256, but usual are less than 40
#ifndef TINYSFTP_MAX_HANDLE
#define TINYSFTP_MAX_HANDLE 64
#endif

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

/// How a file is opened
enum class SFTPMode {
  Read,   ///< Reads an existing file.
  Write,  ///< Creates a file, or replaces its content.
  Append  ///< Writes to the end of a file, which is created if it does not exist.
};

/// Description of a file
struct SFTPInfo {
  const char *name = "";      ///< Name without the directory. Only valid in the callback of list().
  uint64_t size = 0;          ///< Size in bytes.
  uint32_t modified = 0;      ///< Time of the last change in seconds since 1970, or 0.
  uint32_t permissions = 0;   ///< Type and permissions as used by POSIX, or 0.
  bool is_directory = false;  ///< True for a directory.
};

class TinySFTPClient;

/**
 * @brief A file on the server, which is opened with TinySFTPClient::open().
 *
 * Reading and writing is fastest if one file is used at a time. The file can be moved but not
 * copied, and is closed by the destructor. The client must exist longer than the file.
 */
class SFTPFile : public Stream {
 public:
  /// Creates a closed file
  SFTPFile() = default;
  /// Takes over an open file
  SFTPFile(SFTPFile &&other) { moveFrom(other); }
  /// Closes this file and takes over another one
  SFTPFile &operator=(SFTPFile &&other) {
    if (this != &other) {
      close();
      moveFrom(other);
    }
    return *this;
  }
  SFTPFile(const SFTPFile &) = delete;
  SFTPFile &operator=(const SFTPFile &) = delete;
  ~SFTPFile() { close(); }

  /// True if the file is open
  operator bool() const { return isOpen(); }

  /// Number of bytes up to the end of the file, limited to the range of int
  int available() override;
  /// Reads a byte, or returns -1
  int read() override {
    uint8_t c;
    return read(&c, 1) == 1 ? c : -1;
  }
  /// Reads up to len bytes. Less are returned at the end of the file, and -1 after an error
  int read(uint8_t *data, size_t len);
  /// Returns the next byte without removing it, or -1
  int peek() override;

  /// Writes a byte
  size_t write(uint8_t c) override { return write(&c, 1); }
  /// Writes bytes. Errors of the server can be reported by a later write(), sync() or close()
  size_t write(const uint8_t *data, size_t len) override;
  using Print::write;
  /// Sends the buffered data and waits for the confirmation of the server
  void flush() override { sync(); }
  /// Same as flush(), but returns false if any data could not be written
  bool sync();

  /// Defines the position for reading, or for writing in the mode Write
  bool seek(uint64_t position);
  /// The current position
  uint64_t position() const { return position_; }
  /// Size of the file
  uint64_t size() const { return size_; }

  /// Closes the file. Returns false if it was not open or if any data could not be written
  bool close();

 private:
  friend class TinySFTPClient;

  bool isOpen() const;
  void moveFrom(SFTPFile &other);

  TinySFTPClient *client_ = nullptr;
  uint32_t session_ = 0;  // of the client, which changes with each begin()
  SFTPMode mode_ = SFTPMode::Read;
  bool failed_ = false;  // data was lost
  uint64_t position_ = 0;
  uint64_t size_ = 0;
  uint32_t next_read_ = 0;  // size of the next request
  uint8_t handle_len_ = 0;
  uint8_t handle_[TINYSFTP_MAX_HANDLE];
  static_assert(TINYSFTP_MAX_HANDLE <= 255, "TINYSFTP_MAX_HANDLE is too large");
};

/**
 * @brief SFTP client (protocol version 3) which uses the connection of a TinySSHClient.
 *
 * @code
 * TinySSHClient ssh(wifi);
 * TinySFTPClient sftp(ssh);
 *
 * if (ssh.connect(host, 22, "user", "password") && sftp.begin()) {
 *   sftp.get("report.txt", Serial);        // download to any Print
 *   sftp.put(file, "data/values.csv");     // upload from any Stream
 *   sftp.end();
 * }
 * @endcode
 *
 * A relative path starts at the home directory of the user. While SFTP is active, the
 * TinySSHClient must not be used for anything else: a command would end SFTP.
 */
class TinySFTPClient {
 public:
  /// Uses the connection of an SSH client
  TinySFTPClient(TinySSHClient &ssh) : net_(ssh), ssh_(&ssh) {}
  virtual ~TinySFTPClient() { end(); }

  TinySFTPClient(const TinySFTPClient &) = delete;
  TinySFTPClient &operator=(const TinySFTPClient &) = delete;

  /// Starts SFTP. The SSH client must be logged in
  bool begin() {
    end();
    if (!openChannel()) return setStatus(SFTPStatus::NoConnection);
    active_ = true;
    session_++;
    reset();
    // The answer to this message has no request number
    if (!writeU32(5) || !writeU8(MsgInit) || !writeU32(3)) return broken(SFTPStatus::ConnectionLost);
    uint32_t len, version;
    uint8_t type;
    if (!readRaw32(len)) return false;
    if (len < 5 || len > MaxMessage) return broken(SFTPStatus::BadMessage);
    body_ = len;
    if (!readU8(type) || !readU32(version)) return false;
    if (type != MsgVersion || version < 3) return broken(SFTPStatus::BadMessage);
    return skipBody() && setStatus(SFTPStatus::Ok);
  }

  /// Ends SFTP and closes all files. The SSH connection stays open
  void end() {
    if (!active_) return;
    settle();
    if (active_) closeChannel();
    active_ = false;
    file_ = nullptr;
  }

  /// True while SFTP can be used
  bool isActive() { return active_ && net_.connected(); }
  /// True while SFTP can be used
  operator bool() { return isActive(); }

  /// Result of the last operation
  SFTPStatus lastStatus() const { return status_; }

  /// Text of the last result
  const char *statusText() const {
    switch (status_) {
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

  /// Defines how long to wait for data of the server in ms (default 30000)
  void setTimeout(uint32_t ms) { timeout_ = ms; }

  // ------------------------------------------------------------ transfer

  /// Downloads a file to any Print, e.g. to a file on an SD card
  bool get(const char *path, Print &out) {
    SFTPFile file;
    if (!open(file, path, SFTPMode::Read, false)) return false;
    file.next_read_ = MaxChunk;
    uint8_t buffer[256];
    int n;
    bool ok = true;
    while (ok && (n = readFile(file, buffer, sizeof(buffer))) != 0) {
      ok = n > 0 && (out.write(buffer, (size_t)n) == (size_t)n || setStatus(SFTPStatus::LocalError));
    }
    return finish(file, ok);
  }

  /// Uploads the available data of a Stream, e.g. a file on an SD card. An existing file is replaced
  bool put(Stream &in, const char *path) {
    SFTPFile file;
    if (!open(file, path, SFTPMode::Write, false)) return false;
    uint8_t buffer[256];
    bool ok = true;
    int available;
    while (ok && (available = in.available()) > 0) {
      size_t n = (size_t)available < sizeof(buffer) ? (size_t)available : sizeof(buffer);
      n = in.readBytes((char *)buffer, n);
      if (n == 0) {
        ok = setStatus(SFTPStatus::LocalError);
      } else {
        ok = writeFile(file, buffer, n) == n;
      }
    }
    return finish(file, ok);
  }

  /// Opens a file. The result is false if this was not possible
  SFTPFile open(const char *path, SFTPMode mode = SFTPMode::Read) {
    SFTPFile file;
    open(file, path, mode, true);
    return file;
  }

  // ------------------------------------------------------------ files and directories

  /**
   * Lists a directory: calls the function or lambda with an `const SFTPInfo &` for each entry.
   * It must not call other methods of this client: collect the names first.
   */
  template <typename Callback>
  bool list(const char *path, Callback callback) {
    uint8_t handle[TINYSFTP_MAX_HANDLE];
    uint8_t handle_len = 0;
    if (!request(MsgOpenDir, path) || !receiveHandle(handle, handle_len)) return false;
    bool ok = true;
    while (ok) {
      ok = send(MsgReadDir, 4 + handle_len) && writeString(handle, handle_len) && receive(MsgName);
      uint32_t count = 0;
      ok = ok && readU32(count);
      if (ok && count == 0) ok = setStatus(SFTPStatus::Eof);  // not expected: prevents an endless loop
      while (ok && count-- > 0) {
        SFTPInfo info;
        ok = readName(info);
        if (!ok || strcmp(info.name, ".") == 0 || strcmp(info.name, "..") == 0) continue;
        busy_ = true;
        callback(const_cast<const SFTPInfo &>(info));
        busy_ = false;
      }
      ok = ok && skipBody();
    }
    const SFTPStatus result = status_;
    if (!active_ || !skipBody()) return false;
    closeHandle(handle, handle_len);
    return setStatus(result == SFTPStatus::Eof ? SFTPStatus::Ok : result);
  }

  /// Provides the description of a file or directory, without its name
  bool info(const char *path, SFTPInfo &result) {
    return request(MsgStat, path) && receive(MsgAttrs) && readAttributes(result) && skipBody() &&
           setStatus(SFTPStatus::Ok);
  }

  /// True if the file or directory exists
  bool exists(const char *path) {
    SFTPInfo result;
    return info(path, result);
  }

  /// Deletes a file
  bool remove(const char *path) { return request(MsgRemove, path) && receiveStatus(); }

  /// Renames or moves a file or directory. The new name must not exist
  bool rename(const char *from, const char *to) {
    const uint32_t from_len = strlen(from), to_len = strlen(to);
    return send(MsgRename, 8 + from_len + to_len) && writeString((const uint8_t *)from, from_len) &&
           writeString((const uint8_t *)to, to_len) && receiveStatus();
  }

  /// Creates a directory
  bool mkdir(const char *path) {
    const uint32_t len = strlen(path);
    return send(MsgMkDir, 8 + len) && writeString((const uint8_t *)path, len) && writeU32(0) && receiveStatus();
  }

  /// Deletes an empty directory
  bool rmdir(const char *path) { return request(MsgRmDir, path) && receiveStatus(); }

 protected:
  /// Uses any other connection to an SFTP server
  TinySFTPClient(Client &net) : net_(net) {}

  /// Opens the connection to the SFTP server
  virtual bool openChannel() { return ssh_ != nullptr && ssh_->subsystem("sftp"); }

  /// Tells the SFTP server that there are no more requests
  virtual void closeChannel() {
    if (ssh_ != nullptr) ssh_->sendEof();
  }

 private:
  friend class SFTPFile;

  enum Message : uint8_t {
    MsgInit = 1,
    MsgVersion = 2,
    MsgOpen = 3,
    MsgClose = 4,
    MsgRead = 5,
    MsgWrite = 6,
    MsgFStat = 8,
    MsgOpenDir = 11,
    MsgReadDir = 12,
    MsgRemove = 13,
    MsgMkDir = 14,
    MsgRmDir = 15,
    MsgStat = 17,
    MsgRename = 18,
    MsgStatus = 101,
    MsgHandle = 102,
    MsgData = 103,
    MsgName = 104,
    MsgAttrs = 105
  };

  static constexpr uint32_t MaxMessage = 256 * 1024;  // limit of OpenSSH
  static constexpr uint32_t MaxChunk = 32768;         // every server must support this size
  static constexpr uint32_t MinChunk = 1024;
  static constexpr uint32_t MaxPending = 16;  // the answers must fit into the receive buffer
  static_assert(TINYSFTP_BUFFER_SIZE >= 256, "TINYSFTP_BUFFER_SIZE is too small for a file name");

  // ------------------------------------------------------------ status

  bool setStatus(SFTPStatus status) {
    status_ = status;
    return status == SFTPStatus::Ok;
  }

  /** The messages cannot be separated any more, so the channel must be closed. Returns false. */
  bool broken(SFTPStatus status) {
    if (!active_) return false;
    TINYSSH_LOGW("SFTP ended");
    setStatus(status);
    TINYSSH_LOGW("%s", statusText());
    if (file_ != nullptr) file_->failed_ = true;
    active_ = false;
    reset();
    closeChannel();
    return false;
  }

  void reset() {
    file_ = nullptr;
    body_ = 0;
    pending_ = 0;
    buffered_ = 0;
    busy_ = false;
  }

  // ------------------------------------------------------------ network

  bool writeAll(const uint8_t *data, size_t len) {
    if (!active_) return setStatus(SFTPStatus::NoConnection);
    while (len > 0) {
      size_t n = net_.write(data, len);
      if (n == 0 || n > len) return broken(SFTPStatus::ConnectionLost);
      data += n;
      len -= n;
    }
    return true;
  }
  bool writeU8(uint8_t value) { return writeAll(&value, 1); }
  bool writeU32(uint32_t value) {
    const uint8_t data[4] = {(uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value};
    return writeAll(data, 4);
  }
  bool writeU64(uint64_t value) { return writeU32((uint32_t)(value >> 32)) && writeU32((uint32_t)value); }
  bool writeString(const uint8_t *data, uint32_t len) { return writeU32(len) && writeAll(data, len); }

  bool readRaw(uint8_t *data, size_t len) {
    if (!active_) return setStatus(SFTPStatus::NoConnection);
    uint32_t start = millis();
    while (len > 0) {
      if (net_.available() > 0) {
        int n = net_.read(data, len);
        if (n > 0 && (size_t)n <= len) {
          data += n;
          len -= (size_t)n;
          start = millis();
          continue;
        }
      }
      if (!net_.connected()) return broken(SFTPStatus::ConnectionLost);
      if (millis() - start > timeout_) return broken(SFTPStatus::Timeout);
      delay(1);
    }
    return true;
  }
  bool readRaw32(uint32_t &value) {
    uint8_t data[4];
    if (!readRaw(data, 4)) return false;
    value = tinyssh::readU32(data);
    return true;
  }

  /** Reads a part of the current message. */
  bool readBody(uint8_t *data, uint32_t len) {
    if (len > body_) return broken(SFTPStatus::BadMessage);
    if (!readRaw(data, len)) return false;
    body_ -= len;
    return true;
  }
  bool readU8(uint8_t &value) { return readBody(&value, 1); }
  bool readU32(uint32_t &value) {
    uint8_t data[4];
    if (!readBody(data, 4)) return false;
    value = tinyssh::readU32(data);
    return true;
  }
  bool skip(uint32_t len) {
    uint8_t data[64];
    if (len > body_) return broken(SFTPStatus::BadMessage);
    while (len > 0) {
      uint32_t n = len < sizeof(data) ? len : (uint32_t)sizeof(data);
      if (!readBody(data, n)) return false;
      len -= n;
    }
    return true;
  }
  bool skipBody() { return skip(body_); }
  bool skipString() {
    uint32_t len;
    return readU32(len) && skip(len);
  }

  // ------------------------------------------------------------ messages

  /** Begins a request. len is the size of the content that the caller writes. */
  bool sendHeader(uint8_t type, uint32_t len) {
    return writeU32(5 + len) && writeU8(type) && writeU32(++request_);
  }

  /** Begins a request after everything else was completed. */
  bool send(uint8_t type, uint32_t len) {
    if (!active_) return setStatus(SFTPStatus::NoConnection);
    return settle() && sendHeader(type, len);
  }

  /** Sends a request with a path. */
  bool request(uint8_t type, const char *path) {
    const uint32_t len = strlen(path);
    return send(type, 4 + len) && writeString((const uint8_t *)path, len);
  }

  /** Reads the beginning of an answer. */
  bool receiveHeader(uint8_t &type, uint32_t &id) {
    uint32_t len;
    if (!readRaw32(len)) return false;
    if (len < 5 || len > MaxMessage) return broken(SFTPStatus::BadMessage);
    body_ = len;
    return readU8(type) && readU32(id);
  }

  /** Reads the code of a status message. */
  bool readStatus() {
    uint32_t code;
    if (!readU32(code) || !skipBody()) return false;
    return setStatus(code <= (uint32_t)SFTPStatus::Unsupported ? (SFTPStatus)code : SFTPStatus::Failure);
  }

  /** Waits for the answer to the last request. Returns false for an error status. */
  bool receive(uint8_t expected) {
    uint8_t type;
    uint32_t id;
    if (!receiveHeader(type, id)) return false;
    if (id != request_ || (type != expected && type != MsgStatus)) return broken(SFTPStatus::BadMessage);
    if (type == expected) return true;
    // A success is not expected here
    return readStatus() ? broken(SFTPStatus::BadMessage) : false;
  }

  /** Waits for the result of a request that has no other answer. */
  bool receiveStatus() {
    uint8_t type;
    uint32_t id;
    if (!receiveHeader(type, id)) return false;
    if (id != request_ || type != MsgStatus) return broken(SFTPStatus::BadMessage);
    return readStatus();
  }

  bool receiveHandle(uint8_t *handle, uint8_t &handle_len) {
    uint32_t len;
    if (!receive(MsgHandle) || !readU32(len)) return false;
    if (len == 0 || len > TINYSFTP_MAX_HANDLE) {
      TINYSSH_LOGE("increase TINYSFTP_MAX_HANDLE to %u", (unsigned)len);
      return broken(SFTPStatus::BadMessage);
    }
    if (!readBody(handle, len) || !skipBody()) return false;
    handle_len = (uint8_t)len;
    return true;
  }

  bool closeHandle(const uint8_t *handle, uint8_t len) {
    return send(MsgClose, 4 + len) && writeString(handle, len) && receiveStatus();
  }

  bool readAttributes(SFTPInfo &info) {
    uint32_t flags, value, low;
    if (!readU32(flags)) return false;
    if (flags & 1) {
      if (!readU32(value) || !readU32(low)) return false;
      info.size = ((uint64_t)value << 32) | low;
    }
    if ((flags & 2) && !skip(8)) return false;  // user and group
    if ((flags & 4) && !readU32(info.permissions)) return false;
    if ((flags & 8) && (!readU32(value) || !readU32(info.modified))) return false;
    if (flags & 0x80000000UL) {  // extensions
      if (!readU32(value)) return false;
      while (value-- > 0) {
        if (!skipString() || !skipString()) return false;
      }
    }
    info.is_directory = (info.permissions & 0170000) == 0040000;
    return true;
  }

  /** Reads an entry of a directory. The name is stored in the buffer, which is not used now. */
  bool readName(SFTPInfo &info) {
    uint32_t len;
    if (!readU32(len)) return false;
    if (len >= sizeof(buffer_)) return broken(SFTPStatus::BadMessage);
    if (!readBody(buffer_, len)) return false;
    buffer_[len] = 0;
    info.name = (const char *)buffer_;
    return skipString() && readAttributes(info);
  }

  // ------------------------------------------------------------ file access

  /**
   * Completes the current read or write operation, so that a new request can be sent. The
   * result of the writes is stored in the file. Returns false if this is not possible.
   */
  bool settle() {
    if (!active_) return false;
    if (busy_) return setStatus(SFTPStatus::Busy);
    if (file_ == nullptr) return true;
    if (file_->mode_ == SFTPMode::Read) {
      if (!skipBody()) return false;
    } else {
      if (buffered_ > 0 && !sendBuffer()) return false;
      while (pending_ > 0) {
        if (!receiveWriteResult()) return false;
      }
    }
    file_ = nullptr;
    return true;
  }

  /** Makes a file the current one. */
  bool select(SFTPFile &file) {
    if (busy_) return setStatus(SFTPStatus::Busy);
    if (file_ == &file) return true;
    if (!settle()) return false;
    file_ = &file;
    return true;
  }

  bool open(SFTPFile &file, const char *path, SFTPMode mode, bool with_size) {
    const uint32_t len = strlen(path);
    const uint32_t flags = mode == SFTPMode::Read    ? 0x01
                           : mode == SFTPMode::Write ? 0x02 | 0x08 | 0x10   // write, create, truncate
                                                     : 0x02 | 0x04 | 0x08;  // write, append, create
    if (!send(MsgOpen, 12 + len) || !writeString((const uint8_t *)path, len) || !writeU32(flags) || !writeU32(0) ||
        !receiveHandle(file.handle_, file.handle_len_)) {
      return false;
    }
    file.client_ = this;
    file.session_ = session_;
    file.mode_ = mode;
    file.next_read_ = MinChunk;
    if (mode != SFTPMode::Write && with_size) {
      SFTPInfo info;
      if (!send(MsgFStat, 4 + file.handle_len_) || !writeString(file.handle_, file.handle_len_) ||
          !receive(MsgAttrs) || !readAttributes(info) || !skipBody()) {
        finish(file, false);
        return false;
      }
      file.size_ = info.size;
      if (mode == SFTPMode::Append) file.position_ = info.size;
    }
    return setStatus(SFTPStatus::Ok);
  }

  /** Closes a file after a transfer. Keeps the status of the first error. */
  bool finish(SFTPFile &file, bool ok) {
    const SFTPStatus result = status_;
    const bool closed = file.close();
    if (!ok) setStatus(result);
    return ok && closed;
  }

  /**
   * Requests the next part of the file, if the last one was read completely. The data stays in
   * the network connection until it is needed, so that no buffer is required. Returns 1 if there
   * is data, 0 at the end of the file and -1 after an error.
   */
  int prepareRead(SFTPFile &file) {
    if (!select(file)) return -1;
    if (body_ > 0) return 1;
    const uint32_t size = file.next_read_;
    uint32_t len;
    if (!sendHeader(MsgRead, 16 + file.handle_len_) || !writeString(file.handle_, file.handle_len_) ||
        !writeU64(file.position_) || !writeU32(size)) {
      return -1;
    }
    if (!receive(MsgData)) return active_ && status_ == SFTPStatus::Eof ? 0 : -1;
    if (!readU32(len)) return -1;
    if (len != body_ || len > size) {
      broken(SFTPStatus::BadMessage);
      return -1;
    }
    // Requests more if the file is read continuously
    if (file.next_read_ < MaxChunk) file.next_read_ *= 2;
    return len > 0 ? 1 : 0;
  }

  int readFile(SFTPFile &file, uint8_t *data, size_t len) {
    size_t done = 0;
    if (len > 0x7FFFFFFF) len = 0x7FFFFFFF;
    while (done < len) {
      int state = prepareRead(file);
      if (state < 0) return -1;
      if (state == 0) break;
      uint32_t n = body_ < len - done ? body_ : (uint32_t)(len - done);
      if (!readBody(data + done, n)) return -1;
      done += n;
      file.position_ += n;
    }
    return (int)done;
  }

  int peekFile(SFTPFile &file) { return prepareRead(file) == 1 && waitForData() ? net_.peek() : -1; }

  bool waitForData() {
    uint32_t start = millis();
    while (net_.available() <= 0) {
      if (!net_.connected()) return broken(SFTPStatus::ConnectionLost);
      if (millis() - start > timeout_) return broken(SFTPStatus::Timeout);
      delay(1);
    }
    return true;
  }

  /** Sends data without waiting for the result. */
  bool sendData(SFTPFile &file, uint64_t position, const uint8_t *data, uint32_t len) {
    while (pending_ > 0 && (pending_ >= MaxPending || net_.available() > 0)) {
      if (!receiveWriteResult()) return false;
    }
    if (!sendHeader(MsgWrite, 16 + file.handle_len_ + len) || !writeString(file.handle_, file.handle_len_) ||
        !writeU64(position) || !writeString(data, len)) {
      return false;
    }
    pending_++;
    return true;
  }

  bool sendBuffer() {
    const uint32_t len = buffered_;
    buffered_ = 0;
    return sendData(*file_, file_->position_ - len, buffer_, len);
  }

  /** Processes the result of a write request. Returns false only if the connection has ended. */
  bool receiveWriteResult() {
    uint8_t type;
    uint32_t id;
    if (!receiveHeader(type, id)) return false;
    if (type != MsgStatus || request_ - id >= pending_) return broken(SFTPStatus::BadMessage);
    const SFTPStatus previous = status_;
    if (readStatus()) {
      status_ = previous;
    } else if (!active_) {
      return false;
    } else {
      if (file_->failed_) status_ = previous;  // the first error is the important one
      file_->failed_ = true;
    }
    pending_--;
    return true;
  }

  size_t writeFile(SFTPFile &file, const uint8_t *data, size_t len) {
    if (file.mode_ == SFTPMode::Read) {
      setStatus(SFTPStatus::PermissionDenied);
      return 0;
    }
    if (!select(file)) return 0;
    size_t done = 0;
    while (done < len && !file.failed_) {
      size_t n = len - done;
      if (buffered_ == 0 && n >= sizeof(buffer_)) {
        if (n > MaxChunk) n = MaxChunk;
        if (!sendData(file, file.position_, data + done, (uint32_t)n)) break;
      } else {
        if (n > sizeof(buffer_) - buffered_) n = sizeof(buffer_) - buffered_;
        memcpy(buffer_ + buffered_, data + done, n);
        buffered_ += (uint32_t)n;
      }
      done += n;
      file.position_ += n;
      if (file.position_ > file.size_) file.size_ = file.position_;
      if (buffered_ == sizeof(buffer_) && !sendBuffer()) break;
    }
    return file.failed_ ? 0 : done;
  }

  bool syncFile(SFTPFile &file) {
    if (file.failed_) return false;
    if (file_ == &file) settle();
    return !file.failed_ && active_;
  }

  bool closeFile(SFTPFile &file) {
    // The status describes lost data, or otherwise the result of closing
    settle();
    const SFTPStatus result = status_;
    const bool closed = active_ && closeHandle(file.handle_, file.handle_len_);
    if (file_ == &file) file_ = nullptr;
    if (!file.failed_) return closed;
    setStatus(result);
    return false;
  }

  Client &net_;
  TinySSHClient *ssh_ = nullptr;
  bool active_ = false;
  bool busy_ = false;  // in the callback of list()
  SFTPStatus status_ = SFTPStatus::NoConnection;
  uint32_t timeout_ = 30000;
  uint32_t session_ = 0;
  uint32_t request_ = 0;       // number of the last request
  uint32_t body_ = 0;          // unread bytes of the current answer
  uint32_t pending_ = 0;       // write requests without a result
  SFTPFile *file_ = nullptr;   // owner of the unread data, or of the buffer and the pending requests
  uint32_t buffered_ = 0;
  uint8_t buffer_[TINYSFTP_BUFFER_SIZE];
};

inline bool SFTPFile::isOpen() const {
  return client_ != nullptr && client_->active_ && client_->session_ == session_;
}

inline void SFTPFile::moveFrom(SFTPFile &other) {
  client_ = other.client_;
  session_ = other.session_;
  mode_ = other.mode_;
  failed_ = other.failed_;
  position_ = other.position_;
  size_ = other.size_;
  next_read_ = other.next_read_;
  handle_len_ = other.handle_len_;
  memcpy(handle_, other.handle_, handle_len_);
  if (client_ != nullptr && client_->file_ == &other) client_->file_ = this;
  other.client_ = nullptr;
}

inline int SFTPFile::available() {
  if (!isOpen() || mode_ != SFTPMode::Read || position_ >= size_) return 0;
  const uint64_t rest = size_ - position_;
  return rest > (uint64_t)INT_MAX ? INT_MAX : (int)rest;
}

inline int SFTPFile::read(uint8_t *data, size_t len) {
  if (!isOpen() || mode_ != SFTPMode::Read) return -1;
  return client_->readFile(*this, data, len);
}

inline int SFTPFile::peek() { return isOpen() && mode_ == SFTPMode::Read ? client_->peekFile(*this) : -1; }

inline size_t SFTPFile::write(const uint8_t *data, size_t len) {
  return isOpen() ? client_->writeFile(*this, data, len) : 0;
}

inline bool SFTPFile::sync() { return isOpen() && client_->syncFile(*this); }

inline bool SFTPFile::seek(uint64_t position) {
  if (!isOpen() || mode_ == SFTPMode::Append) return false;
  if (position == position_) return true;
  if (client_->file_ == this && !client_->settle()) return false;
  position_ = position;
  next_read_ = TinySFTPClient::MinChunk;
  return !failed_;
}

inline bool SFTPFile::close() {
  if (client_ == nullptr) return false;
  const bool ok = isOpen() ? client_->closeFile(*this) : false;
  client_ = nullptr;
  return ok;
}
