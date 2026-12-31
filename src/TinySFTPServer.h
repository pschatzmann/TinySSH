/**
 * @file TinySFTPServer.h
 * SFTP server: access to the files of the board with sftp, scp, FileZilla, WinSCP etc.
 */
#pragma once

#include <stdio.h>
#include <time.h>
#include "TinySSHServer.h"
#include "tinyssh/sftp_storage.h"

/// Files and directories that a connection can open at the same time
#ifndef TINYSFTP_MAX_FILES
#define TINYSFTP_MAX_FILES 4
#endif

/// Longest path including the root directory of the server, in bytes
#ifndef TINYSFTP_MAX_PATH
#define TINYSFTP_MAX_PATH 256
#endif

/// Buffer of each connection for requests and for the blocks of a file, in bytes
#ifndef TINYSFTP_SERVER_BUFFER_SIZE
#define TINYSFTP_SERVER_BUFFER_SIZE 1024
#endif

/// Time in ms after which the server returns to the other connections and to loop()
#ifndef TINYSFTP_MAX_WORK_MS
#define TINYSFTP_MAX_WORK_MS 10
#endif

namespace tinyssh {

/** @brief SFTP server for one channel (protocol version 3). It never waits for the client. */
class SFTPHandler : public SSHSubsystemHandler {
 public:
  /** Provides the files of the storage below the root directory. */
  SFTPHandler(SFTPStorage &storage, const char *root, bool read_only)
      : storage_(storage), root_(root), root_len_(strlen(root)), read_only_(read_only) {
    while (root_len_ > 0 && root_[root_len_ - 1] == '/') root_len_--;
  }

  ~SFTPHandler() {
    for (auto &slot : slots_) deleteObject(slot.file);
  }

  bool process(SSHServerSession &session) override {
    session_ = &session;
    const uint32_t start = millis();
    while (!ended_ && step() && millis() - start < TINYSFTP_MAX_WORK_MS) {
    }
    sendAnswers();
    return !ended_;
  }

 private:
  enum class State { Request, WriteFile, ReadFile, Skip };

  struct Slot {
    SFTPStorageFile *file = nullptr;
    uint32_t id = 0;
    bool directory = false;
    bool writable = false;
    bool append = false;
  };

  static constexpr size_t MaxName = 255;
  static constexpr size_t StatusSize = 80;                   // largest status message
  static constexpr size_t EntrySize = 2 * MaxName + 130;     // largest entry of a directory
  static constexpr size_t WriteHeaderSize = 29;              // of a request, with our handles
  static constexpr uint32_t MaxRead = 32768;
  static_assert(TINYSFTP_SERVER_BUFFER_SIZE >= EntrySize + 32, "TINYSFTP_SERVER_BUFFER_SIZE is too small");
  static_assert(TINYSFTP_MAX_PATH >= 64 && 2 * TINYSFTP_MAX_PATH + 40 <= TINYSFTP_SERVER_BUFFER_SIZE,
                "TINYSFTP_MAX_PATH does not match TINYSFTP_SERVER_BUFFER_SIZE");

  // ------------------------------------------------------------ data

  /** Collects data in the buffer. Returns false if some is missing. */
  bool fill(size_t size) {
    while (have_ < size) {
      // With some network libraries available() waits, so the client must have the answers before
      if (session_->channelAvailable() == 0) sendAnswers();
      if (session_->available() <= 0) {
        if (session_->inputEnded()) ended_ = true;
        return false;
      }
      have_ += session_->channelRead(buffer_ + have_, size - have_);
    }
    return true;
  }

  /** Sends the buffered answers if this is possible without waiting. */
  void sendAnswers() {
    if (session_->channelWritable() > 0) session_->channelFlush();
  }

  bool fits(size_t size) const { return session_->channelWritable() >= size; }

  /** Begins an answer in the buffer. Its content follows after the length, type and number. */
  PacketWriter answer(uint8_t type) {
    PacketWriter w(buffer_, sizeof(buffer_));
    w.u32(0).u8(type).u32(id_);
    return w;
  }

  /** Sends an answer. More bytes can follow it. */
  bool send(const PacketWriter &w, uint32_t more = 0) {
    if (!w.ok()) return end("message too long");
    writeU32(buffer_, (uint32_t)w.length() - 4 + more);
    if (session_->channelWrite(buffer_, w.length()) != w.length()) return end("connection lost");
    return true;
  }

  bool status(SFTPStatus code) {
    PacketWriter w = answer(SftpStatus);
    w.u32((uint32_t)code).string(sftpStatusString(code)).string("");
    return send(w);
  }

  /** Ends the channel because the messages cannot be separated any more. Returns false. */
  bool end(const char *text) {
    TINYSSH_LOGW("SFTP ended: %s", text);
    ended_ = true;
    return false;
  }

  // ------------------------------------------------------------ states

  /** Makes some progress. Returns false if it has to wait for the client. */
  bool step() {
    if (!fits(StatusSize)) return false;
    switch (state_) {
      case State::Request: return receiveRequest();
      case State::WriteFile: return writeFile();
      case State::ReadFile: return readFile();
      case State::Skip: return skip();
    }
    return false;
  }

  bool receiveRequest() {
    if (!fill(5)) return false;
    const uint32_t len = readU32(buffer_);
    const uint8_t type = buffer_[4];
    if (len < 5 || len > SftpMaxMessage) return end("invalid length");
    if (!started_) {
      if (type != SftpInit || len > sizeof(buffer_) - 4) return end("not an SFTP client");
      if (!fill(4 + len)) return false;
      started_ = true;
      have_ = 0;
      PacketWriter w(buffer_, sizeof(buffer_));
      w.u32(0).u8(SftpVersion).u32(3);
      return send(w);
    }
    if (type == SftpWrite) {
      if (len < WriteHeaderSize - 4) return end("invalid length");
      return fill(WriteHeaderSize) && startWrite(len);
    }
    if (len > sizeof(buffer_) - 4) {
      if (!fill(9)) return false;
      id_ = readU32(buffer_ + 5);
      skipRequest(len - 5, SFTPStatus::BadMessage);
      return true;
    }
    if (!fill(4 + len)) return false;
    // The answers with names are the only large ones: wait until the client can take them
    if (type == SftpReadDir && !fits(EntrySize + 32)) return false;
    if (type == SftpRealPath && !fits(2 * TINYSFTP_MAX_PATH + 40)) return false;
    have_ = 0;
    PacketReader r(buffer_ + 5, len - 1);
    id_ = r.u32();
    return execute(type, r);
  }

  /** Ignores the rest of a request and then sends the status. */
  void skipRequest(uint32_t len, SFTPStatus result) {
    have_ = 0;
    remaining_ = len;
    result_ = result;
    state_ = State::Skip;
  }

  bool skip() {
    const size_t n = remaining_ < sizeof(buffer_) ? remaining_ : sizeof(buffer_);
    if (!fill(n)) return false;
    have_ = 0;
    remaining_ -= (uint32_t)n;
    if (remaining_ > 0) return true;
    state_ = State::Request;
    return status(result_);
  }

  bool startWrite(uint32_t len) {
    PacketReader r(buffer_ + 5, WriteHeaderSize - 5);
    id_ = r.u32();
    const uint32_t handle_len = r.u32();
    Slot *slot = findSlot(r.u32());
    const uint32_t high = r.u32(), low = r.u32(), data_len = r.u32();
    if (handle_len != 4) {
      skipRequest(len - (WriteHeaderSize - 4), SFTPStatus::Failure);
      return true;
    }
    if (data_len != len - (WriteHeaderSize - 4)) return end("invalid length");
    if (slot == nullptr || !slot->writable) {
      skipRequest(data_len, slot == nullptr ? SFTPStatus::Failure : SFTPStatus::PermissionDenied);
      return true;
    }
    have_ = 0;
    slot_ = slot;
    remaining_ = data_len;
    position_ = ((uint64_t)high << 32) | low;
    if (slot->append) {
      SFTPInfo info;
      slot->file->info(info);
      position_ = info.size;
    }
    state_ = State::WriteFile;
    return true;
  }

  bool writeFile() {
    const size_t n = remaining_ < sizeof(buffer_) ? remaining_ : sizeof(buffer_);
    if (!fill(n)) return false;
    have_ = 0;
    if (n > 0 && slot_->file->write(position_, buffer_, n) != n) {
      TINYSSH_LOGW("SFTP: write error");
      skipRequest(remaining_ - (uint32_t)n, SFTPStatus::Failure);
      return true;
    }
    position_ += n;
    remaining_ -= (uint32_t)n;
    if (remaining_ > 0) return true;
    state_ = State::Request;
    return status(SFTPStatus::Ok);
  }

  bool startRead(Slot *slot, uint64_t position, uint32_t len) {
    SFTPInfo info;
    if (slot == nullptr || slot->directory || !slot->file->info(info)) return status(SFTPStatus::Failure);
    if (position >= info.size) return status(SFTPStatus::Eof);
    if (len > MaxRead) len = MaxRead;
    if (len > info.size - position) len = (uint32_t)(info.size - position);
    // The first block is read now, so that an error can still be reported
    const size_t header = 13;
    size_t n = sizeof(buffer_) - header;
    if (n > session_->channelWritable() - header) n = session_->channelWritable() - header;
    if (n > len) n = len;
    if (slot->file->read(position, buffer_ + header, n) != (int)n) return status(SFTPStatus::Failure);
    PacketWriter w = answer(SftpData);
    w.u32(len);
    if (!send(w, len)) return false;
    if (session_->channelWrite(buffer_ + header, n) != n) return end("connection lost");
    slot_ = slot;
    position_ = position + n;
    remaining_ = len - (uint32_t)n;
    if (remaining_ > 0) state_ = State::ReadFile;
    return true;
  }

  bool readFile() {
    size_t n = sizeof(buffer_);
    if (n > session_->channelWritable()) n = session_->channelWritable();
    if (n > remaining_) n = remaining_;
    if (slot_->file->read(position_, buffer_, n) != (int)n) return end("read error");
    if (session_->channelWrite(buffer_, n) != n) return end("connection lost");
    position_ += n;
    remaining_ -= (uint32_t)n;
    if (remaining_ == 0) state_ = State::Request;
    return true;
  }

  // ------------------------------------------------------------ requests

  /** Processes a request which is completely in the buffer. */
  bool execute(uint8_t type, PacketReader &r) {
    switch (type) {
      case SftpClose: return closeSlot(slotOf(r));
      case SftpRead: {
        Slot *slot = slotOf(r);
        const uint32_t high = r.u32(), low = r.u32(), len = r.u32();
        if (!r.ok()) return status(SFTPStatus::BadMessage);
        return startRead(slot, ((uint64_t)high << 32) | low, len);
      }
      case SftpReadDir: return readDirectory(slotOf(r));
      case SftpFStat: {
        Slot *slot = slotOf(r);
        SFTPInfo info;
        if (slot == nullptr || !slot->file->info(info)) return status(SFTPStatus::Failure);
        return sendAttributes(info);
      }
      case SftpFSetStat: {
        Slot *slot = slotOf(r);
        SFTPInfo info;
        if (slot == nullptr || !slot->file->info(info)) return status(SFTPStatus::Failure);
        return setAttributes(info, r, false);
      }
      case SftpOpen:
      case SftpOpenDir:
      case SftpLStat:
      case SftpStat:
      case SftpSetStat:
      case SftpRemove:
      case SftpMkDir:
      case SftpRmDir:
      case SftpRealPath:
      case SftpRename: break;
      default: return status(SFTPStatus::Unsupported);
    }

    // All others begin with a path
    Bytes name = r.string();
    if (!r.ok()) return status(SFTPStatus::BadMessage);
    if (!resolve(name, path_)) return status(SFTPStatus::NoSuchFile);
    if (type == SftpRealPath) {
      const char *visible = path_ + root_len_;
      PacketWriter w = answer(SftpName);
      w.u32(1).string(*visible == 0 ? "/" : visible).string(*visible == 0 ? "/" : visible).u32(0);
      return send(w);
    }
    if (type == SftpOpen) return openFile(r.u32(), r.ok());
    const bool change = type == SftpSetStat || type == SftpRemove || type == SftpMkDir || type == SftpRmDir || type == SftpRename;
    if (change && read_only_) return status(SFTPStatus::PermissionDenied);

    SFTPInfo info;
    const bool exists = storage_.info(path_, info);
    if (type == SftpMkDir) return result(!exists && storage_.mkdir(path_));
    if (!exists) return status(SFTPStatus::NoSuchFile);
    switch (type) {
      case SftpLStat:
      case SftpStat: return sendAttributes(info);
      case SftpSetStat: return setAttributes(info, r, true);
      case SftpOpenDir: return info.is_directory ? addSlot(storage_.open(path_, StorageMode::Read), true) : status(SFTPStatus::Failure);
      case SftpRemove: return result(!info.is_directory && storage_.remove(path_));
      case SftpRmDir: return isRoot() ? status(SFTPStatus::PermissionDenied) : result(info.is_directory && storage_.rmdir(path_));
      default: return renameFile(r);
    }
  }

  bool result(bool ok) { return status(ok ? SFTPStatus::Ok : SFTPStatus::Failure); }

  /** True if the current path is the root directory, which cannot be changed. */
  bool isRoot() const { return path_[root_len_] == 0 || path_[root_len_ + 1] == 0; }

  bool openFile(uint32_t flags, bool valid) {
    if (!valid) return status(SFTPStatus::BadMessage);
    const bool write = (flags & SftpFlagWrite) != 0;
    if (write && read_only_) return status(SFTPStatus::PermissionDenied);
    SFTPInfo info;
    const bool exists = storage_.info(path_, info);
    if (!exists && !(write && (flags & SftpFlagCreate))) return status(SFTPStatus::NoSuchFile);
    if (exists && (info.is_directory || (flags & SftpFlagExclusive))) return status(SFTPStatus::Failure);
    if (freeSlot() == nullptr) return tooManyFiles();
    const StorageMode mode = !write                                     ? StorageMode::Read
                             : !exists || (flags & SftpFlagTruncate) ? StorageMode::Create
                                                                        : StorageMode::Update;
    return addSlot(storage_.open(path_, mode), false, write, (flags & SftpFlagAppend) != 0);
  }

  bool renameFile(PacketReader &r) {
    char to[TINYSFTP_MAX_PATH];
    Bytes name = r.string();
    if (!r.ok()) return status(SFTPStatus::BadMessage);
    if (isRoot()) return status(SFTPStatus::PermissionDenied);
    if (!resolve(name, to)) return status(SFTPStatus::NoSuchFile);
    SFTPInfo info;
    if (storage_.info(to, info)) return status(SFTPStatus::Failure);
    return status(storage_.rename(path_, to));
  }

  /** The Arduino file systems cannot change attributes. Only a file can be made empty. */
  bool setAttributes(const SFTPInfo &info, PacketReader &r, bool by_path) {
    if (read_only_) return status(SFTPStatus::PermissionDenied);
    const uint32_t flags = r.u32();
    if (flags & SftpHasSize) {
      const uint32_t high = r.u32(), low = r.u32();
      const uint64_t size = ((uint64_t)high << 32) | low;
      if (!r.ok()) return status(SFTPStatus::BadMessage);
      if (size != info.size) {
        if (size != 0 || !by_path || info.is_directory) return status(SFTPStatus::Unsupported);
        SFTPStorageFile *file = storage_.open(path_, StorageMode::Create);
        const bool ok = file != nullptr;
        deleteObject(file);
        return result(ok);
      }
    }
    // Clients set times and permissions after an upload: an error would only confuse the user
    return status(r.ok() ? SFTPStatus::Ok : SFTPStatus::BadMessage);
  }

  // ------------------------------------------------------------ attributes and names

  uint32_t permissions(const SFTPInfo &info) const {
    return info.is_directory ? (read_only_ ? 0040555 : 0040755) : (read_only_ ? 0100444 : 0100644);
  }

  void writeAttributes(PacketWriter &w, const SFTPInfo &info) const {
    w.u32(SftpHasSize | SftpHasPermissions | (info.modified != 0 ? (uint32_t)SftpHasTimes : 0));
    w.u32((uint32_t)(info.size >> 32)).u32((uint32_t)info.size).u32(permissions(info));
    if (info.modified != 0) w.u32(info.modified).u32(info.modified);
  }

  bool sendAttributes(const SFTPInfo &info) {
    PacketWriter w = answer(SftpAttrs);
    writeAttributes(w, info);
    return send(w);
  }

  /** Writes an entry of a directory. Some clients evaluate the line in the format of "ls -l". */
  void writeEntry(PacketWriter &w, const SFTPInfo &info) const {
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    char line[60 + MaxName];
    const time_t modified = (time_t)info.modified;
    const struct tm *t = gmtime(&modified);
    const int month = t == nullptr ? 0 : t->tm_mon, day = t == nullptr ? 1 : t->tm_mday;
    const int year = t == nullptr ? 1970 : t->tm_year + 1900;
    const char *mode = info.is_directory ? (read_only_ ? "dr-xr-xr-x" : "drwxr-xr-x") : (read_only_ ? "-r--r--r--" : "-rw-r--r--");
    snprintf(line, sizeof(line), "%s 1 user group %10lu %.3s %2d  %4d %s", mode, (unsigned long)info.size,
             months + 3 * month, day, year, info.name);
    w.string(info.name).string(line);
    writeAttributes(w, info);
  }

  bool readDirectory(Slot *slot) {
    if (slot == nullptr || !slot->directory) return status(SFTPStatus::Failure);
    PacketWriter w = answer(SftpName);
    w.u32(0);
    uint32_t count = 0;
    size_t space = session_->channelWritable();
    if (space > sizeof(buffer_)) space = sizeof(buffer_);
    SFTPInfo info;
    while (space - w.length() >= EntrySize && slot->file->next(info)) {
      if (*info.name == 0 || strlen(info.name) > MaxName) continue;
      writeEntry(w, info);
      count++;
    }
    if (count == 0) return status(SFTPStatus::Eof);
    writeU32(buffer_ + 9, count);
    return send(w);
  }

  // ------------------------------------------------------------ handles

  Slot *freeSlot() {
    for (auto &slot : slots_) {
      if (slot.file == nullptr) return &slot;
    }
    return nullptr;
  }

  Slot *findSlot(uint32_t id) {
    for (auto &slot : slots_) {
      if (slot.file != nullptr && slot.id == id) return &slot;
    }
    return nullptr;
  }

  Slot *slotOf(PacketReader &r) {
    Bytes handle = r.string();
    return r.ok() && handle.len == 4 ? findSlot(readU32(handle.data)) : nullptr;
  }

  bool tooManyFiles() {
    TINYSSH_LOGW("SFTP: too many open files, see TINYSFTP_MAX_FILES");
    return status(SFTPStatus::Failure);
  }

  bool addSlot(SFTPStorageFile *file, bool directory, bool writable = false, bool append = false) {
    if (file == nullptr) return status(SFTPStatus::Failure);
    Slot *slot = freeSlot();
    if (slot == nullptr) {
      deleteObject(file);
      return tooManyFiles();
    }
    slot->file = file;
    slot->id = ++last_id_;
    slot->directory = directory;
    slot->writable = writable;
    slot->append = append;
    PacketWriter w = answer(SftpHandle);
    w.u32(4).u32(slot->id);
    return send(w);
  }

  bool closeSlot(Slot *slot) {
    if (slot == nullptr) return status(SFTPStatus::Failure);
    deleteObject(slot->file);
    return status(SFTPStatus::Ok);
  }

  // ------------------------------------------------------------ paths

  /**
   * Converts the path of the client to a path of the storage. The result is always below the
   * root directory. Returns false if the path is not valid.
   */
  bool resolve(Bytes name, char path[TINYSFTP_MAX_PATH]) const {
    if (root_len_ + 2 > TINYSFTP_MAX_PATH) return false;
    memcpy(path, root_, root_len_);
    size_t len = root_len_;
    size_t i = 0;
    while (i < name.len) {
      size_t n = 0;
      const char *part = (const char *)name.data + i;
      while (i + n < name.len && part[n] != '/') {
        // A backslash is a separator for FAT file systems
        if (part[n] == 0 || part[n] == '\\') return false;
        n++;
      }
      i += n + 1;
      if (n == 0 || (n == 1 && part[0] == '.')) continue;
      if (n == 2 && part[0] == '.' && part[1] == '.') {
        while (len > root_len_ && path[--len] != '/') {
        }
        continue;
      }
      if (n > MaxName || len + n + 2 > TINYSFTP_MAX_PATH) return false;
      path[len++] = '/';
      memcpy(path + len, part, n);
      len += n;
    }
    if (len == 0) path[len++] = '/';
    path[len] = 0;
    return true;
  }

  SFTPStorage &storage_;
  const char *root_;
  size_t root_len_;
  const bool read_only_;
  SSHServerSession *session_ = nullptr;
  bool started_ = false;
  bool ended_ = false;
  State state_ = State::Request;
  uint32_t id_ = 0;         // number of the current request
  uint32_t last_id_ = 0;    // last handle
  uint32_t remaining_ = 0;  // bytes to be transferred or ignored in the current state
  uint64_t position_ = 0;
  SFTPStatus result_ = SFTPStatus::Ok;
  Slot *slot_ = nullptr;  // file which is transferred
  Slot slots_[TINYSFTP_MAX_FILES];
  size_t have_ = 0;
  char path_[TINYSFTP_MAX_PATH];
  uint8_t buffer_[TINYSFTP_SERVER_BUFFER_SIZE];
};

}  // namespace tinyssh

/**
 * @brief SFTP server for the files of the board. Register it with TinySSHServer::addSubsystem().
 *
 * @code
 * TinySSHServer<WiFiServer, WiFiClient> server(wifi);
 * TinySFTPServer sftp(SD, "/public");
 *
 * SD.begin();                          // the sketch starts the file system
 * server.addUser("admin", "secret");
 * server.addSubsystem("sftp", sftp);
 * server.begin();
 * @endcode
 *
 * All users who can log in have access to all files below the root directory. The object must
 * exist longer than the server.
 */
class TinySFTPServer : public tinyssh::SSHSubsystem {
 public:
  /// Provides the files of an Arduino file system, e.g. SD or LittleFS, below the root directory
  template <class FS, typename std::enable_if<!std::is_base_of<tinyssh::SFTPStorage, FS>::value, int>::type = 0>
  TinySFTPServer(FS &fs, const char *root = "/") : root_(root) {
    storage_ = own_storage_ = tinyssh::createObject<tinyssh::ArduinoStorage<FS>>(fs);
  }

  /// Provides the files of your own storage class
  TinySFTPServer(tinyssh::SFTPStorage &storage, const char *root = "/") : storage_(&storage), root_(root) {}

  ~TinySFTPServer() { tinyssh::deleteObject(own_storage_); }

  TinySFTPServer(const TinySFTPServer &) = delete;
  TinySFTPServer &operator=(const TinySFTPServer &) = delete;

  /// Prevents all changes. It is valid for new connections
  void setReadOnly(bool read_only) { read_only_ = read_only; }

  /// Used by the TinySSHServer
  tinyssh::SSHSubsystemHandler *createHandler(const char *) override {
    if (storage_ == nullptr || root_ == nullptr) return nullptr;
    return tinyssh::createObject<tinyssh::SFTPHandler>(*storage_, root_, read_only_);
  }

 private:
  tinyssh::SFTPStorage *storage_ = nullptr;
  tinyssh::SFTPStorage *own_storage_ = nullptr;
  const char *root_;
  bool read_only_ = false;
};
