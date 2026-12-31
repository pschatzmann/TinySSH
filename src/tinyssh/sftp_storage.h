/**
 * @file sftp_storage.h
 * File access of the SFTP server.
 */
#pragma once

#include <Arduino.h>
#include <string.h>
#include <type_traits>
#include <utility>
#include "memory.h"
#include "sftp_protocol.h"

namespace tinyssh {

/// How a file is opened
enum class StorageMode {
  Read,    ///< Existing file, only for reading.
  Create,  ///< New or empty file for writing.
  Update   ///< Existing file for writing at any position.
};

/** @brief An open file or directory. It is closed by the destructor. */
class SFTPStorageFile {
 public:
  virtual ~SFTPStorageFile() {}
  /** Reads up to len bytes at a position. Returns -1 after an error. */
  virtual int read(uint64_t position, uint8_t *data, size_t len) = 0;
  /** Writes bytes at a position. Returns the number of written bytes. */
  virtual size_t write(uint64_t position, const uint8_t *data, size_t len) = 0;
  /** Provides the attributes of the file. */
  virtual bool info(SFTPInfo &info) = 0;
  /** Directory: provides the next entry. The name must be valid until the next call. */
  virtual bool next(SFTPInfo &info) = 0;
};

/**
 * @brief Access to a file system. All paths are absolute and contain no "." or "..". Implement
 * this class to provide any other data with the SFTP server.
 */
class SFTPStorage {
 public:
  virtual ~SFTPStorage() {}
  /** Provides the attributes. Returns false if the file or directory does not exist. */
  virtual bool info(const char *path, SFTPInfo &info) = 0;
  /** Opens a file, or with StorageMode::Read a directory. Use createObject(); nullptr is an error. */
  virtual SFTPStorageFile *open(const char *path, StorageMode mode) = 0;
  /** Deletes a file. */
  virtual bool remove(const char *path) = 0;
  /** Renames a file or directory. The new name does not exist. */
  virtual SFTPStatus rename(const char *from, const char *to) = 0;
  /** Creates a directory. */
  virtual bool mkdir(const char *path) = 0;
  /** Deletes an empty directory. */
  virtual bool rmdir(const char *path) = 0;
};

/**
 * @brief SFTPStorage for the Arduino file systems: SD, SD_MMC, LittleFS, FFat etc.
 *
 * The class supports file systems with text modes ("r", "w", "r+") as well as the SD library,
 * which has numeric modes. The header of the SD library must be included first.
 */
template <class FS>
class ArduinoStorage : public SFTPStorage {
  // --- detects what the file system supports. The int version is preferred
  template <class F>
  static auto hasTextMode(int) -> decltype(std::declval<F &>().open("/", "r"), std::true_type());
  template <class F>
  static std::false_type hasTextMode(long);
  typedef decltype(hasTextMode<FS>(0)) TextMode;

  template <class F>
  static auto openRead(F &fs, const char *path, std::true_type) -> decltype(fs.open(path, "r")) {
    return fs.open(path, "r");
  }
  template <class F>
  static auto openRead(F &fs, const char *path, std::false_type) -> decltype(fs.open(path)) {
    return fs.open(path);
  }
  typedef decltype(openRead(std::declval<FS &>(), "", TextMode())) File;

  // FILE_WRITE of the SD library contains O_APPEND (4), which prevents writing at a position
  static int writeMode(int mode) { return mode & ~4; }
  static int writeMode(const char *) { return 0; }

  static File openWrite(FS &fs, const char *path, StorageMode mode, std::true_type) {
    return fs.open(path, mode == StorageMode::Create ? "w+" : "r+");
  }
  static File openWrite(FS &fs, const char *path, StorageMode mode, std::false_type) {
#ifdef FILE_WRITE
    if (mode == StorageMode::Create && fs.exists(path) && !fs.remove(path)) return File();
    return fs.open(path, writeMode(FILE_WRITE));
#else
    static_assert(sizeof(FS) == 0, "include the header of the SD library before TinySFTPServer.h");
#endif
  }

  template <class F>
  static auto modified(F &file, int) -> decltype((uint32_t)file.getLastWrite()) {
    return (uint32_t)file.getLastWrite();
  }
  template <class F>
  static uint32_t modified(F &, long) {
    return 0;
  }

  template <class F>
  static auto renameFile(F &fs, const char *from, const char *to, int) -> decltype(fs.rename(from, to), SFTPStatus()) {
    return fs.rename(from, to) ? SFTPStatus::Ok : SFTPStatus::Failure;
  }
  template <class F>
  static SFTPStatus renameFile(F &, const char *, const char *, long) {
    return SFTPStatus::Unsupported;
  }

  static void describe(File &file, SFTPInfo &info) {
    info.is_directory = file.isDirectory();
    info.size = info.is_directory ? 0 : file.size();
    info.modified = modified(file, 0);
    if (info.modified == 0xFFFFFFFFUL) info.modified = 0;  // ESP32: directories have no time
  }

  class OpenFile : public SFTPStorageFile {
   public:
    OpenFile(const File &file) : file_(file) {}
    ~OpenFile() {
      if (entry_) entry_.close();
      file_.close();
    }
    int read(uint64_t position, uint8_t *data, size_t len) override {
      if (!seek(position)) return -1;
      int n = (int)file_.read(data, len);
      if (n > 0) position_ += n;
      return n;
    }
    size_t write(uint64_t position, const uint8_t *data, size_t len) override {
      if (!seek(position)) return 0;
      size_t n = file_.write(data, len);
      position_ += n;
      if (position_ > written_) written_ = position_;
      return n;
    }
    bool info(SFTPInfo &info) override {
      describe(file_, info);
      // The size of the ESP32 does not contain the new data until the file is closed
      if (info.size < written_) info.size = written_;
      return true;
    }
    bool next(SFTPInfo &info) override {
      if (entry_) entry_.close();
      entry_ = file_.openNextFile();
      if (!entry_) return false;
      describe(entry_, info);
      // Some libraries provide the name with the path
      info.name = entry_.name();
      const char *slash = strrchr(info.name, '/');
      if (slash != nullptr) info.name = slash + 1;
      return true;
    }

   private:
    bool seek(uint64_t position) {
      if (position == position_) return true;
      if (position > 0xFFFFFFFFUL || !file_.seek((uint32_t)position)) return false;
      position_ = position;
      return true;
    }
    File file_;
    File entry_;
    uint64_t position_ = 0;
    uint64_t written_ = 0;  // end of the written data
  };

 public:
  /** Uses a file system, which must be started by the sketch. */
  ArduinoStorage(FS &fs) : fs_(fs) {}

  bool info(const char *path, SFTPInfo &info) override {
    if (!exists(path)) return false;
    File file = openRead(fs_, path, TextMode());
    if (!file) return false;
    describe(file, info);
    file.close();
    return true;
  }

  SFTPStorageFile *open(const char *path, StorageMode mode) override {
    if (mode == StorageMode::Read && !exists(path)) return nullptr;
    File file = mode == StorageMode::Read ? openRead(fs_, path, TextMode()) : openWrite(fs_, path, mode, TextMode());
    if (!file) return nullptr;
    SFTPStorageFile *result = createObject<OpenFile>(file);
    if (result == nullptr) file.close();
    return result;
  }

  bool remove(const char *path) override { return fs_.remove(path); }
  SFTPStatus rename(const char *from, const char *to) override { return renameFile(fs_, from, to, 0); }
  bool mkdir(const char *path) override { return fs_.mkdir(path); }
  bool rmdir(const char *path) override { return fs_.rmdir(path); }

 private:
  // Opening a missing file prints an error with some libraries, and not all know the root
  bool exists(const char *path) { return strcmp(path, "/") == 0 || fs_.exists(path); }

  FS &fs_;
};

}  // namespace tinyssh
