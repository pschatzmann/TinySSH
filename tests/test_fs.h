// File systems for the tests: a temporary directory with the API of the Arduino libraries.
#pragma once

#include <Arduino.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <memory>
#include <string>

class HostDirectory {
 public:
  HostDirectory() {
    char name[] = "/tmp/tinysftp-XXXXXX";
    path = mkdtemp(name);
    temporary_ = true;
  }
  /// Uses an existing directory, which is not removed
  explicit HostDirectory(const std::string &existing) : path(existing) {}
  HostDirectory(const HostDirectory &) = delete;
  ~HostDirectory() {
    if (temporary_) removeAll(path);
  }
  static void removeAll(const std::string &path) {
    DIR *dir = opendir(path.c_str());
    while (dirent *e = readdir(dir)) {
      std::string name = e->d_name, full = path + "/" + name;
      if (name == "." || name == "..") continue;
      if (e->d_type == DT_DIR) {
        removeAll(full);
      } else {
        unlink(full.c_str());
      }
    }
    closedir(dir);
    rmdir(path.c_str());
  }
  std::string path;

 private:
  bool temporary_ = false;
};

class HostFile : public Stream {
  struct Data {
    ~Data() {
      if (file) fclose(file);
      if (dir) closedir(dir);
      count()--;
    }
    FILE *file = nullptr;
    DIR *dir = nullptr;
    std::string base, name;
    size_t limit = SIZE_MAX;
  };

 public:
  HostFile() {}
  HostFile(const std::string &base, const std::string &name, const char *mode, size_t limit = SIZE_MAX) {
    struct stat st;
    std::string full = base + name;
    data_ = std::make_shared<Data>();
    count()++;
    data_->base = base;
    data_->name = name;
    data_->limit = limit;
    if (stat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
      data_->dir = opendir(full.c_str());
    } else {
      data_->file = fopen(full.c_str(), mode);
    }
    if (!data_->file && !data_->dir) data_.reset();
  }
  static int &count() {  // open files
    static int n = 0;
    return n;
  }
  operator bool() const { return data_ != nullptr; }
  void close() { data_.reset(); }
  bool isDirectory() { return data_->dir != nullptr; }
  const char *name() { return data_->name.c_str(); }  // with the path, like some libraries
  uint32_t size() { return (uint32_t)attributes().st_size; }
  bool seek(uint32_t position) {
    fflush(data_->file);
    return position <= size() && fseek(data_->file, position, SEEK_SET) == 0;
  }
  HostFile openNextFile() {
    while (dirent *e = readdir(data_->dir)) {
      std::string n = e->d_name;
      if (n != "." && n != "..") return HostFile(data_->base, (data_->name == "/" ? "" : data_->name) + "/" + n, "r");
    }
    return HostFile();
  }
  int read(uint8_t *data, size_t len) { return (int)fread(data, 1, len, data_->file); }
  int read() override { return fgetc(data_->file); }
  int peek() override { return -1; }
  int available() override { return 0; }
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t *data, size_t len) override {
    if (ftell(data_->file) + len > data_->limit) return 0;
    return fwrite(data, 1, len, data_->file);
  }

 protected:
  struct stat attributes() {
    struct stat st = {};
    if (data_->file) {
      // Like on the ESP32, the size does not contain the data that is still buffered
      fstat(fileno(data_->file), &st);
    } else {
      stat((data_->base + data_->name).c_str(), &st);
    }
    return st;
  }
  std::shared_ptr<Data> data_;
};

// API of the ESP32, ESP8266 and RP2040
class TextModeFile : public HostFile {
 public:
  TextModeFile() {}
  TextModeFile(const HostFile &f) : HostFile(f) {}
  time_t getLastWrite() { return isDirectory() ? (time_t)-1 : attributes().st_mtime; }  // like the ESP32
  TextModeFile openNextFile() { return HostFile::openNextFile(); }
};

class HostFS {
 public:
  HostFS() {}
  explicit HostFS(const std::string &existing) : dir(existing) {}
  bool exists(const char *path) { return access((dir.path + path).c_str(), F_OK) == 0; }
  bool remove(const char *path) { return unlink((dir.path + path).c_str()) == 0; }
  bool mkdir(const char *path) { return ::mkdir((dir.path + path).c_str(), 0777) == 0; }
  bool rmdir(const char *path) { return ::rmdir((dir.path + path).c_str()) == 0; }
  HostDirectory dir;
  size_t limit = SIZE_MAX;  // largest file
};

class TextModeFS : public HostFS {
 public:
  using HostFS::HostFS;
  TextModeFile open(const char *path, const char *mode = "r") { return HostFile(dir.path, path, mode, limit); }
  bool rename(const char *from, const char *to) {
    return ::rename((dir.path + from).c_str(), (dir.path + to).c_str()) == 0;
  }
};

// API of the SD library: read 1, write 2, append 4, create 0x10. There is no rename
#undef FILE_WRITE
#define FILE_WRITE (1 | 2 | 4 | 0x10)
class NumericModeFS : public HostFS {
 public:
  HostFile open(const char *path, uint8_t mode = 1) {
    const char *text = mode == 1 ? "r" : (mode & 4) ? "a+" : exists(path) ? "r+" : "w+";
    return HostFile(dir.path, path, text, limit);
  }
};
